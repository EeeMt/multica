package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const OIDCUpstreamTimeout = 15 * time.Second

var (
	ErrOIDCProviderUnavailable = errors.New("OIDC provider unavailable")
	ErrOIDCVerification        = errors.New("OIDC verification failed")
	ErrOIDCEmailUnverified     = errors.New("OIDC email unverified")
)

type OIDCProvider struct {
	Config   OIDCConfig
	Attempts OIDCAttempts

	mu         sync.Mutex
	discovered *oidcDiscovery
}

type oidcDiscovery struct {
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
}

var oidcHTTPClient = &http.Client{
	Timeout: OIDCUpstreamTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func (p *OIDCProvider) Discover(ctx context.Context) (*oidcDiscovery, error) {
	p.mu.Lock()
	cached := p.discovered
	p.mu.Unlock()
	if cached != nil {
		return cached, nil
	}

	ctx, cancel := context.WithTimeout(ctx, OIDCUpstreamTimeout)
	defer cancel()
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, oidcHTTPClient), p.Config.Issuer)
	if err != nil {
		return nil, ErrOIDCProviderUnavailable
	}
	var metadata struct {
		JWKS             string   `json:"jwks_uri"`
		TokenAuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, ErrOIDCProviderUnavailable
	}
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if len(metadata.TokenAuthMethods) > 0 && !slices.Contains(metadata.TokenAuthMethods, "client_secret_basic") {
		if !slices.Contains(metadata.TokenAuthMethods, "client_secret_post") {
			return nil, ErrOIDCProviderUnavailable
		}
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	endpoints := []string{endpoint.AuthURL, endpoint.TokenURL, metadata.JWKS}
	if userInfo := provider.UserInfoEndpoint(); userInfo != "" {
		endpoints = append(endpoints, userInfo)
	}
	for _, raw := range endpoints {
		if _, ok := parseOIDCURL(raw); !ok {
			return nil, ErrOIDCProviderUnavailable
		}
	}
	discovered := &oidcDiscovery{
		provider: provider,
		verifier: provider.VerifierContext(oidc.ClientContext(context.Background(), oidcHTTPClient), &oidc.Config{ClientID: p.Config.ClientID}),
		oauth: oauth2.Config{
			ClientID: p.Config.ClientID, ClientSecret: p.Config.ClientSecret,
			RedirectURL: p.Config.RedirectURI, Endpoint: endpoint,
			Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
		},
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.discovered == nil {
		p.discovered = discovered
	}
	return p.discovered, nil
}

func (d *oidcDiscovery) AuthorizationURL(state string, attempt OIDCAttempt) string {
	return d.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(attempt.Verifier), oidc.Nonce(attempt.Nonce))
}

type OIDCIdentity struct {
	Issuer, Subject string
	token           *oauth2.Token
	claims          oidcEmailClaims
	provider        *oidc.Provider
}

type oidcEmailClaims struct {
	Email    json.RawMessage `json:"email"`
	Verified json.RawMessage `json:"email_verified"`
}

func (d *oidcDiscovery) Verify(ctx context.Context, code, issuer string, attempt OIDCAttempt) (OIDCIdentity, error) {
	ctx = oidc.ClientContext(ctx, oidcHTTPClient)
	token, err := d.oauth.Exchange(ctx, code, oauth2.VerifierOption(attempt.Verifier))
	if err != nil {
		var retrieve *oauth2.RetrieveError
		if errors.As(err, &retrieve) && retrieve.ErrorCode == "invalid_grant" {
			return OIDCIdentity{}, ErrOIDCVerification
		}
		return OIDCIdentity{}, ErrOIDCProviderUnavailable
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := d.verifier.Verify(ctx, raw)
	if err != nil {
		var network net.Error
		if ctx.Err() != nil || errors.As(err, &network) || strings.Contains(err.Error(), "fetching keys") {
			return OIDCIdentity{}, ErrOIDCProviderUnavailable
		}
		return OIDCIdentity{}, ErrOIDCVerification
	}
	var claims struct {
		oidcEmailClaims
		AuthorizedParty json.RawMessage `json:"azp"`
	}
	if id.Issuer != issuer || strings.TrimSpace(id.Subject) == "" || id.Nonce != attempt.Nonce ||
		len(id.Audience) != 1 || id.Claims(&claims) != nil {
		return OIDCIdentity{}, ErrOIDCVerification
	}
	if len(claims.AuthorizedParty) != 0 {
		var party string
		if json.Unmarshal(claims.AuthorizedParty, &party) != nil || party != d.oauth.ClientID {
			return OIDCIdentity{}, ErrOIDCVerification
		}
	}
	return OIDCIdentity{Issuer: id.Issuer, Subject: id.Subject, token: token, claims: claims.oidcEmailClaims, provider: d.provider}, nil
}

func (c oidcEmailClaims) parse() (email string, complete bool, err error) {
	if len(c.Verified) != 0 && string(c.Verified) != "true" {
		return "", false, ErrOIDCEmailUnverified
	}
	if len(c.Email) != 0 {
		if json.Unmarshal(c.Email, &email) != nil {
			return "", false, ErrOIDCEmailUnverified
		}
		email = strings.ToLower(strings.TrimSpace(email))
		parsed, err := mail.ParseAddress(email)
		if err != nil || parsed.Address != email {
			return "", false, ErrOIDCEmailUnverified
		}
	}
	return email, email != "" && len(c.Verified) != 0, nil
}

func (id OIDCIdentity) VerifiedEmail(ctx context.Context) (string, error) {
	email, complete, err := id.claims.parse()
	if complete || err != nil {
		return email, err
	}
	if id.provider.UserInfoEndpoint() == "" {
		return "", ErrOIDCEmailUnverified
	}
	info, err := id.provider.UserInfo(oidc.ClientContext(ctx, oidcHTTPClient), oauth2.StaticTokenSource(id.token))
	if err != nil {
		return "", ErrOIDCProviderUnavailable
	}
	var claims oidcEmailClaims
	if info.Subject != id.Subject || info.Claims(&claims) != nil {
		return "", ErrOIDCVerification
	}
	fallback, complete, err := claims.parse()
	if err != nil || !complete || email != "" && email != fallback {
		return "", ErrOIDCEmailUnverified
	}
	return fallback, nil
}
