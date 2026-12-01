package auth

import (
	"net"
	"net/url"
	"os"
	"strings"
)

const OIDCCallbackPath = "/auth/callback/oidc"

type OIDCConfig struct {
	Issuer, ClientID, ClientSecret, RedirectURI, DisplayName, Origin string
}

func OIDCConfigFromEnv() (OIDCConfig, bool) {
	cfg := OIDCConfig{
		Issuer:       os.Getenv("OIDC_ISSUER_URL"),
		ClientID:     os.Getenv("OIDC_CLIENT_ID"),
		ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
		RedirectURI:  os.Getenv("OIDC_REDIRECT_URI"),
		DisplayName:  strings.TrimSpace(os.Getenv("OIDC_PROVIDER_NAME")),
	}
	origin := strings.TrimSuffix(strings.TrimSpace(os.Getenv("FRONTEND_ORIGIN")), "/")
	if cfg.DisplayName == "" {
		cfg.DisplayName = "OIDC"
	}
	u, ok := parseOIDCURL(origin)
	if !ok || u.Path != "" || u.ForceQuery || u.RawQuery != "" {
		return OIDCConfig{}, false
	}
	cfg.Origin = u.Scheme + "://" + u.Host
	issuer, ok := parseOIDCURL(cfg.Issuer)
	if !ok || issuer.ForceQuery || issuer.RawQuery != "" ||
		strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" ||
		cfg.RedirectURI != cfg.Origin+OIDCCallbackPath {
		return OIDCConfig{}, false
	}
	return cfg, true
}

func parseOIDCURL(raw string) (*url.URL, bool) {
	if strings.ContainsAny(raw, " \t\r\n\\") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") {
		return nil, false
	}
	ip := net.ParseIP(u.Hostname())
	loopback := strings.EqualFold(u.Hostname(), "localhost") || ip.IsLoopback()
	return u, u.Scheme == "https" || u.Scheme == "http" && loopback
}
