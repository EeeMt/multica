package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/testutil"
)

type oidcMock struct {
	server     *httptest.Server
	signingKey *rsa.PrivateKey
	authorize  url.Values
	claims     jwt.MapClaims
	exchange   atomic.Pointer[oidcExchange]
	cancel     func()
}

type oidcExchange struct {
	claims    jwt.MapClaims
	challenge string
	key       *rsa.PrivateKey
	cancel    func()
}

func (m *oidcMock) prepareExchange() {
	m.exchange.Store(&oidcExchange{
		claims: maps.Clone(m.claims), challenge: m.authorize.Get("code_challenge"),
		key: m.signingKey, cancel: m.cancel,
	})
}

func newOIDCMock(t *testing.T) *oidcMock {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &oidcMock{signingKey: key}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		base := m.server.URL
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer": base + "/", "authorization_endpoint": base + "/authorize",
				"token_endpoint": base + "/token", "jwks_uri": base + "/jwks",
				"userinfo_endpoint": base + "/userinfo",
			})
		case "/jwks":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
				"kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB",
			}}})
		case "/token":
			exchange := m.exchange.Load()
			if exchange == nil {
				t.Error("unexpected token exchange")
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			if exchange.cancel != nil {
				exchange.cancel()
				return
			}
			client, secret, _ := r.BasicAuth()
			challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if client != "test-client" || secret != "test-secret" ||
				r.Form.Get("redirect_uri") != "https://app.test/auth/callback/oidc" ||
				base64.RawURLEncoding.EncodeToString(challenge[:]) != exchange.challenge {
				t.Error("invalid confidential exchange or PKCE verifier")
			}
			if r.Form.Get("code") == "upstream-error" {
				w.WriteHeader(http.StatusServiceUnavailable)
				w.Write([]byte(`{"error_description":"private upstream error"}`))
				return
			}
			signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, exchange.claims).SignedString(exchange.key)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"access_token": "provider-access-token", "id_token": signed, "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *oidcMock) configure(h *Handler) {
	h.oidc = &auth.OIDCProvider{Config: auth.OIDCConfig{
		Issuer: m.server.URL + "/", Origin: "https://app.test", RedirectURI: "https://app.test/auth/callback/oidc",
		ClientID: "test-client", ClientSecret: "test-secret", DisplayName: "Example Identity",
	}}
}

func oidcRequest(path string, body any) *http.Request {
	r := testutil.JSONRequest(http.MethodPost, path, body)
	r.Header.Set("Origin", "https://app.test")
	return r
}

func (m *oidcMock) start(t *testing.T, h *Handler, next, email string) *http.Cookie {
	t.Helper()
	var result struct {
		URL string `json:"authorization_url"`
	}
	rec := testutil.Call(t, h.StartOIDC, oidcRequest("/auth/oidc/start", map[string]string{"next": next})).
		Want(http.StatusOK).JSON(&result)
	u, err := url.Parse(result.URL)
	if err != nil {
		t.Fatal(err)
	}
	m.authorize = u.Query()
	if u.Path != "/authorize" || m.authorize.Get("client_id") != "test-client" || m.authorize.Get("scope") != "openid email profile" ||
		m.authorize.Get("code_challenge_method") != "S256" || m.authorize.Get("response_type") != "code" ||
		m.authorize.Get("state") == "" || m.authorize.Get("nonce") == "" {
		t.Fatalf("invalid OIDC authorization parameters")
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != oidcBindingCookie || !cookies[0].HttpOnly ||
		!cookies[0].Secure || cookies[0].Domain != "" || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].MaxAge != 600 {
		t.Fatal("incorrect OIDC browser binding cookie")
	}
	m.claims = jwt.MapClaims{
		"iss": m.server.URL + "/", "aud": "test-client", "sub": "stable-subject",
		"exp": time.Now().Add(time.Hour).Unix(), "nonce": m.authorize.Get("nonce"),
		"email": email, "email_verified": true,
	}
	return cookies[0]
}

func (m *oidcMock) complete(cookie *http.Cookie, code string) *http.Request {
	m.prepareExchange()
	r := oidcRequest("/auth/oidc/complete", map[string]string{"state": m.authorize.Get("state"), "code": code})
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

func TestOIDCInvalidResponses(t *testing.T) {
	m := newOIDCMock(t)
	h := newTestHandler(Config{})
	m.configure(h)

	evil := oidcRequest("/auth/oidc/start", map[string]string{})
	evil.Header.Set("Origin", "https://other.test")
	testutil.Call(t, h.StartOIDC, evil).Want(http.StatusForbidden)
	for _, tc := range []struct {
		name, claim string
		value       any
	}{
		{"issuer", "iss", m.server.URL}, {"audience", "aud", "wrong"},
		{"additional audience", "aud", []string{"test-client", "wrong"}},
		{"nonce", "nonce", "wrong"}, {"expired", "exp", time.Now().Add(-time.Hour).Unix()},
		{"subject", "sub", ""}, {"azp", "azp", "wrong"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := m.start(t, h, "", "test@example.com")
			m.claims[tc.claim] = tc.value
			rec := testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusBadRequest)
			if len(rec.Result().Cookies()) != 0 {
				t.Fatal("verification failure set cookies")
			}
		})
	}

	t.Run("signature", func(t *testing.T) {
		binding := m.start(t, h, "", "test@example.com")
		signingKey := m.signingKey
		m.signingKey = newOIDCMock(t).signingKey
		defer func() { m.signingKey = signingKey }()
		testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusBadRequest)
	})

	t.Run("browser binding, redaction and replay", func(t *testing.T) {
		binding := m.start(t, h, "", "test@example.com")
		testutil.Call(t, h.CompleteOIDC, m.complete(nil, "upstream-error")).Want(http.StatusBadRequest)
		var response map[string]any
		testutil.Call(t, h.CompleteOIDC, m.complete(binding, "upstream-error")).Want(http.StatusBadGateway).JSON(&response)
		if response["code"] != "oidc_provider_unavailable" || strings.Contains(response["error"].(string), "private upstream") {
			t.Fatalf("unsanitized provider error: %v", response)
		}
		testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusBadRequest)
	})

	t.Run("cancelled upstream", func(t *testing.T) {
		binding := m.start(t, h, "", "test@example.com")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		m.cancel = cancel
		defer func() { m.cancel = nil }()
		request := m.complete(binding, "test-code").WithContext(ctx)
		response := testutil.Call(t, h.CompleteOIDC, request).Want(http.StatusBadGateway)
		if len(response.Result().Cookies()) != 0 {
			t.Fatal("cancelled exchange created a session")
		}
	})
}
