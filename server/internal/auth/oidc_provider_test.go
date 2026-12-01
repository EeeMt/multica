package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func TestOIDCVerifiedEmail(t *testing.T) {
	for _, tc := range []struct {
		name, claims, userInfo, email string
		want                          error
	}{
		{"verified token", `{"email":" Member@Example.com ","email_verified":true}`, "", "member@example.com", nil},
		{"both missing", `{}`, `{"sub":"member","email":"member@example.com","email_verified":true}`, "member@example.com", nil},
		{"missing verification", `{"email":"member@example.com"}`, `{"sub":"member","email":"member@example.com","email_verified":true}`, "member@example.com", nil},
		{"email only in userinfo", `{"email_verified":true}`, `{"sub":"member","email":"member@example.com"}`, "", ErrOIDCEmailUnverified},
		{"explicitly unverified", `{"email":"member@example.com","email_verified":false}`, "", "", ErrOIDCEmailUnverified},
		{"string token verification", `{"email":"member@example.com","email_verified":"true"}`, "", "", ErrOIDCEmailUnverified},
		{"string userinfo verification", `{}`, `{"sub":"member","email":"member@example.com","email_verified":"true"}`, "", ErrOIDCEmailUnverified},
		{"wrong subject", `{}`, `{"sub":"other","email":"member@example.com","email_verified":true}`, "", ErrOIDCVerification},
		{"conflicting email", `{"email":"member@example.com"}`, `{"sub":"member","email":"other@example.com","email_verified":true}`, "", ErrOIDCEmailUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.userInfo == "" {
					t.Error("unexpected UserInfo fallback")
				}
				if r.Header.Get("Authorization") != "Bearer valid-token" {
					t.Error("UserInfo request lacks access token")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tc.userInfo))
			}))
			defer srv.Close()
			id := OIDCIdentity{
				Subject: "member", token: &oauth2.Token{AccessToken: "valid-token"},
				provider: (&oidc.ProviderConfig{UserInfoURL: srv.URL}).NewProvider(t.Context()),
			}
			if err := json.Unmarshal([]byte(tc.claims), &id.claims); err != nil {
				t.Fatal(err)
			}
			got, err := id.VerifiedEmail(t.Context())
			if got != tc.email || !errors.Is(err, tc.want) {
				t.Fatalf("VerifiedEmail = %q, %v; want %q, %v", got, err, tc.email, tc.want)
			}
		})
	}
}
