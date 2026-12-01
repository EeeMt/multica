package handler

import (
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	obsmetrics "github.com/multica-ai/multica/server/internal/metrics"
	"github.com/multica-ai/multica/server/internal/testutil"
	"github.com/prometheus/client_golang/prometheus"
)

func TestOIDCSignupPolicy(t *testing.T) {
	t.Setenv("FRONTEND_ORIGIN", "https://app.test")
	for _, tc := range []struct {
		name                                    string
		open, allowEmail, allowDomain, verified bool
		invite                                  string
		want                                    string
	}{
		{name: "open", open: true, verified: true},
		{name: "allowed email", allowEmail: true, verified: true},
		{name: "allowed domain", allowDomain: true, verified: true},
		{name: "valid invitation", invite: "pending", verified: true},
		{name: "expired invitation", invite: "expired", verified: true, want: "signup_prohibited"},
		{name: "no invitation", verified: true, want: "signup_prohibited"},
		{name: "unverified", open: true, want: "oidc_email_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			email := "oidc-signup-" + strings.ToLower(rand.Text()) + "@example.com"
			if tc.invite != "" {
				invite := signupInvitation(t, email)
				changeSignupInvitation(t, invite, tc.invite)
			}
			m := newOIDCMock(t)
			h := *testHandler
			h.cfg = Config{AllowSignup: tc.open}
			if tc.allowEmail {
				h.cfg.AllowedEmails = []string{email}
			}
			if tc.allowDomain {
				h.cfg.AllowedEmailDomains = []string{"example.com"}
			}
			h.Metrics = obsmetrics.NewBusinessMetrics()
			registry := prometheus.NewRegistry()
			registry.MustRegister(h.Metrics.Collectors()...)
			m.configure(&h)
			dbfx.Cleanup(t, `DELETE FROM "user" WHERE email = $1`, email)
			dbfx.Cleanup(t, "DELETE FROM user_oidc_identity WHERE issuer = $1", h.oidc.Config.Issuer)
			binding := m.start(t, &h, "", email)
			m.claims["email_verified"] = tc.verified
			response := testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code"))
			count := dbfx.Count(t, `SELECT count(*) FROM "user" WHERE email = $1`, email)
			bindings := dbfx.Count(t, "SELECT count(*) FROM user_oidc_identity WHERE issuer = $1", h.oidc.Config.Issuer)
			if tc.want != "" {
				if response.Want(http.StatusForbidden).Map()["code"] != tc.want || count != 0 ||
					bindings != 0 || oidcSignupCount(t, registry) != 0 || len(response.Result().Cookies()) != 0 {
					t.Fatal("rejected OIDC signup changed identity state or returned the wrong error")
				}
				return
			}
			response.Want(http.StatusOK)
			binding = m.start(t, &h, "", email)
			testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusOK)
			if oidcSignupCount(t, registry) != 1 {
				t.Fatal("expected one OIDC signup event after the new account committed")
			}
			if count != 1 || bindings != 1 {
				t.Fatalf("signup produced %d accounts and %d bindings", count, bindings)
			}
			if n := dbfx.Count(t, `SELECT count(*) FROM member WHERE user_id = (SELECT id FROM "user" WHERE email = $1)`, email); n != 0 {
				t.Fatal("OIDC signup consumed the invitation")
			}
		})
	}
}

func oidcSignupCount(t *testing.T, registry *prometheus.Registry) float64 {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var count float64
	for _, family := range families {
		if family.GetName() != "multica_signup_total" {
			continue
		}
		for _, metric := range family.Metric {
			count += metric.GetCounter().GetValue()
		}
	}
	return count
}
