package handler

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/testutil"
)

func TestOIDCBindsExistingAccountAndKeepsStableIdentity(t *testing.T) {
	m := newOIDCMock(t)
	h := *testHandler
	h.cfg = Config{AllowSignup: false}
	m.configure(&h)
	t.Setenv("FRONTEND_ORIGIN", "https://app.test")
	email := "oidc-member-" + strings.ToLower(rand.Text()) + "@example.com"
	userID := dbfx.User(t, "OIDC Member", email)
	dbfx.Cleanup(t, "DELETE FROM user_oidc_identity WHERE issuer = $1", h.oidc.Config.Issuer)
	const next = "/acme/issues?filter=a%2Cb#activity"

	binding := m.start(t, &h, next, email)
	initial := testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusOK)
	assertOIDCSession(t, initial, userID, email, next)

	t.Run("instance allowlist denies both linked and unlinked identities", func(t *testing.T) {
		allowlist, err := auth.ParseAccessAllowlist("other@example.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		auth.SetAccessAllowlist(allowlist)
		t.Cleanup(func() { auth.SetAccessAllowlist(nil) })
		for _, subject := range []string{"stable-subject", "unlinked-subject"} {
			binding := m.start(t, &h, "", email)
			m.claims["sub"] = subject
			response := testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusForbidden)
			if response.Map()["code"] != auth.AccessNotAllowedCode || len(response.Result().Cookies()) != 0 {
				t.Fatalf("unexpected allowlist result for subject %q", subject)
			}
		}
	})

	for _, changedEmail := range []string{"changed@example.com", "", "changed-again@example.com"} {
		binding = m.start(t, &h, "", changedEmail)
		if changedEmail == "" {
			delete(m.claims, "email")
		}
		delete(m.claims, "email_verified")
		login := testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusOK)
		assertOIDCSession(t, login, userID, email, "")
	}
	binding = m.start(t, &h, "", email)
	m.claims["sub"] = "another-subject"
	denied := testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusForbidden)
	if denied.Map()["code"] != "oidc_account_conflict" || len(denied.Result().Cookies()) != 0 {
		t.Fatal("identity conflict did not fail closed")
	}
	if n := dbfx.Count(t, "SELECT count(*) FROM user_oidc_identity WHERE issuer = $1 AND user_id = $2", h.oidc.Config.Issuer, userID); n != 1 {
		t.Fatalf("account has %d bindings after repeated login", n)
	}
	dbfx.Exec(t, `DELETE FROM "user" WHERE id = $1`, userID)
	binding = m.start(t, &h, "", email)
	denied = testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusForbidden)
	if len(denied.Result().Cookies()) != 0 {
		t.Fatal("dangling identity was authenticated")
	}
}

func assertOIDCSession(t *testing.T, response *testutil.Response, userID, email, next string) {
	t.Helper()
	var result struct {
		User UserResponse `json:"user"`
		Next string       `json:"next"`
	}
	response.JSON(&result)
	wantFields := 1
	if next != "" {
		wantFields++
	}
	if result.User.ID != userID || result.User.Email != email || result.Next != next ||
		len(response.Map()) != wantFields || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected session response: %+v", result)
	}
	published := map[string]*http.Cookie{}
	for _, cookie := range response.Result().Cookies() {
		published[cookie.Name] = cookie
	}
	for _, name := range []string{auth.AuthCookieName, auth.CSRFCookieName, auth.SessionCSRFCookieName} {
		cookie := published[name]
		if cookie == nil || cookie.SameSite != http.SameSiteStrictMode || !cookie.Secure || cookie.HttpOnly != (name == auth.AuthCookieName) {
			t.Fatalf("incorrect %s session cookie", name)
		}
	}
}

func TestOIDCConcurrentFirstBinding(t *testing.T) {
	m := newOIDCMock(t)
	h := *testHandler
	m.configure(&h)
	h.cfg = Config{AllowSignup: true}
	email := "oidc-concurrent-" + strings.ToLower(rand.Text()) + "@example.com"
	dbfx.Cleanup(t, `DELETE FROM "user" WHERE email = $1`, email)
	dbfx.Cleanup(t, "DELETE FROM user_oidc_identity WHERE issuer = $1", h.oidc.Config.Issuer)
	binding := m.start(t, &h, "", email)

	ctx := context.Background()
	discovery, err := h.oidc.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	attempt, ok := h.oidc.Attempts.Consume(time.Now(), m.authorize.Get("state"), binding.Value)
	if !ok {
		t.Fatal("failed to read OIDC attempt")
	}
	m.prepareExchange()
	id, err := discovery.Verify(ctx, "test-code", h.oidc.Config.Issuer, attempt)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		session oidcSession
		err     error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			session, err := h.createOIDCSession(ctx, id)
			results <- result{session, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil || second.err != nil {
		t.Fatalf("parallel logins failed: %v, %v", first.err, second.err)
	}
	if first.session.user.ID != second.session.user.ID || first.session.isNew == second.session.isNew {
		t.Fatal("parallel logins must share a user and exactly one signup")
	}
	if n := dbfx.Count(t, "SELECT count(*) FROM user_oidc_identity WHERE issuer = $1", h.oidc.Config.Issuer); n != 1 {
		t.Fatalf("parallel login created %d bindings", n)
	}
}

func TestOIDCRejectsDisabledAccountOnBothLookupPaths(t *testing.T) {
	m := newOIDCMock(t)
	h := *testHandler
	m.configure(&h)
	email := "oidc-disabled-" + strings.ToLower(rand.Text()) + "@example.com"
	const disabledID = "514492f7-b30f-4147-bd33-c0e8ce5d6d4f"
	if !auth.IsTemporarilyDisabledUserID(disabledID) {
		t.Skip("fixture ID is no longer on the temporary account denylist")
	}
	dbfx.User(t, "Disabled OIDC user", email, testutil.Cols{"id": parseUUID(disabledID)})
	dbfx.Exec(t, "INSERT INTO user_oidc_identity (issuer, subject, user_id) VALUES ($1, $2, $3)",
		h.oidc.Config.Issuer, "stable-subject", parseUUID(disabledID))
	dbfx.Cleanup(t, "DELETE FROM user_oidc_identity WHERE issuer = $1", h.oidc.Config.Issuer)

	for _, subject := range []string{"stable-subject", "unlinked-subject"} {
		binding := m.start(t, &h, "", email)
		m.claims["sub"] = subject
		response := testutil.Call(t, h.CompleteOIDC, m.complete(binding, "test-code")).Want(http.StatusForbidden)
		if response.Map()["code"] != "account_disabled" || len(response.Result().Cookies()) != 0 {
			t.Fatalf("disabled account was not blocked using subject %q", subject)
		}
	}
	if n := dbfx.Count(t, "SELECT count(*) FROM user_oidc_identity WHERE issuer = $1", h.oidc.Config.Issuer); n != 1 {
		t.Fatalf("rejected sign-in changed the identity binding count to %d", n)
	}
}
