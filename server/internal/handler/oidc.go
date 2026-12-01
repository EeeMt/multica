package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/multica-ai/multica/server/internal/analytics"
	"github.com/multica-ai/multica/server/internal/auth"
	obsmetrics "github.com/multica-ai/multica/server/internal/metrics"
)

const oidcBindingCookie = "multica_oidc_binding"

func (h *Handler) checkOIDCRequest(w http.ResponseWriter, r *http.Request, payload any) bool {
	w.Header().Set("Cache-Control", "no-store")
	if h.oidc == nil {
		writeErrorCode(w, http.StatusNotFound, "oidc_unavailable", "OIDC login is unavailable")
		return false
	}
	if r.Header.Get("Origin") != h.oidc.Config.Origin {
		writeErrorCode(w, http.StatusForbidden, "oidc_invalid_origin", "Invalid login origin")
		return false
	}
	const maxBody = 16 << 10
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody || !bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) || json.Unmarshal(body, payload) != nil {
		writeErrorCode(w, http.StatusBadRequest, "oidc_invalid_attempt", "Invalid login attempt")
		return false
	}
	return true
}

func oidcNext(raw string) string {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") ||
		strings.ContainsRune(raw, '\\') || strings.IndexFunc(raw, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return ""
	}
	if parsed, err := url.Parse(raw); err != nil || parsed.Host != "" {
		return ""
	}
	return raw
}

func (h *Handler) StartOIDC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Next string `json:"next"`
	}
	if !h.checkOIDCRequest(w, r, &req) {
		return
	}
	discovery, err := h.oidc.Discover(r.Context())
	if err != nil {
		writeOIDCError(w, r, "discovery", err)
		return
	}
	state, attempt, ok := h.oidc.Attempts.Start(time.Now(), oidcNext(req.Next))
	if !ok {
		writeErrorCode(w, http.StatusServiceUnavailable, "oidc_retry_later", "Try signing in again later")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcBindingCookie, Value: attempt.Binding, Path: "/auth/oidc",
		HttpOnly: true, Secure: strings.HasPrefix(h.oidc.Config.Origin, "https://"),
		SameSite: http.SameSiteLaxMode, MaxAge: int(auth.OIDCAttemptTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]string{"authorization_url": discovery.AuthorizationURL(state, attempt)})
}

func (h *Handler) CompleteOIDC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code  string `json:"code"`
		State string `json:"state"`
	}
	if !h.checkOIDCRequest(w, r, &req) {
		return
	}
	binding, err := r.Cookie(oidcBindingCookie)
	if err != nil || strings.TrimSpace(req.Code) == "" {
		writeErrorCode(w, http.StatusBadRequest, "oidc_invalid_attempt", "Invalid login attempt")
		return
	}
	attempt, ok := h.oidc.Attempts.Consume(time.Now(), req.State, binding.Value)
	if !ok {
		writeErrorCode(w, http.StatusBadRequest, "oidc_invalid_attempt", "Invalid login attempt")
		return
	}
	discovery, err := h.oidc.Discover(r.Context())
	if err != nil {
		writeOIDCError(w, r, "discovery", err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), auth.OIDCUpstreamTimeout)
	defer cancel()
	identity, err := discovery.Verify(ctx, req.Code, h.oidc.Config.Issuer, attempt)
	if err != nil {
		writeOIDCError(w, r, "verification", err)
		return
	}
	session, err := h.createOIDCSession(ctx, identity)
	if err != nil {
		writeOIDCError(w, r, "account", err)
		return
	}
	for _, cookie := range session.cookies {
		http.SetCookie(w, cookie)
	}
	if h.CFSigner != nil {
		for _, cookie := range h.CFSigner.SignedCookies(time.Now().Add(auth.AuthTokenTTL())) {
			http.SetCookie(w, cookie)
		}
	}
	if session.isNew {
		event := analytics.Signup(uuidToString(session.user.ID), session.user.Email, signupSourceFromRequest(r))
		event.Properties["auth_method"] = "oidc"
		obsmetrics.RecordEvent(h.Analytics, h.Metrics, event)
	}
	writeJSON(w, http.StatusOK, struct {
		User UserResponse `json:"user"`
		Next string       `json:"next,omitempty"`
	}{h.userToResponse(session.user), attempt.Next})
}

func writeOIDCError(w http.ResponseWriter, r *http.Request, stage string, err error) {
	if writeLoginActionableError(w, err) {
		return
	}
	switch {
	case errors.Is(err, auth.ErrAccessNotAllowed):
		writeErrorCode(w, http.StatusForbidden, auth.AccessNotAllowedCode, auth.AccessNotAllowedError)
	case errors.Is(err, auth.ErrOIDCVerification):
		writeErrorCode(w, http.StatusBadRequest, "oidc_verification_failed", "OIDC verification failed")
	case errors.Is(err, auth.ErrOIDCEmailUnverified):
		writeErrorCode(w, http.StatusForbidden, "oidc_email_unverified", "OIDC email must be verified")
	case errors.Is(err, errOIDCAccountConflict):
		writeErrorCode(w, http.StatusForbidden, "oidc_account_conflict", "OIDC account conflict")
	case errors.Is(err, auth.ErrOIDCProviderUnavailable):
		slog.Warn("OIDC login failed", "stage", stage, "request_id", middleware.GetReqID(r.Context()), "category", "provider_unavailable")
		writeErrorCode(w, http.StatusBadGateway, "oidc_provider_unavailable", "OIDC provider unavailable")
	default:
		slog.Error("OIDC login failed", "stage", stage, "request_id", middleware.GetReqID(r.Context()), "category", "internal")
		writeError(w, http.StatusInternalServerError, "Could not complete OIDC login")
	}
}
