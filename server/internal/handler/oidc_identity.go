package handler

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/multica-ai/multica/server/internal/auth"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

var errOIDCAccountConflict = errors.New("OIDC account conflict")

type oidcSession struct {
	user    db.User
	isNew   bool
	cookies []*http.Cookie
}

func (h *Handler) createOIDCSession(ctx context.Context, identity auth.OIDCIdentity) (oidcSession, error) {
	session, err := h.createOIDCSessionTx(ctx, identity)
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) && dbErr.Code == "23505" {
		switch dbErr.ConstraintName {
		case "user_oidc_identity_subject_index", "user_oidc_identity_user_index", "user_email_key":
			return h.createOIDCSessionTx(ctx, identity)
		}
	}
	return session, err
}

func (h *Handler) createOIDCSessionTx(ctx context.Context, identity auth.OIDCIdentity) (oidcSession, error) {
	tx, err := h.TxStarter.Begin(ctx)
	if err != nil {
		return oidcSession{}, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := h.Queries.WithTx(tx)

	binding, err := q.GetOIDCIdentity(ctx, db.GetOIDCIdentityParams{Issuer: identity.Issuer, Subject: identity.Subject})
	var session oidcSession
	switch {
	case err == nil:
		session.user, err = q.GetUser(ctx, binding.UserID)
		if isNotFound(err) {
			return oidcSession{}, errOIDCAccountConflict
		}
		if err != nil {
			return oidcSession{}, err
		}
		if err := auth.CheckAccountAccess(ctx, uuidToString(session.user.ID), session.user.Email); err != nil {
			return oidcSession{}, err
		}
	case isNotFound(err):
		email, err := identity.VerifiedEmail(ctx)
		if err != nil {
			return oidcSession{}, err
		}
		if !auth.IsEmailAccessAllowed(email) {
			return oidcSession{}, auth.ErrAccessNotAllowed
		}
		session.user, session.isNew, err = h.findOrCreateUserWithQueries(ctx, q, email)
		if err != nil {
			return oidcSession{}, err
		}
		other, err := q.GetUserOIDCIdentity(ctx, db.GetUserOIDCIdentityParams{UserID: session.user.ID, Issuer: identity.Issuer})
		switch {
		case err == nil && other.Subject != identity.Subject:
			return oidcSession{}, errOIDCAccountConflict
		case isNotFound(err):
			inserted, err := q.CreateOIDCIdentity(ctx, db.CreateOIDCIdentityParams{UserID: session.user.ID, Issuer: identity.Issuer, Subject: identity.Subject})
			if err != nil {
				return oidcSession{}, err
			}
			if inserted == 0 {
				return oidcSession{}, errOIDCAccountConflict
			}
		case err != nil:
			return oidcSession{}, err
		}
	default:
		return oidcSession{}, err
	}
	token, err := h.issueJWT(session.user)
	if err != nil {
		return oidcSession{}, err
	}
	session.cookies, err = auth.AuthCookies(token)
	if err != nil {
		return oidcSession{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return oidcSession{}, err
	}
	return session, nil
}
