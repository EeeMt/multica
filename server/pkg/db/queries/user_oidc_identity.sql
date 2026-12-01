-- name: GetOIDCIdentity :one
SELECT * FROM user_oidc_identity WHERE issuer = $1 AND subject = $2;

-- name: GetUserOIDCIdentity :one
SELECT * FROM user_oidc_identity WHERE user_id = $1 AND issuer = $2;

-- name: CreateOIDCIdentity :execrows
-- Coordinate with account deletion's FOR UPDATE before creating a binding.
INSERT INTO user_oidc_identity (issuer, subject, user_id)
SELECT sqlc.arg(issuer)::text, sqlc.arg(subject)::text, id
FROM "user"
WHERE id = sqlc.arg(user_id) AND deleted_at IS NULL
FOR KEY SHARE;

-- name: DeleteOIDCIdentitiesByUser :exec
DELETE FROM user_oidc_identity WHERE user_id = $1;
