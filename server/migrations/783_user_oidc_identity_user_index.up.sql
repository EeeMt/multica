CREATE UNIQUE INDEX CONCURRENTLY user_oidc_identity_user_index ON user_oidc_identity (user_id, issuer);
