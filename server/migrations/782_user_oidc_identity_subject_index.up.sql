CREATE UNIQUE INDEX CONCURRENTLY user_oidc_identity_subject_index ON user_oidc_identity (issuer, subject);
