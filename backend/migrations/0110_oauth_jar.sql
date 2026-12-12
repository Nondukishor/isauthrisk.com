-- OAuth 2.0 JWT-Secured Authorization Requests (JAR, RFC 9101):
-- per-client requirement, realm policy toggle, PAR JAR provenance, and single-use jti replay store.
ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS require_signed_request_object boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT oauth_clients_jar_requires_jwks CHECK (
        NOT require_signed_request_object OR jwks IS NOT NULL
    );

ALTER TABLE realm_client_policies
    ADD COLUMN IF NOT EXISTS require_jar boolean NOT NULL DEFAULT false;

ALTER TABLE oauth_pushed_requests
    ADD COLUMN IF NOT EXISTS jar_verified boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS oauth_jar_replays (
    realm_id uuid NOT NULL,
    client_pk uuid NOT NULL,
    jti_hash bytea NOT NULL CHECK (octet_length(jti_hash) = 32),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (realm_id, client_pk, jti_hash),
    FOREIGN KEY (realm_id, client_pk) REFERENCES oauth_clients(realm_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS oauth_jar_replays_expires_idx
    ON oauth_jar_replays (expires_at);
