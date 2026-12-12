-- SAML 2.0 Identity Provider Single Logout (SLO):
-- per-SP HTTPS slo_url, active IdP-issued SAML session index tracking bound to user_sessions,
-- and single-use LogoutRequest replay table per SP.
ALTER TABLE saml_idp_clients
    ADD COLUMN IF NOT EXISTS slo_url text CHECK (
        slo_url IS NULL
        OR (slo_url LIKE 'https://%' AND length(slo_url) <= 2048 AND strpos(slo_url, '#') = 0)
    );

CREATE TABLE IF NOT EXISTS saml_idp_sessions (
    id uuid PRIMARY KEY,
    session_hash bytea NOT NULL REFERENCES user_sessions(token_hash) ON DELETE CASCADE,
    realm_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    sp_client_id uuid NOT NULL REFERENCES saml_idp_clients(id) ON DELETE CASCADE,
    name_id text NOT NULL CHECK (length(name_id) BETWEEN 1 AND 512),
    name_id_format text NOT NULL CHECK (length(name_id_format) BETWEEN 1 AND 256),
    session_index text NOT NULL CHECK (length(session_index) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (sp_client_id, session_index),
    FOREIGN KEY (tenant_id, realm_id) REFERENCES realms(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS saml_idp_sessions_lookup_idx
    ON saml_idp_sessions (sp_client_id, name_id, session_index);

CREATE TABLE IF NOT EXISTS saml_idp_logout_replays (
    sp_client_id uuid NOT NULL REFERENCES saml_idp_clients(id) ON DELETE CASCADE,
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 256),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (sp_client_id, request_id)
);

CREATE INDEX IF NOT EXISTS saml_idp_logout_replays_expires_idx
    ON saml_idp_logout_replays (expires_at);
