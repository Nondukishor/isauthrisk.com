-- SAML 2.0 Identity Provider extensions:
-- SP signing certificates for Redirect/POST AuthnRequest verification, opt-in AttributeStatement
-- claims, opt-in IdP-initiated SSO, and browser-bound single-use pending SSO requests.
ALTER TABLE saml_idp_clients
    ADD COLUMN IF NOT EXISTS sp_signing_cert_pem text,
    ADD COLUMN IF NOT EXISTS want_authn_requests_signed boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS include_attributes boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS idp_initiated_sso_enabled boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT saml_idp_clients_signed_requires_cert CHECK (
        NOT want_authn_requests_signed OR sp_signing_cert_pem IS NOT NULL
    );

CREATE TABLE IF NOT EXISTS saml_idp_pending_requests (
    id uuid PRIMARY KEY,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash) = 32),
    realm_id uuid NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    sp_client_id uuid NOT NULL REFERENCES saml_idp_clients(id) ON DELETE CASCADE,
    request_id text,
    relay_state text CHECK (relay_state IS NULL OR length(relay_state) <= 1024),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);

CREATE INDEX IF NOT EXISTS saml_idp_pending_requests_expires_idx
    ON saml_idp_pending_requests (expires_at);
