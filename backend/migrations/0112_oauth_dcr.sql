-- OAuth 2.0 Dynamic Client Registration (RFC 7591) & Client Configuration Management (RFC 7592):
-- deny-by-default per-realm DCR policy, hashed Initial Access Tokens (IATs), and hashed
-- Registration Access Tokens (RATs) scoped strictly to dynamically registered clients.
CREATE TABLE IF NOT EXISTS realm_dcr_policies (
    realm_id uuid PRIMARY KEY REFERENCES realms(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL,
    enabled boolean NOT NULL DEFAULT false,
    require_initial_access_token boolean NOT NULL DEFAULT true,
    max_clients integer NOT NULL DEFAULT 100 CHECK (max_clients BETWEEN 1 AND 10000),
    allowed_redirect_hosts text[] NOT NULL DEFAULT ARRAY[]::text[],
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, realm_id) REFERENCES realms(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS oauth_dcr_initial_tokens (
    id uuid PRIMARY KEY,
    realm_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 200),
    max_uses integer NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
    uses integer NOT NULL DEFAULT 0 CHECK (uses >= 0 AND uses <= max_uses),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, realm_id) REFERENCES realms(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS oauth_dcr_initial_tokens_realm_idx
    ON oauth_dcr_initial_tokens (realm_id, expires_at);

ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS dynamically_registered boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS registration_access_token_hash bytea
        CHECK (registration_access_token_hash IS NULL OR octet_length(registration_access_token_hash) = 32),
    ADD COLUMN IF NOT EXISTS dcr_client_name text
        CHECK (dcr_client_name IS NULL OR length(dcr_client_name) <= 200),
    ADD CONSTRAINT oauth_clients_dcr_rat_requires_dynamic CHECK (
        registration_access_token_hash IS NULL OR dynamically_registered
    );

CREATE UNIQUE INDEX IF NOT EXISTS oauth_clients_rat_hash_unique
    ON oauth_clients (registration_access_token_hash)
    WHERE registration_access_token_hash IS NOT NULL;
