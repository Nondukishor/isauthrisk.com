-- rolling-safe
-- Tenant-scoped provisioning tokens for `/v1/*` and SCIM routes, reducing reliance on the global operator bearer.

CREATE TABLE IF NOT EXISTS tenant_provisioning_tokens (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (char_length(trim(name)) BETWEEN 1 AND 128),
    token_prefix text NOT NULL CHECK (char_length(token_prefix) BETWEEN 8 AND 32),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    scopes text[] NOT NULL CHECK (cardinality(scopes) >= 1),
    created_by_user_id uuid NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz NULL,
    last_used_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS tenant_provisioning_tokens_tenant_created_idx
    ON tenant_provisioning_tokens (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS tenant_provisioning_tokens_active_hash_idx
    ON tenant_provisioning_tokens (token_hash)
    WHERE revoked_at IS NULL;
