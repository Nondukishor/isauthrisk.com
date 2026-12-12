-- Tamper-evident per-tenant SHA-256 hash chain on audit_events, Ed25519 checkpoint signing keys,
-- and append-only signed audit checkpoints.
--
-- Every row inserted into audit_events (including from older replicas during a rolling update) is
-- assigned a gap-free per-tenant chain_seq, prev_hash, and deterministic SHA-256 entry_hash by a
-- BEFORE INSERT trigger serialized through audit_chain_heads. Even if a privileged database owner
-- disables triggers and mutates, deletes, reorders, or rewrites rows, verification against the
-- chain and Ed25519-signed checkpoints (and any externally anchored SIEM checkpoint) detects it.

CREATE TABLE audit_chain_heads (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
    chain_seq bigint NOT NULL DEFAULT 0 CHECK (chain_seq >= 0),
    tip_hash bytea NOT NULL CHECK (octet_length(tip_hash) = 32),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION audit_entry_hash(
    p_id uuid,
    p_tenant_id uuid,
    p_chain_seq bigint,
    p_prev_hash bytea,
    p_actor_kind text,
    p_actor_id uuid,
    p_action text,
    p_resource_id uuid,
    p_recorded_at timestamptz,
    p_details jsonb
) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    v_details_text text;
    v_action_bytes bytea;
    v_details_bytes bytea;
    v_preimage text;
BEGIN
    v_details_text := COALESCE(p_details, '{}'::jsonb)::text;
    v_action_bytes := convert_to(p_action, 'UTF8');
    v_details_bytes := convert_to(v_details_text, 'UTF8');
    v_preimage :=
        'identity-audit-entry:v1' || E'\n'
        || p_id::text || E'\n'
        || p_tenant_id::text || E'\n'
        || p_chain_seq::text || E'\n'
        || encode(p_prev_hash, 'hex') || E'\n'
        || p_actor_kind || E'\n'
        || COALESCE(p_actor_id::text, '') || E'\n'
        || octet_length(v_action_bytes)::text || ':' || p_action || E'\n'
        || COALESCE(p_resource_id::text, '') || E'\n'
        || to_char(p_recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || E'\n'
        || octet_length(v_details_bytes)::text || ':' || v_details_text;
    RETURN sha256(convert_to(v_preimage, 'UTF8'));
END;
$$;

ALTER TABLE audit_events
    ADD COLUMN chain_seq bigint,
    ADD COLUMN prev_hash bytea,
    ADD COLUMN entry_hash bytea;

-- Deterministically backfill any pre-existing audit_events rows per tenant within this migration
-- transaction while keeping append-only triggers enforced afterwards.
DO $$
DECLARE
    v_tenant record;
    v_row record;
    v_seq bigint;
    v_prev bytea;
    v_hash bytea;
    v_zero constant bytea := decode('0000000000000000000000000000000000000000000000000000000000000000', 'hex');
BEGIN
    ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update;

    FOR v_tenant IN
        SELECT DISTINCT tenant_id FROM audit_events ORDER BY tenant_id
    LOOP
        v_seq := 0;
        v_prev := v_zero;
        FOR v_row IN
            SELECT id, tenant_id, actor_kind, actor_id, action, resource_id, recorded_at, details
            FROM audit_events
            WHERE tenant_id = v_tenant.tenant_id
            ORDER BY recorded_at ASC, id ASC
        LOOP
            v_seq := v_seq + 1;
            v_hash := audit_entry_hash(
                v_row.id,
                v_row.tenant_id,
                v_seq,
                v_prev,
                v_row.actor_kind,
                v_row.actor_id,
                v_row.action,
                v_row.resource_id,
                v_row.recorded_at,
                v_row.details
            );
            UPDATE audit_events
            SET chain_seq = v_seq,
                prev_hash = v_prev,
                entry_hash = v_hash
            WHERE id = v_row.id;
            v_prev := v_hash;
        END LOOP;

        INSERT INTO audit_chain_heads(tenant_id, chain_seq, tip_hash, updated_at)
        VALUES (v_tenant.tenant_id, v_seq, v_prev, now())
        ON CONFLICT (tenant_id) DO NOTHING;
    END LOOP;

    ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update;
END;
$$;

ALTER TABLE audit_events
    ALTER COLUMN chain_seq SET NOT NULL,
    ALTER COLUMN prev_hash SET NOT NULL,
    ALTER COLUMN entry_hash SET NOT NULL,
    ADD CONSTRAINT audit_events_chain_seq_positive CHECK (chain_seq >= 1),
    ADD CONSTRAINT audit_events_prev_hash_len CHECK (octet_length(prev_hash) = 32),
    ADD CONSTRAINT audit_events_entry_hash_len CHECK (octet_length(entry_hash) = 32),
    ADD CONSTRAINT audit_events_tenant_chain_seq_unique UNIQUE (tenant_id, chain_seq);

-- Protect audit_chain_heads against rollback, deletion, or arbitrary edits.
CREATE OR REPLACE FUNCTION reject_audit_head_mutation() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id = OLD.tenant_id AND NEW.chain_seq = OLD.chain_seq + 1 THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'audit_chain_heads may only advance monotonically by one';
    END IF;
    RAISE EXCEPTION 'audit_chain_heads are append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_chain_heads_monotonic
    BEFORE UPDATE ON audit_chain_heads
    FOR EACH ROW EXECUTE FUNCTION reject_audit_head_mutation();
CREATE TRIGGER audit_chain_heads_no_delete
    BEFORE DELETE ON audit_chain_heads
    FOR EACH ROW EXECUTE FUNCTION reject_audit_head_mutation();
CREATE TRIGGER audit_chain_heads_no_truncate
    BEFORE TRUNCATE ON audit_chain_heads
    FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_head_mutation();

-- BEFORE INSERT trigger named with `zz_` so it runs after `audit_events_actor_required` (which
-- rejects invalid actor_kind values before acquiring the tenant chain lock).
CREATE OR REPLACE FUNCTION chain_audit_event() RETURNS trigger AS $$
DECLARE
    v_prev_seq bigint;
    v_prev_hash bytea;
    v_zero constant bytea := decode('0000000000000000000000000000000000000000000000000000000000000000', 'hex');
BEGIN
    IF NEW.id IS NULL THEN
        NEW.id := gen_random_uuid();
    END IF;
    IF NEW.recorded_at IS NULL THEN
        NEW.recorded_at := now();
    END IF;
    IF NEW.details IS NULL THEN
        NEW.details := '{}'::jsonb;
    END IF;

    -- Serialize per-tenant chain initialization and sequence advancement within the transaction so
    -- rollbacks leave zero gaps and concurrent inserts cannot collide.
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text, 4109114));

    INSERT INTO audit_chain_heads(tenant_id, chain_seq, tip_hash, updated_at)
    VALUES (NEW.tenant_id, 0, v_zero, now())
    ON CONFLICT (tenant_id) DO NOTHING;

    SELECT chain_seq, tip_hash
      INTO v_prev_seq, v_prev_hash
      FROM audit_chain_heads
     WHERE tenant_id = NEW.tenant_id
     FOR UPDATE;

    NEW.chain_seq := v_prev_seq + 1;
    NEW.prev_hash := v_prev_hash;
    NEW.entry_hash := audit_entry_hash(
        NEW.id,
        NEW.tenant_id,
        NEW.chain_seq,
        NEW.prev_hash,
        NEW.actor_kind,
        NEW.actor_id,
        NEW.action,
        NEW.resource_id,
        NEW.recorded_at,
        NEW.details
    );

    UPDATE audit_chain_heads
       SET chain_seq = NEW.chain_seq,
           tip_hash = NEW.entry_hash,
           updated_at = now()
     WHERE tenant_id = NEW.tenant_id;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_events_zz_hash_chain
    BEFORE INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION chain_audit_event();

-- Ed25519 keys for signing tamper-evident audit checkpoints. Private seeds are sealed at rest with
-- AES-256-GCM bound to `identity-audit-signing-key:v1:{kid}`. Public keys remain permanently
-- readable so historical checkpoints stay verifiable after rotation.
CREATE TABLE audit_signing_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kid text NOT NULL UNIQUE CHECK (length(kid) BETWEEN 8 AND 64),
    encrypted_seed bytea NOT NULL CHECK (octet_length(encrypted_seed) BETWEEN 61 AND 512),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    state text NOT NULL CHECK (state IN ('active', 'retiring', 'retired')),
    created_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz
);

CREATE UNIQUE INDEX audit_signing_keys_one_active_idx
    ON audit_signing_keys(state) WHERE state = 'active';

CREATE OR REPLACE FUNCTION protect_audit_signing_keys() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.id = OLD.id
           AND NEW.kid = OLD.kid
           AND NEW.encrypted_seed = OLD.encrypted_seed
           AND NEW.public_key = OLD.public_key
           AND NEW.created_at = OLD.created_at THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'audit_signing_keys key material is immutable';
    END IF;
    RAISE EXCEPTION 'audit_signing_keys cannot be deleted';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_signing_keys_immutable
    BEFORE UPDATE ON audit_signing_keys
    FOR EACH ROW EXECUTE FUNCTION protect_audit_signing_keys();
CREATE TRIGGER audit_signing_keys_no_delete
    BEFORE DELETE ON audit_signing_keys
    FOR EACH ROW EXECUTE FUNCTION protect_audit_signing_keys();
CREATE TRIGGER audit_signing_keys_no_truncate
    BEFORE TRUNCATE ON audit_signing_keys
    FOR EACH STATEMENT EXECUTE FUNCTION protect_audit_signing_keys();

-- Append-only Ed25519-signed checkpoints binding each tenant's chain tip and linking to the
-- preceding checkpoint so truncation or full-chain rewrites are detectable against external anchors.
CREATE TABLE audit_checkpoints (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    chain_seq bigint NOT NULL CHECK (chain_seq >= 1),
    tip_hash bytea NOT NULL CHECK (octet_length(tip_hash) = 32),
    prev_checkpoint_id uuid,
    prev_checkpoint_hash bytea CHECK (prev_checkpoint_hash IS NULL OR octet_length(prev_checkpoint_hash) = 32),
    signing_kid text NOT NULL REFERENCES audit_signing_keys(kid),
    issued_at timestamptz NOT NULL DEFAULT now(),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    UNIQUE (tenant_id, id),
    CONSTRAINT audit_checkpoints_prev_shape CHECK ((prev_checkpoint_id IS NULL) = (prev_checkpoint_hash IS NULL)),
    FOREIGN KEY (tenant_id, prev_checkpoint_id) REFERENCES audit_checkpoints(tenant_id, id),
    FOREIGN KEY (tenant_id, chain_seq) REFERENCES audit_events(tenant_id, chain_seq)
);

CREATE INDEX audit_checkpoints_tenant_seq_idx
    ON audit_checkpoints(tenant_id, chain_seq DESC, issued_at DESC);

CREATE OR REPLACE FUNCTION reject_audit_checkpoint_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_checkpoints are append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_checkpoints_no_update
    BEFORE UPDATE ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION reject_audit_checkpoint_mutation();
CREATE TRIGGER audit_checkpoints_no_delete
    BEFORE DELETE ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION reject_audit_checkpoint_mutation();
CREATE TRIGGER audit_checkpoints_no_truncate
    BEFORE TRUNCATE ON audit_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_checkpoint_mutation();

-- Update SIEM event stream trigger to carry chain position/digest (`chain_digest` avoids the
-- sensitive `"hash"` redaction fragment) and classify new protocol/security audit events accurately.
CREATE OR REPLACE FUNCTION enqueue_audit_stream_event() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  v_category text;
  v_realm uuid;
  v_payload jsonb;
  v_stream record;
BEGIN
  IF NEW.action LIKE 'stream.%'
     OR NEW.action = 'hook.delivered'
     OR NEW.action = 'action.executed'
     OR NEW.action IN ('user.created', 'user.updated', 'user.deleted') THEN
    RETURN NEW;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM realm_event_streams s WHERE s.tenant_id = NEW.tenant_id AND s.enabled
  ) THEN
    RETURN NEW;
  END IF;

  IF NEW.action LIKE 'user.%'
     OR NEW.action LIKE 'credential.%'
     OR NEW.action LIKE 'invitation.%' THEN
    v_category := 'user_lifecycle';
  ELSIF NEW.action LIKE 'security%'
     OR NEW.action LIKE 'password.%'
     OR NEW.action LIKE 'lockout.%'
     OR NEW.action LIKE 'signing_key.%'
     OR NEW.action LIKE 'audit.%'
     OR NEW.action = 'token.refresh_replay'
     OR NEW.action = 'hook.paused' THEN
    v_category := 'security';
  ELSIF NEW.action LIKE 'session.%'
     OR NEW.action LIKE 'mfa.%'
     OR NEW.action LIKE 'oauth.%'
     OR NEW.action LIKE 'token.%'
     OR NEW.action LIKE 'passwordless.%'
     OR NEW.action LIKE 'kerberos.%'
     OR NEW.action LIKE 'broker.%'
     OR NEW.action LIKE 'saml.%'
     OR NEW.action LIKE 'saml_idp.%'
     OR NEW.action LIKE 'login.%'
     OR NEW.action LIKE 'first_broker_login.%'
     OR NEW.action LIKE 'required_action.%'
     OR NEW.action LIKE 'recovery.%'
     OR NEW.action LIKE 'passkey.%' THEN
    v_category := 'authentication';
  ELSE
    v_category := 'management';
  END IF;

  IF NEW.details ? 'realm_id'
     AND (NEW.details->>'realm_id') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    v_realm := (NEW.details->>'realm_id')::uuid;
  END IF;
  IF v_realm IS NULL AND NEW.actor_id IS NOT NULL THEN
    SELECT u.realm_id INTO v_realm FROM users u WHERE u.tenant_id = NEW.tenant_id AND u.id = NEW.actor_id;
  END IF;
  IF v_realm IS NULL AND NEW.resource_id IS NOT NULL THEN
    SELECT COALESCE(
      (SELECT u.realm_id FROM users u WHERE u.tenant_id = NEW.tenant_id AND u.id = NEW.resource_id),
      (SELECT r.id FROM realms r WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.resource_id)
    ) INTO v_realm;
  END IF;

  v_payload := jsonb_build_object(
    'audit_id', NEW.id,
    'chain_seq', NEW.chain_seq,
    'chain_digest', encode(NEW.entry_hash, 'hex'),
    'action', NEW.action,
    'actor_kind', NEW.actor_kind,
    'actor_id', NEW.actor_id,
    'resource_id', NEW.resource_id,
    'recorded_at', to_char(NEW.recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'details', redact_stream_jsonb(NEW.details)
  );
  IF octet_length(v_payload::text) > 16384 THEN
    v_payload := jsonb_set(v_payload, '{details}', '{"truncated": true}'::jsonb);
  END IF;

  FOR v_stream IN
    SELECT s.id
      FROM realm_event_streams s
      JOIN realms r ON r.id = s.realm_id AND r.tenant_id = s.tenant_id AND r.enabled
     WHERE s.tenant_id = NEW.tenant_id
       AND (v_realm IS NULL OR s.realm_id = v_realm)
       AND s.enabled
       AND v_category = ANY(s.categories)
  LOOP
    INSERT INTO stream_deliveries(id, tenant_id, stream_id, category, event_type, payload)
    VALUES (gen_random_uuid(), NEW.tenant_id, v_stream.id, v_category, left(NEW.action, 100), v_payload);
  END LOOP;

  RETURN NEW;
END;
$$;
