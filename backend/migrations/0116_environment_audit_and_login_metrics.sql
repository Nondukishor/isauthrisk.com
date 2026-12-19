-- rolling-safe
-- Scope audit events and daily failed-login counters by environment (realm_id).

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS realm_id uuid;

CREATE INDEX IF NOT EXISTS audit_events_tenant_realm_recorded_idx
    ON audit_events (tenant_id, realm_id, recorded_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS realm_daily_login_failures (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    realm_id uuid NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    activity_date date NOT NULL,
    failures bigint NOT NULL DEFAULT 0 CHECK (failures >= 0),
    PRIMARY KEY (tenant_id, realm_id, activity_date)
);

-- Populate audit_events.realm_id automatically on insert when not provided by the caller,
-- without modifying `details` or affecting the per-tenant audit hash chain.
CREATE OR REPLACE FUNCTION infer_audit_event_realm_id() RETURNS trigger AS $$
DECLARE
    v_detail_realm uuid;
    v_text text;
BEGIN
    IF NEW.realm_id IS NOT NULL THEN
        RETURN NEW;
    END IF;

    v_text := NULLIF(NEW.details->>'realm_id', '');
    IF v_text IS NOT NULL AND v_text ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        v_detail_realm := v_text::uuid;
        SELECT r.id INTO NEW.realm_id
          FROM realms r
         WHERE r.id = v_detail_realm AND r.tenant_id = NEW.tenant_id;
        IF NEW.realm_id IS NOT NULL THEN
            RETURN NEW;
        END IF;
    END IF;

    IF NEW.actor_id IS NOT NULL THEN
        SELECT u.realm_id INTO NEW.realm_id
          FROM users u
         WHERE u.tenant_id = NEW.tenant_id AND u.id = NEW.actor_id;
        IF NEW.realm_id IS NOT NULL THEN
            RETURN NEW;
        END IF;
    END IF;

    IF NEW.resource_id IS NOT NULL THEN
        SELECT u.realm_id INTO NEW.realm_id
          FROM users u
         WHERE u.tenant_id = NEW.tenant_id AND u.id = NEW.resource_id;
        IF NEW.realm_id IS NOT NULL THEN
            RETURN NEW;
        END IF;

        SELECT o.realm_id INTO NEW.realm_id
          FROM organizations o
         WHERE o.tenant_id = NEW.tenant_id AND o.id = NEW.resource_id;
        IF NEW.realm_id IS NOT NULL THEN
            RETURN NEW;
        END IF;

        SELECT c.realm_id INTO NEW.realm_id
          FROM oauth_clients c
          JOIN realms r ON r.id = c.realm_id
         WHERE r.tenant_id = NEW.tenant_id AND c.id = NEW.resource_id;
        IF NEW.realm_id IS NOT NULL THEN
            RETURN NEW;
        END IF;

        SELECT ro.realm_id INTO NEW.realm_id
          FROM roles ro
         WHERE ro.tenant_id = NEW.tenant_id AND ro.id = NEW.resource_id;
        IF NEW.realm_id IS NOT NULL THEN
            RETURN NEW;
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_events_a_infer_realm_id ON audit_events;
CREATE TRIGGER audit_events_a_infer_realm_id
    BEFORE INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION infer_audit_event_realm_id();
