-- rolling-safe
-- PostgreSQL Row-Level Security (RLS) defense-in-depth for core multi-tenant identity,
-- authorization, OAuth, session, and audit tables.
--
-- Enforcement is opt-in per transaction via `SET LOCAL app.rls_enforced = 'true'` together with
-- `SET LOCAL app.tenant_id = '<uuid>'` (and optional `SET LOCAL app.realm_id = '<uuid>'`), or
-- globally for a dedicated application database role via:
--   ALTER ROLE identity_app SET app.rls_enforced = 'true';
-- When `app.rls_enforced` is unset/false, background cross-tenant workers and unauthenticated
-- lookup queries continue to function without breaking existing sessions.

CREATE OR REPLACE FUNCTION app_rls_enforced() RETURNS boolean AS $$
    SELECT COALESCE(NULLIF(current_setting('app.rls_enforced', true), '')::boolean, false);
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION app_current_tenant_id() RETURNS uuid AS $$
    SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid;
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION app_current_realm_id() RETURNS uuid AS $$
    SELECT NULLIF(current_setting('app.realm_id', true), '')::uuid;
$$ LANGUAGE sql STABLE;

-- Tables with both tenant_id and non-null realm_id
DO $$
DECLARE
    tbl text;
    tables_tenant_realm text[] := ARRAY[
        'users',
        'organizations',
        'groups',
        'roles',
        'memberships',
        'role_assignments',
        'group_members',
        'group_role_assignments',
        'oauth_codes',
        'oauth_tokens',
        'oauth_consents',
        'user_sessions'
    ];
BEGIN
    FOREACH tbl IN ARRAY tables_tenant_realm LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_realm_isolation ON %I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_realm_isolation ON %I
                USING (
                    NOT app_rls_enforced()
                    OR (
                        app_current_tenant_id() IS NOT NULL
                        AND tenant_id = app_current_tenant_id()
                        AND (app_current_realm_id() IS NULL OR realm_id = app_current_realm_id())
                    )
                )
                WITH CHECK (
                    NOT app_rls_enforced()
                    OR (
                        app_current_tenant_id() IS NOT NULL
                        AND tenant_id = app_current_tenant_id()
                        AND (app_current_realm_id() IS NULL OR realm_id = app_current_realm_id())
                    )
                )',
            tbl
        );
    END LOOP;
END $$;

-- Tables with tenant_id and nullable/no realm_id
DO $$
DECLARE
    tbl text;
    tables_tenant_only text[] := ARRAY[
        'audit_events',
        'tenant_provisioning_tokens'
    ];
BEGIN
    FOREACH tbl IN ARRAY tables_tenant_only LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I
                USING (
                    NOT app_rls_enforced()
                    OR (
                        app_current_tenant_id() IS NOT NULL
                        AND tenant_id = app_current_tenant_id()
                    )
                )
                WITH CHECK (
                    NOT app_rls_enforced()
                    OR (
                        app_current_tenant_id() IS NOT NULL
                        AND tenant_id = app_current_tenant_id()
                    )
                )',
            tbl
        );
    END LOOP;
END $$;

-- oauth_clients is scoped by realm_id (which maps to realms.tenant_id)
ALTER TABLE oauth_clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE oauth_clients FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS realm_isolation ON oauth_clients;
CREATE POLICY realm_isolation ON oauth_clients
    USING (
        NOT app_rls_enforced()
        OR (
            app_current_tenant_id() IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM realms r
                 WHERE r.id = oauth_clients.realm_id
                   AND r.tenant_id = app_current_tenant_id()
            )
            AND (app_current_realm_id() IS NULL OR oauth_clients.realm_id = app_current_realm_id())
        )
    )
    WITH CHECK (
        NOT app_rls_enforced()
        OR (
            app_current_tenant_id() IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM realms r
                 WHERE r.id = oauth_clients.realm_id
                   AND r.tenant_id = app_current_tenant_id()
            )
            AND (app_current_realm_id() IS NULL OR oauth_clients.realm_id = app_current_realm_id())
        )
    );
