//! SeaORM migration wrapper over the forward-only PostgreSQL SQL migrations in `backend/migrations/`.

use sea_orm::{DatabaseConnection, DbBackend, Statement};
pub use sea_orm_migration::prelude::*;

/// Static metadata and SQL payload for one forward-only PostgreSQL migration.
#[derive(Clone, Copy, Debug)]
pub struct SqlMigrationSpec {
    pub version: i64,
    pub name: &'static str,
    pub description: &'static str,
    pub sql: &'static str,
}

macro_rules! sql_migration {
    ($version:expr, $stem:literal, $desc:literal) => {
        SqlMigrationSpec {
            version: $version,
            name: $stem,
            description: $desc,
            sql: include_str!(concat!("../../../migrations/", $stem, ".sql")),
        }
    };
}

/// Complete ordered sequence of forward-only PostgreSQL migrations (`0001` through `0114`).
pub const MIGRATIONS: &[SqlMigrationSpec] = &[
    sql_migration!(1, "0001_core", "core"),
    sql_migration!(2, "0002_sessions", "sessions"),
    sql_migration!(3, "0003_oauth", "oauth"),
    sql_migration!(4, "0004_oidc", "oidc"),
    sql_migration!(5, "0005_oidc_interop", "oidc interop"),
    sql_migration!(6, "0006_browser_consent_clients", "browser consent clients"),
    sql_migration!(7, "0007_mfa_security", "mfa security"),
    sql_migration!(8, "0008_webauthn_passkeys", "webauthn passkeys"),
    sql_migration!(
        9,
        "0009_authentication_assurance",
        "authentication assurance"
    ),
    sql_migration!(10, "0010_stepup_session_binding", "stepup session binding"),
    sql_migration!(11, "0011_signing_keys", "signing keys"),
    sql_migration!(
        12,
        "0012_federation_required_actions",
        "federation required actions"
    ),
    sql_migration!(13, "0013_external_oidc", "external oidc"),
    sql_migration!(14, "0014_saml_federation", "saml federation"),
    sql_migration!(15, "0015_saml_replay", "saml replay"),
    sql_migration!(16, "0016_saml_slo", "saml slo"),
    sql_migration!(
        17,
        "0017_protocol_tenant_constraints",
        "protocol tenant constraints"
    ),
    sql_migration!(18, "0018_rsa_signing_keys", "rsa signing keys"),
    sql_migration!(19, "0019_groups_composite_roles", "groups composite roles"),
    sql_migration!(
        20,
        "0020_oidc_broker_binding_logout",
        "oidc broker binding logout"
    ),
    sql_migration!(21, "0021_ldap_federation", "ldap federation"),
    sql_migration!(22, "0022_saml_browser_binding", "saml browser binding"),
    sql_migration!(23, "0023_saml_sessions_slo", "saml sessions slo"),
    sql_migration!(24, "0024_authentication_flows", "authentication flows"),
    sql_migration!(25, "0025_admin_console", "admin console"),
    sql_migration!(26, "0026_kerberos", "kerberos"),
    sql_migration!(27, "0027_client_scopes", "client scopes"),
    sql_migration!(28, "0028_scim", "scim"),
    sql_migration!(29, "0029_oauth_par", "oauth par"),
    sql_migration!(30, "0030_oauth_device", "oauth device"),
    sql_migration!(31, "0031_dpop", "dpop"),
    sql_migration!(32, "0032_ciba", "ciba"),
    sql_migration!(33, "0033_oauth_exchange", "oauth exchange"),
    sql_migration!(34, "0034_rp_logout", "rp logout"),
    sql_migration!(35, "0035_audit_actor", "audit actor"),
    sql_migration!(36, "0036_authentication_epoch", "authentication epoch"),
    sql_migration!(37, "0037_mfa_step_up_session", "mfa step up session"),
    sql_migration!(
        38,
        "0038_self_service_onboarding",
        "self service onboarding"
    ),
    sql_migration!(39, "0039_workspace_owner_realms", "workspace owner realms"),
    sql_migration!(40, "0040_subscription_dashboard", "subscription dashboard"),
    sql_migration!(41, "0041_realm_environments", "realm environments"),
    sql_migration!(42, "0042_application_revision", "application revision"),
    sql_migration!(43, "0043_application_deletion", "application deletion"),
    sql_migration!(44, "0044_buyer_audit_read", "buyer audit read"),
    sql_migration!(
        45,
        "0045_workspace_organization_management",
        "workspace organization management"
    ),
    sql_migration!(46, "0046_workspace_auth_policy", "workspace auth policy"),
    sql_migration!(47, "0047_realm_login_branding", "realm login branding"),
    sql_migration!(48, "0048_tenant_security_policy", "tenant security policy"),
    sql_migration!(49, "0049_scoped_login_branding", "scoped login branding"),
    sql_migration!(50, "0050_buyer_oidc_connections", "buyer oidc connections"),
    sql_migration!(51, "0051_login_branding_logo", "login branding logo"),
    sql_migration!(
        52,
        "0052_verified_custom_domains",
        "verified custom domains"
    ),
    sql_migration!(53, "0053_buyer_email_login", "buyer email login"),
    sql_migration!(54, "0054_subscription_tiers", "subscription tiers"),
    sql_migration!(55, "0055_paddle_billing", "paddle billing"),
    sql_migration!(56, "0056_activity_analytics", "activity analytics"),
    sql_migration!(
        57,
        "0057_realm_environment_choices",
        "realm environment choices"
    ),
    sql_migration!(
        58,
        "0058_buyer_workspaces_environments",
        "buyer workspaces environments"
    ),
    sql_migration!(
        59,
        "0059_session_cookie_rotation",
        "session cookie rotation"
    ),
    sql_migration!(60, "0060_mfa_recovery_codes", "mfa recovery codes"),
    sql_migration!(61, "0061_email_mfa", "email mfa"),
    sql_migration!(
        62,
        "0062_self_requested_required_actions",
        "self requested required actions"
    ),
    sql_migration!(63, "0063_application_catalog", "application catalog"),
    sql_migration!(64, "0064_realm_hooks", "realm hooks"),
    sql_migration!(65, "0065_password_policy", "password policy"),
    sql_migration!(66, "0066_passwordless_email", "passwordless email"),
    sql_migration!(67, "0067_social_connections", "social connections"),
    sql_migration!(68, "0068_user_invitations", "user invitations"),
    sql_migration!(
        69,
        "0069_environment_identity_scope",
        "environment identity scope"
    ),
    sql_migration!(
        70,
        "0070_identity_realm_compat_fixes",
        "identity realm compat fixes"
    ),
    sql_migration!(71, "0071_realm_forms", "realm forms"),
    sql_migration!(
        72,
        "0072_hook_delivery_reliability",
        "hook delivery reliability"
    ),
    sql_migration!(73, "0073_realm_code_actions", "realm code actions"),
    sql_migration!(74, "0074_event_streams", "event streams"),
    sql_migration!(75, "0075_backchannel_logout", "backchannel logout"),
    sql_migration!(
        76,
        "0076_email_templates_and_provider",
        "email templates and provider"
    ),
    sql_migration!(77, "0077_user_metadata", "user metadata"),
    sql_migration!(
        78,
        "0078_branding_assets_and_overrides",
        "branding assets and overrides"
    ),
    sql_migration!(
        79,
        "0079_workspace_owner_branding_permission",
        "workspace owner branding permission"
    ),
    sql_migration!(
        80,
        "0080_oauth_client_lifetimes_and_cc",
        "oauth client lifetimes and cc"
    ),
    sql_migration!(
        81,
        "0081_pending_email_and_ergonomics",
        "pending email and ergonomics"
    ),
    sql_migration!(82, "0082_authorization_services", "authorization services"),
    sql_migration!(83, "0083_saml_idp_clients", "saml idp clients"),
    sql_migration!(84, "0084_client_private_key_jwt", "client private key jwt"),
    sql_migration!(85, "0085_client_secret_rotation", "client secret rotation"),
    sql_migration!(86, "0086_user_impersonation", "user impersonation"),
    sql_migration!(87, "0087_realm_client_policies", "realm client policies"),
    sql_migration!(
        88,
        "0088_client_jwks_uri_and_secret_jwt",
        "client jwks uri and secret jwt"
    ),
    sql_migration!(89, "0089_login_themes", "login themes"),
    sql_migration!(90, "0090_account_console_client", "account console client"),
    sql_migration!(
        91,
        "0091_app_permissions_user_admin",
        "app permissions user admin"
    ),
    sql_migration!(
        92,
        "0092_app_permissions_realm_tenant_fk",
        "app permissions realm tenant fk"
    ),
    sql_migration!(93, "0093_dynamic_client_scopes", "dynamic client scopes"),
    sql_migration!(
        94,
        "0094_external_token_exchange",
        "external token exchange"
    ),
    sql_migration!(95, "0095_login_theme_v2", "login theme v2"),
    sql_migration!(96, "0096_federated_client_auth", "federated client auth"),
    sql_migration!(97, "0097_spiffe_client_auth", "spiffe client auth"),
    sql_migration!(98, "0098_kubernetes_client_auth", "kubernetes client auth"),
    sql_migration!(99, "0099_transient_broker_users", "transient broker users"),
    sql_migration!(100, "0100_client_types", "client types"),
    sql_migration!(101, "0101_oid4vci", "oid4vci"),
    sql_migration!(102, "0102_lifecycle_workflows", "lifecycle workflows"),
    sql_migration!(
        103,
        "0103_fine_grained_admin_authz",
        "fine grained admin authz"
    ),
    sql_migration!(104, "0104_declarative_ui_schemas", "declarative ui schemas"),
    sql_migration!(105, "0105_docker_registry_v2", "docker registry v2"),
    sql_migration!(106, "0106_token_exchange_v1", "token exchange v1"),
    sql_migration!(107, "0107_login_v1_layout", "login v1 layout"),
    sql_migration!(
        108,
        "0108_instagram_social_preset",
        "instagram social preset"
    ),
    sql_migration!(109, "0109_http_rate_limits", "http rate limits"),
    sql_migration!(110, "0110_oauth_jar", "oauth jar"),
    sql_migration!(111, "0111_saml_idp_hardening", "saml idp hardening"),
    sql_migration!(112, "0112_oauth_dcr", "oauth dcr"),
    sql_migration!(113, "0113_saml_idp_slo", "saml idp slo"),
    sql_migration!(114, "0114_audit_integrity", "audit integrity"),
    sql_migration!(
        115,
        "0115_totp_enrollment_attempts",
        "totp enrollment attempts"
    ),
    sql_migration!(
        116,
        "0116_environment_audit_and_login_metrics",
        "environment audit and login metrics"
    ),
    sql_migration!(
        117,
        "0117_tenant_provisioning_tokens",
        "tenant provisioning tokens"
    ),
    sql_migration!(
        118,
        "0118_row_level_security",
        "postgresql row level security"
    ),
];

struct SqlMigration(SqlMigrationSpec);

impl MigrationName for SqlMigration {
    fn name(&self) -> &str {
        self.0.name
    }
}

#[sea_orm_migration::async_trait::async_trait]
impl MigrationTrait for SqlMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(self.0.sql)
            .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(format!(
            "forward-only migration {} cannot be downgraded",
            self.0.name
        )))
    }
}

pub struct Migrator;

#[sea_orm_migration::async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        MIGRATIONS
            .iter()
            .copied()
            .map(|spec| Box::new(SqlMigration(spec)) as Box<dyn MigrationTrait>)
            .collect()
    }
}

/// Look up a migration version number from its SeaORM migration name (e.g. `0001_core` -> `Some(1)`).
pub fn version_from_name(name: &str) -> Option<i64> {
    name.split('_').next()?.parse::<i64>().ok()
}

/// Apply all pending SeaORM migrations, seamlessly adopting history from any pre-existing
/// legacy `_sqlx_migrations` table so existing databases never replay already-applied DDL.
pub async fn migrate_up(db: &DatabaseConnection) -> Result<(), DbErr> {
    adopt_legacy_sqlx_migrations(db).await?;
    Migrator::up(db, None).await
}

async fn adopt_legacy_sqlx_migrations(db: &DatabaseConnection) -> Result<(), DbErr> {
    let has_legacy = db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '_sqlx_migrations') AS exists_flag",
        ))
        .await?
        .and_then(|r| r.try_get::<bool>("", "exists_flag").ok())
        .unwrap_or(false);

    if !has_legacy {
        return Ok(());
    }

    let has_seaql = db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'seaql_migrations') AS exists_flag",
        ))
        .await?
        .and_then(|r| r.try_get::<bool>("", "exists_flag").ok())
        .unwrap_or(false);

    if has_seaql {
        return Ok(());
    }

    let rows = db
        .query_all_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT version, success FROM _sqlx_migrations ORDER BY version",
        ))
        .await?;

    if rows.is_empty() {
        return Ok(());
    }

    // Ensure seaql_migrations exists before seeding adopted versions.
    Migrator::install(db).await?;

    for row in rows {
        let version: i64 = row.try_get("", "version")?;
        let success: bool = row.try_get("", "success")?;
        if !success {
            return Err(DbErr::Migration(format!(
                "legacy _sqlx_migrations entry {version} is in failed state; repair before upgrading"
            )));
        }
        if let Some(spec) = MIGRATIONS.iter().find(|m| m.version == version) {
            db.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO seaql_migrations (version, applied_at) VALUES ($1, EXTRACT(EPOCH FROM now())::bigint) ON CONFLICT (version) DO NOTHING",
                vec![spec.name.into()],
            ))
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_contiguous_and_non_empty() {
        assert_eq!(MIGRATIONS.len(), 118);
        for (idx, spec) in MIGRATIONS.iter().enumerate() {
            let expected = (idx + 1) as i64;
            assert_eq!(
                spec.version, expected,
                "unexpected version for {}",
                spec.name
            );
            assert_eq!(version_from_name(spec.name), Some(expected));
            assert!(!spec.sql.trim().is_empty(), "empty sql in {}", spec.name);
        }
    }
}
