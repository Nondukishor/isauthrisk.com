//! Tenant-owner buyer dashboard APIs. These routes intentionally do not expose the
//! operator credential or cross-tenant administration surface.
use crate::console::{Caller, audit_by, caller};
use crate::db::{self, DbRow, DbTx, RowExt};
use crate::*;
use axum::{
    body::Body,
    extract::Query,
    http::{Method, header},
    response::Response,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use identity_entity::{
    buyer_workspaces as buyer_workspaces_entity, client_scope_assignments, client_scopes,
    external_identity_provider_clients, external_identity_provider_secrets,
    federation_oidc_sessions, login_branding_assets, realm_authentication_policies,
    realm_custom_domains,
};
use rand::RngCore;
use sea_orm::QueryOrder;
use std::io::Read;

const SUBSCRIPTION_READ: &str = "admin:subscription:read";
const SUBSCRIPTION_REQUEST: &str = "admin:subscription:request";
const APPLICATIONS_MANAGE: &str = "admin:applications:manage";
const BRANDING_MANAGE: &str = "admin:branding:manage";
const CONNECTIONS_MANAGE: &str = "admin:authentication:manage";

fn forbidden() -> ApiError {
    (
        StatusCode::FORBIDDEN,
        "workspace owner permission required".into(),
    )
}

async fn require_permission(s: &AppState, c: &Caller, permission: &str) -> Result<(), ApiError> {
    let grants: Vec<Uuid> = db::raw("SELECT organization_id FROM user_grant_organizations($1,$2)")
        .bind(c.tenant)
        .bind(c.user)
        .fetch_scalar_all(&s.pool)
        .await
        .map_err(db_error)?;
    for organization in grants {
        if authz::effective(&s.pool, c.tenant, c.user, organization)
            .await?
            .iter()
            .any(|entry| entry.permission == permission)
        {
            return Ok(());
        }
    }
    Err(forbidden())
}

pub(crate) async fn owner(
    s: &AppState,
    headers: &HeaderMap,
    method: &Method,
    realm: Uuid,
    permission: &str,
) -> Result<Caller, ApiError> {
    let c = caller(s, headers, method, realm).await?;
    require_permission(s, &c, permission).await?;
    Ok(c)
}

#[derive(Serialize)]
pub(crate) struct DashboardSummary {
    selected_plan: String,
    effective_plan: String,
    subscription_state: String,
    mau: i64,
    mau_quota: i64,
    applications: i64,
    application_limit: Option<i64>,
    trial_ends_at: Option<String>,
    organizations: i64,
    recent_security_events: i64,
}

pub(crate) async fn summary(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<DashboardSummary>, ApiError> {
    let c = owner(&s, &headers, &method, realm, SUBSCRIPTION_READ).await?;
    let row = db::raw("SELECT COALESCE((SELECT plan FROM tenant_plan_requests WHERE tenant_id=$1),'free') AS selected_plan, COALESCE((SELECT effective_plan FROM tenant_subscriptions WHERE tenant_id=$1),'free') AS effective_plan, COALESCE((SELECT state FROM tenant_subscriptions WHERE tenant_id=$1),'manual_review') AS subscription_state, (SELECT to_char(trial_ends_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM tenant_subscriptions WHERE tenant_id=$1 AND trial_ends_at>now()) AS trial_ends_at, (SELECT count(*) FROM tenant_monthly_active_users WHERE tenant_id=$1 AND month_start=date_trunc('month',now() AT TIME ZONE 'UTC')::date) AS mau, (SELECT count(*) FROM oauth_clients oc JOIN realms r ON r.id=oc.realm_id WHERE r.tenant_id=$1 AND oc.buyer_deleted_at IS NULL AND oc.builtin IS NULL) AS applications, (SELECT count(*) FROM organizations WHERE tenant_id=$1), (SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND (realm_id=$2 OR (realm_id IS NULL AND (details->>'realm_id')=$2::text)) AND recorded_at>now()-interval '7 days' AND (action LIKE '%credential%' OR action LIKE '%session%' OR action LIKE '%login%' OR action LIKE '%verification%')) AS recent_security_events")
        .bind(c.tenant).bind(c.realm).fetch_one(&s.pool).await.map_err(db_error)?;
    let effective_plan: String = row.col("effective_plan").map_err(db_error)?;
    let mau_quota = match effective_plan.as_str() {
        "free" => 25_000,
        "essentials" | "professional" => 500,
        "enterprise" => 100_000,
        _ => 25_000,
    };
    let app_limit = application_limit(&effective_plan);
    Ok(Json(DashboardSummary {
        selected_plan: row.col("selected_plan").map_err(db_error)?,
        effective_plan,
        subscription_state: row.col("subscription_state").map_err(db_error)?,
        mau: row.col("mau").map_err(db_error)?,
        mau_quota,
        applications: row.col("applications").map_err(db_error)?,
        application_limit: app_limit,
        trial_ends_at: row.col("trial_ends_at").map_err(db_error)?,
        organizations: row.col("count").map_err(db_error)?,
        recent_security_events: row.col("recent_security_events").map_err(db_error)?,
    }))
}

#[derive(Deserialize)]
pub(crate) struct PlanRequest {
    plan: String,
}
pub(crate) async fn request_plan(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<PlanRequest>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, SUBSCRIPTION_REQUEST).await?;
    if !matches!(
        req.plan.as_str(),
        "free" | "essentials" | "professional" | "enterprise"
    ) {
        return Err(invalid("unknown plan"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("INSERT INTO tenant_plan_requests(tenant_id,plan) VALUES($1,$2) ON CONFLICT (tenant_id) DO UPDATE SET plan=EXCLUDED.plan,created_at=now()")
        .bind(c.tenant).bind(&req.plan).execute(&tx).await.map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "tenant.plan_requested",
        c.tenant,
        serde_json::json!({"plan": req.plan, "billing_connected": false}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Application kinds offered to workspace owners. Browser and native applications are public
/// PKCE clients; server-side applications authenticate with a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ApplicationType {
    Native,
    Spa,
    RegularWeb,
    MachineToMachine,
}

impl ApplicationType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Spa => "spa",
            Self::RegularWeb => "regular_web",
            Self::MachineToMachine => "machine_to_machine",
        }
    }
    /// Operator-plane and legacy clients carry no type; derive one from their credentials.
    fn from_stored(stored: Option<&str>, client_type: &str) -> Self {
        match stored {
            Some("native") => Self::Native,
            Some("spa") => Self::Spa,
            Some("regular_web") => Self::RegularWeb,
            Some("machine_to_machine") => Self::MachineToMachine,
            _ if client_type == "confidential" => Self::RegularWeb,
            _ => Self::Spa,
        }
    }
    fn confidential(self) -> bool {
        matches!(self, Self::RegularWeb | Self::MachineToMachine)
    }
    fn interactive(self) -> bool {
        self != Self::MachineToMachine
    }
}

/// Type and third-party rules shared by creation, import and settings edits. PKCE (S256) and
/// the code-only response type are enforced for every client by the authorization endpoint.
fn validate_application_policy(
    kind: ApplicationType,
    third_party: bool,
    redirect_uris: &[String],
    post_logout_redirect_uris: &[String],
    backchannel_logout_uri: Option<&str>,
) -> Result<Option<String>, ApiError> {
    if third_party && !kind.interactive() {
        return Err(invalid(
            "a third-party application must sign users in; machine-to-machine is not allowed",
        ));
    }
    let bcl_uri = backchannel_logout::validate_optional_uri(backchannel_logout_uri)?;
    if !kind.interactive()
        && !(redirect_uris.is_empty() && post_logout_redirect_uris.is_empty() && bcl_uri.is_none())
    {
        return Err(invalid(
            "machine-to-machine applications do not use callback or logout URLs",
        ));
    }
    if (!redirect_uris.is_empty() && !valid_uris(redirect_uris))
        || (!post_logout_redirect_uris.is_empty() && !valid_uris(post_logout_redirect_uris))
    {
        return Err(invalid(
            "invalid callback or logout URL (HTTPS exact URIs only)",
        ));
    }
    Ok(bcl_uri)
}

/// Live applications allowed per tenant, across all of its environments. `None` is unlimited.
pub(crate) fn application_limit(plan: &str) -> Option<i64> {
    match plan {
        "essentials" => Some(50),
        "professional" => Some(200),
        "enterprise" => None,
        _ => Some(10),
    }
}

fn application_name(value: &str) -> Result<String, ApiError> {
    let name = value.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(invalid("application name must be 1 to 100 characters"));
    }
    Ok(name.to_owned())
}

/// Public, unguessable client identifier: 192 random bits, URL-safe.
fn generated_client_id() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn application_write_error(e: DbErr) -> ApiError {
    match db::db_constraint(&e) {
        Some("oauth_clients_live_display_name_idx") => (
            StatusCode::CONFLICT,
            "an application with this name already exists in this environment".into(),
        ),
        _ => db_error(e),
    }
}

#[derive(Serialize)]
pub(crate) struct Application {
    id: Uuid,
    name: String,
    application_type: ApplicationType,
    client_id: String,
    confidential: bool,
    third_party: bool,
    environment: String,
    enabled: bool,
    revision: i32,
    created_at: String,
    updated_at: String,
    scope_assignments: Vec<BuyerScopeAssignment>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    access_token_lifetime_seconds: Option<i32>,
    refresh_token_idle_seconds: Option<i32>,
    refresh_token_absolute_seconds: Option<i32>,
    refresh_token_leeway_seconds: i32,
    id_token_lifetime_seconds: Option<i32>,
    client_credentials_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_type_name: Option<String>,
}

const APPLICATION_COLUMNS: &str = "oc.id, COALESCE(oc.display_name, oc.client_id) AS name, \
    oc.application_type, oc.client_id, oc.client_type, oc.third_party, r.environment, oc.enabled, \
    oc.buyer_revision, \
    to_char(oc.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS created_at, \
    to_char(oc.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS updated_at, \
    oc.redirect_uris, oc.post_logout_redirect_uris, \
    oc.backchannel_logout_uri, oc.backchannel_logout_session_required, \
    oc.access_token_lifetime_seconds, oc.refresh_token_idle_seconds, \
    oc.refresh_token_absolute_seconds, oc.refresh_token_leeway_seconds, \
    oc.id_token_lifetime_seconds, oc.client_credentials_enabled, oc.client_type_name, \
    COALESCE((SELECT jsonb_agg(jsonb_build_object('scope_id',a.scope_id,'kind',a.kind) \
      ORDER BY a.scope_id) FROM client_scope_assignments a WHERE a.client_pk=oc.id \
      AND a.realm_id=oc.realm_id AND a.tenant_id=r.tenant_id),'[]'::jsonb) AS scope_assignments";

fn application_row(r: DbRow) -> Result<Application, ApiError> {
    let client_type: String = r.col("client_type").map_err(db_error)?;
    let stored: Option<String> = r.col("application_type").map_err(db_error)?;
    Ok(Application {
        id: r.col("id").map_err(db_error)?,
        name: r.col("name").map_err(db_error)?,
        application_type: ApplicationType::from_stored(stored.as_deref(), &client_type),
        client_id: r.col("client_id").map_err(db_error)?,
        confidential: client_type == "confidential",
        third_party: r.col("third_party").map_err(db_error)?,
        environment: r.col("environment").map_err(db_error)?,
        enabled: r.col("enabled").map_err(db_error)?,
        revision: r.col("buyer_revision").map_err(db_error)?,
        created_at: r.col("created_at").map_err(db_error)?,
        updated_at: r.col("updated_at").map_err(db_error)?,
        scope_assignments: r
            .json_col::<Vec<BuyerScopeAssignment>>("scope_assignments")
            .map_err(db_error)?,
        redirect_uris: serde_json::from_value(r.col("redirect_uris").map_err(db_error)?)
            .map_err(|_| invalid("invalid stored redirect URI"))?,
        post_logout_redirect_uris: serde_json::from_value(
            r.col("post_logout_redirect_uris").map_err(db_error)?,
        )
        .map_err(|_| invalid("invalid stored logout URI"))?,
        backchannel_logout_uri: r.col("backchannel_logout_uri").map_err(db_error)?,
        backchannel_logout_session_required: r
            .col("backchannel_logout_session_required")
            .map_err(db_error)?,
        access_token_lifetime_seconds: r.col("access_token_lifetime_seconds").map_err(db_error)?,
        refresh_token_idle_seconds: r.col("refresh_token_idle_seconds").map_err(db_error)?,
        refresh_token_absolute_seconds: r
            .col("refresh_token_absolute_seconds")
            .map_err(db_error)?,
        refresh_token_leeway_seconds: r.col("refresh_token_leeway_seconds").map_err(db_error)?,
        id_token_lifetime_seconds: r.col("id_token_lifetime_seconds").map_err(db_error)?,
        client_credentials_enabled: r.col("client_credentials_enabled").map_err(db_error)?,
        client_type_name: r.col("client_type_name").map_err(db_error)?,
    })
}

async fn fetch_application(
    tx: &DbTx,
    realm: Uuid,
    tenant: Uuid,
    application: Uuid,
) -> Result<Application, ApiError> {
    let row = db::raw(&format!(
        "SELECT {APPLICATION_COLUMNS} FROM oauth_clients oc JOIN realms r ON r.id=oc.realm_id \
         WHERE oc.id=$1 AND oc.realm_id=$2 AND r.tenant_id=$3 AND oc.buyer_deleted_at IS NULL AND oc.builtin IS NULL"
    ))
    .bind(application)
    .bind(realm)
    .bind(tenant)
    .fetch_optional(tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "application not found".into()))?;
    application_row(row)
}

pub(crate) async fn applications(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<Application>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    let rows = db::raw(&format!(
        "SELECT {APPLICATION_COLUMNS} FROM oauth_clients oc JOIN realms r ON r.id=oc.realm_id \
         WHERE oc.realm_id=$1 AND r.tenant_id=$2 AND oc.buyer_deleted_at IS NULL AND oc.builtin IS NULL \
         ORDER BY oc.created_at DESC, oc.client_id"
    ))
    .bind(realm)
    .bind(c.tenant)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(application_row)
        .collect::<Result<Vec<_>, ApiError>>()
        .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateApplication {
    name: String,
    application_type: ApplicationType,
    #[serde(default)]
    third_party: bool,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    backchannel_logout_uri: Option<String>,
    #[serde(default)]
    backchannel_logout_session_required: Option<bool>,
    #[serde(default)]
    client_type_name: Option<String>,
}
#[derive(Serialize)]
pub(crate) struct CreatedApplication {
    #[serde(flatten)]
    application: Application,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}
fn valid_uris(uris: &[String]) -> bool {
    !uris.is_empty()
        && uris.len() <= 20
        && uris.iter().all(|uri| {
            uri.len() <= 2048
                && uri.starts_with("https://")
                && !uri.contains('#')
                && !uri.contains('*')
                && !uri.contains('\\')
                && !uri.chars().any(|c| c.is_whitespace() || c.is_control())
                && uri[8..]
                    .split(['/', '?'])
                    .next()
                    .is_some_and(|authority| !authority.is_empty() && !authority.contains('@'))
                && url::Url::parse(uri).is_ok_and(|url| url.host().is_some())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_exact_https_redirects_only() {
        assert!(valid_uris(&["https://app.example.test/callback".into()]));
        assert!(!valid_uris(&["http://app.example.test/callback".into()]));
        assert!(!valid_uris(&["https://app.example.test/*".into()]));
        assert!(!valid_uris(&[
            "https://app.example.test/callback#fragment".into()
        ]));
    }

    #[test]
    fn application_types_map_to_credentials() {
        assert!(!ApplicationType::Native.confidential());
        assert!(!ApplicationType::Spa.confidential());
        assert!(ApplicationType::RegularWeb.confidential());
        assert!(ApplicationType::MachineToMachine.confidential());
        assert_eq!(
            ApplicationType::from_stored(None, "confidential"),
            ApplicationType::RegularWeb
        );
        assert_eq!(
            ApplicationType::from_stored(None, "public"),
            ApplicationType::Spa
        );
        assert_eq!(
            ApplicationType::from_stored(Some("machine_to_machine"), "confidential"),
            ApplicationType::MachineToMachine
        );
    }

    #[test]
    fn type_and_third_party_rules() {
        let callback = vec!["https://app.example.test/callback".to_owned()];
        assert!(
            validate_application_policy(ApplicationType::Spa, true, &callback, &[], None).is_ok()
        );
        assert!(
            validate_application_policy(ApplicationType::Native, false, &[], &[], None).is_ok()
        );
        assert!(
            validate_application_policy(
                ApplicationType::RegularWeb,
                false,
                &callback,
                &[],
                Some("https://app.example.test/backchannel-logout")
            )
            .is_ok()
        );
        assert!(
            validate_application_policy(ApplicationType::MachineToMachine, false, &[], &[], None)
                .is_ok()
        );
        // A third-party application cannot run without a consenting user.
        assert!(
            validate_application_policy(ApplicationType::MachineToMachine, true, &[], &[], None)
                .is_err()
        );
        // Machine-to-machine applications never redirect a browser or receive session logout pushes.
        assert!(
            validate_application_policy(
                ApplicationType::MachineToMachine,
                false,
                &callback,
                &[],
                None
            )
            .is_err()
        );
        assert!(
            validate_application_policy(
                ApplicationType::MachineToMachine,
                false,
                &[],
                &[],
                Some("https://app.example.test/backchannel-logout")
            )
            .is_err()
        );
        assert!(
            validate_application_policy(
                ApplicationType::RegularWeb,
                false,
                &["http://app.example.test/callback".to_owned()],
                &[],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn plan_application_limits() {
        assert_eq!(application_limit("free"), Some(10));
        assert_eq!(application_limit("essentials"), Some(50));
        assert_eq!(application_limit("professional"), Some(200));
        assert_eq!(application_limit("enterprise"), None);
        // Unknown or missing plans fall back to the most restrictive limit.
        assert_eq!(application_limit("unrecognised"), Some(10));
    }

    #[test]
    fn names_and_client_ids() {
        assert_eq!(application_name("  My App ").unwrap(), "My App");
        assert!(application_name("   ").is_err());
        assert!(application_name(&"a".repeat(101)).is_err());
        assert!(application_name(&"é".repeat(100)).is_ok());
        assert!(application_name("bad\nname").is_err());
        let (first, second) = (generated_client_id(), generated_client_id());
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
        assert!(
            first
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
    }

    #[test]
    fn metadata_documents_prefill_types() {
        let url = "https://client.example.test/metadata.json";
        let doc =
            |value: serde_json::Value| -> ClientMetadata { serde_json::from_value(value).unwrap() };
        let web = metadata_prefill(
            url,
            doc(serde_json::json!({
                "client_id": url, "client_name": "Example",
                "redirect_uris": ["https://client.example.test/cb"]
            })),
        )
        .unwrap();
        assert_eq!(web.application_type, ApplicationType::RegularWeb);
        assert_eq!(web.name.as_deref(), Some("Example"));
        let spa = metadata_prefill(
            url,
            doc(serde_json::json!({
                "token_endpoint_auth_method": "none",
                "redirect_uris": ["https://client.example.test/cb"]
            })),
        )
        .unwrap();
        assert_eq!(spa.application_type, ApplicationType::Spa);
        let native =
            metadata_prefill(url, doc(serde_json::json!({"application_type": "native"}))).unwrap();
        assert_eq!(native.application_type, ApplicationType::Native);
        let m2m = metadata_prefill(
            url,
            doc(serde_json::json!({"grant_types": ["client_credentials"]})),
        )
        .unwrap();
        assert_eq!(m2m.application_type, ApplicationType::MachineToMachine);
        // A document describing a different client identifier is not this document.
        assert!(
            metadata_prefill(
                url,
                doc(serde_json::json!({"client_id": "https://other.example.test/"}))
            )
            .is_err()
        );
        assert!(
            metadata_prefill(
                url,
                doc(serde_json::json!({"redirect_uris": ["http://client.example.test/cb"]}))
            )
            .is_err()
        );
    }
}

pub(crate) async fn create_application(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateApplication>,
) -> Result<(StatusCode, Json<CreatedApplication>), ApiError> {
    let c = owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    let name = application_name(&req.name)?;
    let kind = req.application_type;
    let backchannel_logout_uri = validate_application_policy(
        kind,
        req.third_party,
        &req.redirect_uris,
        &req.post_logout_redirect_uris,
        req.backchannel_logout_uri.as_deref(),
    )?;
    let resolved_type = match &req.client_type_name {
        Some(tname) => Some(crate::client_types::resolve_type(&s.pool, realm, tname).await?),
        None => None,
    };
    let type_cfg = resolved_type
        .as_ref()
        .map(|t| t.config.clone())
        .unwrap_or_default();
    let resolved = type_cfg.apply_registration(crate::client_types::RegistrationInput {
        confidential: Some(kind.confidential()),
        explicit_auth_method: Some(if kind.confidential() {
            "client_secret"
        } else {
            "none"
        }),
        derived_auth_method: None,
        standard_flow_enabled: Some(kind.interactive()),
        redirect_uris: &req.redirect_uris,
        post_logout_redirect_uris: &req.post_logout_redirect_uris,
        backchannel_logout_uri: backchannel_logout_uri.as_deref(),
        backchannel_logout_session_required: req.backchannel_logout_session_required,
        device_authorization_enabled: None,
        ciba_enabled: None,
        client_credentials_enabled: if kind == ApplicationType::MachineToMachine {
            Some(true)
        } else {
            None
        },
        third_party: Some(req.third_party),
        access_token_lifetime_seconds: None,
        refresh_token_idle_seconds: None,
        refresh_token_absolute_seconds: None,
        refresh_token_leeway_seconds: None,
        id_token_lifetime_seconds: None,
    })?;
    let backchannel_logout_session_required = resolved.backchannel_logout_session_required;
    crate::client_policy::load(&s.pool, realm)
        .await?
        .admits(&resolved.token_endpoint_auth_method)?;
    let (secret, hash) = if kind.confidential() {
        let (secret, hash) = tokio::task::spawn_blocking(application_secret)
            .await
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret hashing failed".into(),
                )
            })??;
        (Some(secret), Some(hash))
    } else {
        (None, None)
    };
    let id = Uuid::new_v4();
    let client_id = generated_client_id();
    let tx = s.pool.begin().await.map_err(db_error)?;
    // Serialize creations per tenant so concurrent requests cannot exceed the plan limit.
    db::raw("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 6301))")
        .bind(c.tenant)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let usage = db::raw(
        "SELECT COALESCE((SELECT effective_plan FROM tenant_subscriptions WHERE tenant_id=$1),'free') AS plan,
                (SELECT count(*) FROM oauth_clients oc JOIN realms r ON r.id=oc.realm_id
                 WHERE r.tenant_id=$1 AND oc.buyer_deleted_at IS NULL AND oc.builtin IS NULL) AS used",
    )
    .bind(c.tenant)
    .fetch_one(&tx)
    .await
    .map_err(db_error)?;
    let plan: String = usage.col("plan").map_err(db_error)?;
    let used: i64 = usage.col("used").map_err(db_error)?;
    if let Some(limit) = application_limit(&plan)
        && used >= limit
    {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "application limit reached: the {plan} plan allows {limit} applications; delete one or upgrade your plan"
            ),
        ));
    }
    let result = db::raw(
        "INSERT INTO oauth_clients(id,realm_id,client_id,display_name,application_type,third_party,
            redirect_uris,client_type,secret_hash,post_logout_redirect_uris,
            backchannel_logout_uri,backchannel_logout_session_required,
            standard_flow_enabled,device_authorization_enabled,ciba_enabled,
            client_credentials_enabled,access_token_lifetime_seconds,refresh_token_idle_seconds,
            refresh_token_absolute_seconds,refresh_token_leeway_seconds,id_token_lifetime_seconds,
            client_type_name)
         SELECT $1,r.id,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23 FROM realms r
         WHERE r.id=$2 AND r.tenant_id=$13 AND r.enabled",
    )
    .bind(id)
    .bind(realm)
    .bind(&client_id)
    .bind(&name)
    .bind(kind.as_str())
    .bind(resolved.third_party)
    .bind(serde_json::json!(&req.redirect_uris))
    .bind(if resolved.confidential {
        "confidential"
    } else {
        "public"
    })
    .bind(hash)
    .bind(serde_json::json!(&req.post_logout_redirect_uris))
    .bind(&backchannel_logout_uri)
    .bind(backchannel_logout_session_required)
    .bind(c.tenant)
    .bind(resolved.standard_flow_enabled)
    .bind(resolved.device_authorization_enabled)
    .bind(resolved.ciba_enabled)
    .bind(resolved.client_credentials_enabled)
    .bind(resolved.access_token_lifetime_seconds)
    .bind(resolved.refresh_token_idle_seconds)
    .bind(resolved.refresh_token_absolute_seconds)
    .bind(resolved.refresh_token_leeway_seconds)
    .bind(resolved.id_token_lifetime_seconds)
    .bind(resolved_type.as_ref().map(|t| t.name.as_str()))
    .execute(&tx)
    .await
    .map_err(application_write_error)?;
    if result != 1 {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "application.created",
        id,
        serde_json::json!({
            "realm_id": realm, "client_id": client_id, "name": name,
            "application_type": kind.as_str(), "third_party": req.third_party,
            "confidential": kind.confidential(),
        }),
    )
    .await?;
    let application = fetch_application(&tx, realm, c.tenant, id).await?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedApplication {
            application,
            client_secret: secret,
        }),
    ))
}

/// RFC 7591 client metadata, as published in a client ID metadata document.
#[derive(Deserialize)]
struct ClientMetadata {
    client_id: Option<String>,
    client_name: Option<String>,
    application_type: Option<String>,
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: Option<bool>,
}

#[derive(Serialize)]
pub(crate) struct ApplicationPrefill {
    name: Option<String>,
    application_type: ApplicationType,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_session_required: Option<bool>,
}

fn metadata_prefill(url: &str, doc: ClientMetadata) -> Result<ApplicationPrefill, ApiError> {
    if doc.client_id.as_deref().is_some_and(|id| id != url) {
        return Err(invalid(
            "metadata client_id does not match the document URL",
        ));
    }
    let application_type = if !doc.grant_types.is_empty()
        && doc
            .grant_types
            .iter()
            .all(|grant| grant == "client_credentials")
    {
        ApplicationType::MachineToMachine
    } else if doc.application_type.as_deref() == Some("native") {
        ApplicationType::Native
    } else if doc.token_endpoint_auth_method.as_deref() == Some("none") {
        ApplicationType::Spa
    } else {
        ApplicationType::RegularWeb
    };
    let backchannel_logout_uri = validate_application_policy(
        application_type,
        false,
        &doc.redirect_uris,
        &doc.post_logout_redirect_uris,
        doc.backchannel_logout_uri.as_deref(),
    )?;
    Ok(ApplicationPrefill {
        name: doc
            .client_name
            .as_deref()
            .and_then(|name| application_name(name).ok()),
        application_type,
        redirect_uris: doc.redirect_uris,
        post_logout_redirect_uris: doc.post_logout_redirect_uris,
        backchannel_logout_uri,
        backchannel_logout_session_required: doc.backchannel_logout_session_required,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportApplicationMetadata {
    url: String,
}

/// Fetches and validates a client metadata document to prefill the creation form. Nothing is
/// stored; the fetch uses the guarded federation client (HTTPS, public addresses, no redirects,
/// bounded body).
pub(crate) async fn import_application_metadata(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<ImportApplicationMetadata>,
) -> Result<Json<ApplicationPrefill>, ApiError> {
    owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    if req.url.len() > 2048 {
        return Err(invalid("metadata URL is too long"));
    }
    let url = federation_net::remote_url(&req.url)
        .map_err(|_| invalid("metadata URL must be a public HTTPS URL"))?;
    let response = federation_net::client()?
        .get(url.clone())
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "metadata document could not be fetched".into(),
            )
        })?;
    let doc: ClientMetadata = federation_net::bounded_json(response, "metadata").await?;
    metadata_prefill(&req.url, doc).map(Json)
}

const ENVIRONMENTS_PROMOTE: &str = "admin:environments:promote";

#[derive(Serialize, Deserialize, sea_orm::FromQueryResult)]
pub(crate) struct BuyerEnvironment {
    id: Uuid,
    name: String,
    environment: String,
    applications: i64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct BuyerWorkspace {
    id: Uuid,
    name: String,
    environments: Vec<BuyerEnvironment>,
}

#[derive(Serialize)]
pub(crate) struct BuyerWorkspaces {
    tenant: String,
    workspaces: Vec<BuyerWorkspace>,
}

/// Lists project workspaces with their isolated authentication environments.
pub(crate) async fn workspaces(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<BuyerWorkspaces>, ApiError> {
    let (tenant_id, user_id, _, _) = browser::browser_identity(&s, &headers).await?;
    let can_read: bool = db::raw(
        "SELECT EXISTS (
           SELECT 1 FROM user_grant_organizations($1,$2) g
           CROSS JOIN LATERAL effective_permissions($1,$2,g.organization_id) p
           WHERE p.permission=$3
         )",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(SUBSCRIPTION_READ)
    .fetch_scalar_one(&s.pool)
    .await
    .map_err(db_error)?;
    if !can_read {
        return Err(forbidden());
    }
    let tenant: String = tenants::Entity::find_by_id(tenant_id)
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("expected one row".into())))?
        .slug;
    let rows = db::raw(
        "SELECT w.id, w.name,
                COALESCE(jsonb_agg(jsonb_build_object(
                  'id', r.id, 'name', CASE r.environment WHEN 'staging' THEN 'Stage' WHEN 'uat' THEN 'UAT' ELSE initcap(r.environment) END, 'environment', r.environment,
                  'applications', (SELECT count(*) FROM oauth_clients c WHERE c.realm_id=r.id AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL)
                ) ORDER BY CASE r.environment WHEN 'development' THEN 0 WHEN 'staging' THEN 1 WHEN 'uat' THEN 2 ELSE 3 END)
                FILTER (WHERE r.id IS NOT NULL), '[]'::jsonb) AS environments
         FROM buyer_workspaces w
         LEFT JOIN realms r ON r.tenant_id=w.tenant_id AND r.workspace_id=w.id AND r.enabled
         WHERE w.tenant_id=$1 AND w.enabled
         GROUP BY w.id,w.name
         ORDER BY w.name,w.id",
    )
    .bind(tenant_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut workspaces = Vec::with_capacity(rows.len());
    for row in rows {
        let environments = serde_json::from_value(row.col("environments").map_err(db_error)?)
            .map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "workspace environments could not be decoded".into(),
                )
            })?;
        workspaces.push(BuyerWorkspace {
            id: row.col("id").map_err(db_error)?,
            name: row.col("name").map_err(db_error)?,
            environments,
        });
    }
    Ok(Json(BuyerWorkspaces { tenant, workspaces }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewWorkspace {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewEnvironment {
    environment: String,
}

fn workspace_name(value: &str) -> Result<&str, ApiError> {
    let name = value.trim();
    if name.len() < 2
        || name.len() > 100
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(invalid(
            "workspace name must use letters, numbers, hyphens, or underscores",
        ));
    }
    Ok(name)
}

fn validate_environment(environment: &str) -> Result<(), ApiError> {
    if !matches!(
        environment,
        "development" | "staging" | "uat" | "production"
    ) {
        return Err(invalid(
            "environment must be development, staging, uat, or production",
        ));
    }
    Ok(())
}

async fn insert_environment(
    s: &AppState,
    c: &Caller,
    workspace_id: Uuid,
    workspace_name: &str,
    environment: &str,
) -> Result<BuyerEnvironment, ApiError> {
    let id = Uuid::new_v4();
    let realm_name = format!("{workspace_name}-{environment}");
    let tx = s.pool.begin().await.map_err(db_error)?;
    realms::Entity::insert(realms::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant),
        workspace_id: Set(workspace_id),
        name: Set(realm_name),
        environment: Set(environment.to_owned()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    organizations::Entity::insert(organizations::ActiveModel {
        tenant_id: Set(c.tenant),
        realm_id: Set(id),
        parent_id: Set(None),
        name: Set(workspace_name.to_owned()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    realm_authentication_policies::Entity::insert(realm_authentication_policies::ActiveModel {
        realm_id: Set(id),
        verify_email: Set(true),
        reset_password_allowed: Set(true),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    if let Err(error) = oidc::ensure_key(&s.pool, &s.oidc, id).await {
        realms::Entity::delete_many()
            .filter(realms::COLUMN.id.eq(id))
            .filter(realms::COLUMN.tenant_id.eq(c.tenant))
            .exec(&s.pool)
            .await
            .map_err(db_error)?;
        return Err(error);
    }
    if let Err(error) = audit_by(
        &s.pool,
        c,
        "workspace.environment_created",
        id,
        serde_json::json!({"workspace_id": workspace_id, "environment": environment}),
    )
    .await
    {
        realms::Entity::delete_many()
            .filter(realms::COLUMN.id.eq(id))
            .filter(realms::COLUMN.tenant_id.eq(c.tenant))
            .exec(&s.pool)
            .await
            .map_err(db_error)?;
        return Err(error);
    }
    Ok(BuyerEnvironment {
        id,
        name: environment_label(environment).into(),
        environment: environment.into(),
        applications: 0,
    })
}

fn environment_label(environment: &str) -> &'static str {
    match environment {
        "development" => "Development",
        "staging" => "Stage",
        "uat" => "UAT",
        "production" => "Production",
        _ => "Environment",
    }
}

pub(crate) async fn create_workspace(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<NewWorkspace>,
) -> Result<(StatusCode, Json<BuyerWorkspace>), ApiError> {
    let c = owner(&s, &headers, &method, realm, SUBSCRIPTION_READ).await?;
    if !has_root_permission(&s, &c, "admin:realms:manage").await? {
        return Err(forbidden());
    }
    let name = workspace_name(&req.name)?;
    let workspace_id = Uuid::new_v4();
    buyer_workspaces_entity::Entity::insert(buyer_workspaces_entity::ActiveModel {
        id: Set(workspace_id),
        tenant_id: Set(c.tenant),
        name: Set(name.to_owned()),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    match insert_environment(&s, &c, workspace_id, name, "development").await {
        Ok(environment) => {
            if let Err(error) = audit_by(
                &s.pool,
                &c,
                "workspace.created",
                workspace_id,
                serde_json::json!({"name": name, "initial_environment": "development"}),
            )
            .await
            {
                buyer_workspaces_entity::Entity::delete_many()
                    .filter(buyer_workspaces_entity::COLUMN.id.eq(workspace_id))
                    .filter(buyer_workspaces_entity::COLUMN.tenant_id.eq(c.tenant))
                    .exec(&s.pool)
                    .await
                    .map_err(db_error)?;
                return Err(error);
            }
            Ok((
                StatusCode::CREATED,
                Json(BuyerWorkspace {
                    id: workspace_id,
                    name: name.into(),
                    environments: vec![environment],
                }),
            ))
        }
        Err(error) => {
            buyer_workspaces_entity::Entity::delete_many()
                .filter(buyer_workspaces_entity::COLUMN.id.eq(workspace_id))
                .filter(buyer_workspaces_entity::COLUMN.tenant_id.eq(c.tenant))
                .exec(&s.pool)
                .await
                .map_err(db_error)?;
            Err(error)
        }
    }
}

pub(crate) async fn create_environment(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, workspace_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<NewEnvironment>,
) -> Result<(StatusCode, Json<BuyerEnvironment>), ApiError> {
    let c = owner(&s, &headers, &method, realm, SUBSCRIPTION_READ).await?;
    if !has_root_permission(&s, &c, "admin:realms:manage").await? {
        return Err(forbidden());
    }
    let environment = req.environment.trim().to_ascii_lowercase();
    validate_environment(&environment)?;
    if environment == "production" && !has_root_permission(&s, &c, ENVIRONMENTS_PROMOTE).await? {
        return Err(forbidden());
    }
    let workspace_name: Option<String> = db::raw(
        "SELECT w.name FROM buyer_workspaces w
         WHERE w.id=$1 AND w.tenant_id=$2 AND w.enabled
           AND EXISTS (SELECT 1 FROM realms current WHERE current.id=$3 AND current.tenant_id=$2 AND current.workspace_id=w.id AND current.enabled)",
    )
    .bind(workspace_id)
    .bind(c.tenant)
    .bind(realm)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?;
    let workspace_name = workspace_name.ok_or_else(forbidden)?;
    let environment =
        insert_environment(&s, &c, workspace_id, &workspace_name, &environment).await?;
    Ok((StatusCode::CREATED, Json(environment)))
}

async fn has_root_permission(s: &AppState, c: &Caller, permission: &str) -> Result<bool, ApiError> {
    db::raw(
        "SELECT EXISTS(
           SELECT 1 FROM organizations o
           CROSS JOIN LATERAL effective_permissions($1,$2,o.id) p
           WHERE o.tenant_id=$1 AND o.realm_id=$4 AND o.parent_id IS NULL
             AND p.permission=$3 AND p.subtree
         )",
    )
    .bind(c.tenant)
    .bind(c.user)
    .bind(permission)
    .bind(c.realm)
    .fetch_scalar_one(&s.pool)
    .await
    .map_err(db_error)
}

#[derive(Serialize, sea_orm::FromQueryResult)]
struct Environment {
    id: Uuid,
    name: String,
    environment: String,
}

#[derive(Serialize)]
pub(crate) struct WorkspaceEnvironments {
    tenant: String,
    workspace_id: Uuid,
    workspace_name: String,
    can_manage: bool,
    can_create_production: bool,
    environments: Vec<Environment>,
}

pub(crate) async fn environments(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<WorkspaceEnvironments>, ApiError> {
    let c = owner(&s, &headers, &method, realm, SUBSCRIPTION_READ).await?;
    let workspace: Option<(Uuid, String)> = db::raw(
        "SELECT w.id,w.name FROM buyer_workspaces w JOIN realms r ON r.tenant_id=w.tenant_id AND r.workspace_id=w.id WHERE r.id=$1 AND r.tenant_id=$2 AND r.enabled AND w.enabled",
    )
    .bind(realm)
    .bind(c.tenant)
    .fetch_tuple_optional(&s.pool)
    .await
    .map_err(db_error)?;
    let (workspace_id, workspace_name) = workspace.ok_or_else(forbidden)?;
    let can_manage = has_root_permission(&s, &c, "admin:realms:manage").await?;
    let can_create_production = has_root_permission(&s, &c, ENVIRONMENTS_PROMOTE).await?;
    let tenant = tenants::Entity::find_by_id(c.tenant)
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("expected one row".into())))?
        .slug;
    let environments = db::raw(
        "SELECT id, CASE environment WHEN 'development' THEN 'Development' WHEN 'staging' THEN 'Stage' WHEN 'uat' THEN 'UAT' ELSE 'Production' END AS name, environment
         FROM realms WHERE tenant_id=$1 AND workspace_id=$2 AND enabled
         ORDER BY CASE environment WHEN 'development' THEN 0 WHEN 'staging' THEN 1 WHEN 'uat' THEN 2 ELSE 3 END,id",
    )
    .bind(c.tenant)
    .bind(workspace_id)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(WorkspaceEnvironments {
        tenant,
        workspace_id,
        workspace_name,
        can_manage,
        can_create_production,
        environments,
    }))
}

fn application_secret() -> Result<(String, String), ApiError> {
    let secret = format!(
        "{}{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let hash = Argon2::default()
        .hash_password(secret.as_bytes(), &SaltString::generate(&mut OsRng))
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret hashing failed".into(),
            )
        })?
        .to_string();
    Ok((secret, hash))
}

fn optional_nullable_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EditApplication {
    expected_revision: i32,
    name: Option<String>,
    third_party: Option<bool>,
    redirect_uris: Option<Vec<String>>,
    post_logout_redirect_uris: Option<Vec<String>>,
    #[serde(default, deserialize_with = "optional_nullable_string")]
    backchannel_logout_uri: Option<Option<String>>,
    backchannel_logout_session_required: Option<bool>,
    access_token_lifetime_seconds: Option<i32>,
    refresh_token_idle_seconds: Option<i32>,
    refresh_token_absolute_seconds: Option<i32>,
    refresh_token_leeway_seconds: Option<i32>,
    id_token_lifetime_seconds: Option<i32>,
    client_credentials_enabled: Option<bool>,
}

fn application_conflict() -> ApiError {
    (
        StatusCode::CONFLICT,
        "application unavailable or changed; refresh before retrying".into(),
    )
}

/// Edits settings and redirects. Omitted fields keep their stored values; the merged result
/// is validated against the type and third-party rules before it is written.
pub(crate) async fn edit_application(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, application)): Path<(Uuid, Uuid)>,
    Json(req): Json<EditApplication>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    if req.expected_revision < 0 {
        return Err(invalid("invalid revision"));
    }
    if req
        .redirect_uris
        .as_ref()
        .is_some_and(|uris| uris.is_empty())
    {
        return Err(invalid("at least one callback URL is required"));
    }
    let name = req.name.as_deref().map(application_name).transpose()?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let current = db::raw(
        "SELECT c.application_type, c.client_type, c.third_party, c.redirect_uris,
                c.post_logout_redirect_uris, c.backchannel_logout_uri,
                c.backchannel_logout_session_required,
                c.access_token_lifetime_seconds, c.refresh_token_idle_seconds,
                c.refresh_token_absolute_seconds, c.refresh_token_leeway_seconds,
                c.id_token_lifetime_seconds, c.client_credentials_enabled,
                c.device_authorization_enabled, c.ciba_enabled, c.standard_flow_enabled,
                c.client_type_name
         FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
         WHERE c.id=$1 AND c.realm_id=$2 AND r.tenant_id=$3 AND r.enabled AND c.enabled
           AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL AND c.buyer_revision=$4
         FOR UPDATE OF c",
    )
    .bind(application)
    .bind(realm)
    .bind(c.tenant)
    .bind(req.expected_revision)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(application_conflict)?;
    let kind = ApplicationType::from_stored(
        current
            .col::<Option<String>>("application_type")
            .map_err(db_error)?
            .as_deref(),
        &current.col::<String>("client_type").map_err(db_error)?,
    );
    let was_third_party: bool = current.col("third_party").map_err(db_error)?;
    let third_party = req.third_party.unwrap_or(was_third_party);
    let stored_uris = |column: &str| -> Result<Vec<String>, ApiError> {
        serde_json::from_value(current.col(column).map_err(db_error)?)
            .map_err(|_| invalid("invalid stored redirect URI"))
    };
    let redirect_uris = match req.redirect_uris {
        Some(uris) => uris,
        None => stored_uris("redirect_uris")?,
    };
    let post_logout_redirect_uris = match req.post_logout_redirect_uris {
        Some(uris) => uris,
        None => stored_uris("post_logout_redirect_uris")?,
    };
    let stored_bcl_uri: Option<String> = current.col("backchannel_logout_uri").map_err(db_error)?;
    let raw_bcl_uri = match &req.backchannel_logout_uri {
        Some(value) => value.as_deref(),
        None => stored_bcl_uri.as_deref(),
    };
    let backchannel_logout_uri = validate_application_policy(
        kind,
        third_party,
        &redirect_uris,
        &post_logout_redirect_uris,
        raw_bcl_uri,
    )?;
    let stored_bcl_session_req: bool = current
        .col("backchannel_logout_session_required")
        .map_err(db_error)?;
    let backchannel_logout_session_required = req
        .backchannel_logout_session_required
        .unwrap_or(stored_bcl_session_req);
    let client_type_str: String = current.col("client_type").map_err(db_error)?;
    let stored_cc: bool = current
        .col("client_credentials_enabled")
        .map_err(db_error)?;
    let client_credentials_enabled = req.client_credentials_enabled.unwrap_or(stored_cc);
    if client_credentials_enabled && client_type_str != "confidential" {
        return Err(invalid("client_credentials requires a confidential client"));
    }
    let check_range =
        |v: Option<i32>, min: i32, max: i32, name: &str| -> Result<Option<i32>, ApiError> {
            if let Some(n) = v
                && !(min..=max).contains(&n)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("{name} must be between {min} and {max} seconds"),
                ));
            }
            Ok(v)
        };
    let access_token_lifetime_seconds = check_range(
        req.access_token_lifetime_seconds.or(current
            .col("access_token_lifetime_seconds")
            .map_err(db_error)?),
        60,
        86_400,
        "access_token_lifetime_seconds",
    )?;
    let refresh_token_idle_seconds = check_range(
        req.refresh_token_idle_seconds.or(current
            .col("refresh_token_idle_seconds")
            .map_err(db_error)?),
        60,
        2_592_000,
        "refresh_token_idle_seconds",
    )?;
    let refresh_token_absolute_seconds = check_range(
        req.refresh_token_absolute_seconds.or(current
            .col("refresh_token_absolute_seconds")
            .map_err(db_error)?),
        60,
        31_536_000,
        "refresh_token_absolute_seconds",
    )?;
    let refresh_token_leeway_seconds = req.refresh_token_leeway_seconds.unwrap_or(
        current
            .col("refresh_token_leeway_seconds")
            .map_err(db_error)?,
    );
    if !(0..=300).contains(&refresh_token_leeway_seconds) {
        return Err(invalid(
            "refresh_token_leeway_seconds must be between 0 and 300 seconds",
        ));
    }
    let id_token_lifetime_seconds = check_range(
        req.id_token_lifetime_seconds
            .or(current.col("id_token_lifetime_seconds").map_err(db_error)?),
        60,
        86_400,
        "id_token_lifetime_seconds",
    )?;
    if let Some(tname) = current
        .col::<Option<String>>("client_type_name")
        .map_err(db_error)?
    {
        let resolved_type = crate::client_types::resolve_type(&s.pool, realm, &tname).await?;
        let snap = crate::client_types::ClientSnapshot {
            confidential: client_type_str == "confidential",
            token_endpoint_auth_method: if client_type_str == "confidential" {
                "client_secret"
            } else {
                "none"
            },
            standard_flow_enabled: current.col("standard_flow_enabled").map_err(db_error)?,
            redirect_uris: &redirect_uris,
            post_logout_redirect_uris: &post_logout_redirect_uris,
            backchannel_logout_uri: backchannel_logout_uri.as_deref(),
            backchannel_logout_session_required,
            device_authorization_enabled: current
                .col("device_authorization_enabled")
                .map_err(db_error)?,
            ciba_enabled: current.col("ciba_enabled").map_err(db_error)?,
            client_credentials_enabled,
            third_party,
            access_token_lifetime_seconds,
            refresh_token_idle_seconds,
            refresh_token_absolute_seconds,
            refresh_token_leeway_seconds,
            id_token_lifetime_seconds,
        };
        resolved_type.config.check_snapshot(&snap)?;
    }
    let revision: i32 = db::raw(
        "UPDATE oauth_clients SET display_name=COALESCE($2,display_name), third_party=$3,
            redirect_uris=$4, post_logout_redirect_uris=$5,
            backchannel_logout_uri=$6, backchannel_logout_session_required=$7,
            access_token_lifetime_seconds=$8, refresh_token_idle_seconds=$9,
            refresh_token_absolute_seconds=$10, refresh_token_leeway_seconds=$11,
            id_token_lifetime_seconds=$12, client_credentials_enabled=$13,
            buyer_revision=buyer_revision+1
         WHERE id=$1 RETURNING buyer_revision",
    )
    .bind(application)
    .bind(&name)
    .bind(third_party)
    .bind(serde_json::json!(redirect_uris))
    .bind(serde_json::json!(post_logout_redirect_uris))
    .bind(&backchannel_logout_uri)
    .bind(backchannel_logout_session_required)
    .bind(access_token_lifetime_seconds)
    .bind(refresh_token_idle_seconds)
    .bind(refresh_token_absolute_seconds)
    .bind(refresh_token_leeway_seconds)
    .bind(id_token_lifetime_seconds)
    .bind(client_credentials_enabled)
    .fetch_scalar_one(&tx)
    .await
    .map_err(application_write_error)?;
    if third_party && !was_third_party {
        // Grants issued under first-party lifetimes end when the stricter policy starts.
        db::raw(
            "UPDATE oauth_tokens SET revoked_at=now() WHERE client_pk=$1 AND revoked_at IS NULL",
        )
        .bind(application)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    }
    let settings_changed = name.is_some() || req.third_party.is_some();
    audit_user(
        &tx,
        c.tenant,
        c.user,
        if settings_changed {
            "application.updated"
        } else {
            "application.redirects_updated"
        },
        application,
        serde_json::json!({
            "realm_id": realm, "revision": revision, "name": name,
            "third_party": third_party, "third_party_changed": third_party != was_third_party,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RotateApplicationSecret {
    expected_revision: i32,
    confirmed: bool,
    /// Seconds the previous secret keeps working. 0 (the default) retires it immediately.
    #[serde(default)]
    grace_seconds: u32,
}

/// Upper bound for how long a rotated secret may stay valid (7 days).
const MAX_SECRET_GRACE_SECONDS: u32 = 604_800;

#[derive(Serialize)]
pub(crate) struct RotatedApplicationSecret {
    client_secret: String,
    /// RFC 3339 time at which the previous secret stops working, when a grace period applies.
    previous_secret_expires_at: Option<String>,
}

pub(crate) async fn rotate_application_secret(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, application)): Path<(Uuid, Uuid)>,
    Json(req): Json<RotateApplicationSecret>,
) -> Result<Json<RotatedApplicationSecret>, ApiError> {
    let c = owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    if !req.confirmed || req.expected_revision < 0 {
        return Err(invalid(
            "explicit rotation confirmation and a valid revision are required",
        ));
    }
    if req.grace_seconds > MAX_SECRET_GRACE_SECONDS {
        return Err(invalid("grace_seconds must be between 0 and 604800"));
    }
    let (client_secret, hash) = tokio::task::spawn_blocking(application_secret)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret hashing failed".into(),
            )
        })??;
    let tx = s.pool.begin().await.map_err(db_error)?;
    // Only a secret client rotates; the right-hand side reads the pre-update secret_hash, so the
    // current secret becomes the rotated one and any older rotated secret is dropped.
    let row = db::raw(
        "UPDATE oauth_clients c SET secret_hash=$5, buyer_revision=c.buyer_revision+1,
            rotated_secret_hash=CASE WHEN $6>0 THEN c.secret_hash END,
            rotated_secret_expires_at=CASE WHEN $6>0 THEN now()+make_interval(secs=>$6) END
         FROM realms r
         WHERE c.id=$1 AND c.realm_id=$2 AND r.id=c.realm_id AND r.tenant_id=$3
           AND r.enabled AND c.enabled AND c.client_type='confidential' AND c.secret_hash IS NOT NULL
           AND c.secret_jwt_encrypted IS NULL AND c.buyer_revision=$4
         RETURNING c.buyer_revision, c.rotated_secret_expires_at",
    )
    .bind(application)
    .bind(realm)
    .bind(c.tenant)
    .bind(req.expected_revision)
    .bind(hash)
    .bind(f64::from(req.grace_seconds))
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(application_conflict)?;
    let revision: i32 = row.col("buyer_revision").map_err(db_error)?;
    let previous_expires: Option<chrono::DateTime<chrono::Utc>> =
        row.col("rotated_secret_expires_at").map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "application.secret_rotated",
        application,
        serde_json::json!({"realm_id": realm, "revision": revision, "grace_seconds": req.grace_seconds}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(RotatedApplicationSecret {
        client_secret,
        previous_secret_expires_at: previous_expires.map(|t| t.to_rfc3339()),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InvalidateRotatedSecret {
    expected_revision: i32,
}

/// Ends a rotation grace period early: the previous secret stops working now.
pub(crate) async fn invalidate_rotated_application_secret(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, application)): Path<(Uuid, Uuid)>,
    Json(req): Json<InvalidateRotatedSecret>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let revision: i32 = db::raw(
        "UPDATE oauth_clients c SET rotated_secret_hash=NULL, rotated_secret_expires_at=NULL,
            buyer_revision=c.buyer_revision+1
         FROM realms r
         WHERE c.id=$1 AND c.realm_id=$2 AND r.id=c.realm_id AND r.tenant_id=$3
           AND r.enabled AND c.buyer_revision=$4 AND c.rotated_secret_hash IS NOT NULL
         RETURNING c.buyer_revision",
    )
    .bind(application)
    .bind(realm)
    .bind(c.tenant)
    .bind(req.expected_revision)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(application_conflict)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "application.rotated_secret_invalidated",
        application,
        serde_json::json!({"realm_id": realm, "revision": revision}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ApplicationLifecycleAction {
    Disable,
    Delete,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApplicationLifecycle {
    action: ApplicationLifecycleAction,
    expected_revision: i32,
    confirm_client_id: String,
}

pub(crate) async fn application_lifecycle(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, application)): Path<(Uuid, Uuid)>,
    Json(req): Json<ApplicationLifecycle>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    if req.expected_revision < 0 || !(2..=160).contains(&req.confirm_client_id.len()) {
        return Err(invalid("enter the application ID to confirm"));
    }
    let delete = matches!(req.action, ApplicationLifecycleAction::Delete);
    let tx = s.pool.begin().await.map_err(db_error)?;
    let revision: i32 = db::raw(
        "UPDATE oauth_clients c SET enabled=false, buyer_revision=c.buyer_revision+1,
            buyer_deleted_at=CASE WHEN $6 THEN now() ELSE NULL END,
            secret_hash=CASE WHEN $6 THEN NULL ELSE c.secret_hash END,
            rotated_secret_hash=CASE WHEN $6 THEN NULL ELSE c.rotated_secret_hash END,
            rotated_secret_expires_at=CASE WHEN $6 THEN NULL ELSE c.rotated_secret_expires_at END
         FROM realms r
         WHERE c.id=$1 AND c.realm_id=$2 AND r.id=c.realm_id AND r.tenant_id=$3
           AND r.enabled AND c.buyer_revision=$4 AND c.client_id=$5
           AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL AND (c.enabled OR $6)
         RETURNING c.buyer_revision",
    )
    .bind(application)
    .bind(realm)
    .bind(c.tenant)
    .bind(req.expected_revision)
    .bind(&req.confirm_client_id)
    .bind(delete)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(application_conflict)?;
    // Disabling or deleting ends every outstanding grant for the application.
    db::raw("UPDATE oauth_codes SET consumed_at=now() WHERE client_pk=$1 AND consumed_at IS NULL")
        .bind(application)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    db::raw("UPDATE oauth_tokens SET revoked_at=now() WHERE client_pk=$1 AND revoked_at IS NULL")
        .bind(application)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        if delete {
            "application.deleted"
        } else {
            "application.disabled"
        },
        application,
        serde_json::json!({"realm_id": realm, "revision": revision}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub(crate) struct BuyerScope {
    id: Uuid,
    name: String,
}

pub(crate) async fn application_scope_catalog(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<BuyerScope>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    let scopes = client_scopes::Entity::find()
        .filter(client_scopes::COLUMN.realm_id.eq(realm))
        .filter(client_scopes::COLUMN.tenant_id.eq(c.tenant))
        .order_by_asc(client_scopes::Column::Name)
        .all(&s.pool)
        .await
        .map_err(db_error)?
        .into_iter()
        .map(|m| BuyerScope {
            id: m.id,
            name: m.name,
        })
        .collect();
    Ok(Json(scopes))
}

#[derive(Deserialize, Serialize, sea_orm::FromQueryResult)]
#[serde(deny_unknown_fields)]
struct BuyerScopeAssignment {
    scope_id: Uuid,
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetApplicationScopes {
    expected_revision: i32,
    assignments: Vec<BuyerScopeAssignment>,
}

pub(crate) async fn set_application_scopes(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, application)): Path<(Uuid, Uuid)>,
    Json(req): Json<SetApplicationScopes>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, APPLICATIONS_MANAGE).await?;
    let ids: Vec<Uuid> = req.assignments.iter().map(|item| item.scope_id).collect();
    if req.expected_revision < 0
        || ids.len() > 50
        || ids.iter().collect::<std::collections::HashSet<_>>().len() != ids.len()
        || req
            .assignments
            .iter()
            .any(|item| !matches!(item.kind.as_str(), "default" | "optional"))
    {
        return Err(invalid("invalid scope assignments"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let revision: i32 = db::raw(
        "UPDATE oauth_clients c SET buyer_revision=c.buyer_revision+1 FROM realms r
         WHERE c.id=$1 AND c.realm_id=$2 AND r.id=c.realm_id AND r.tenant_id=$3
           AND r.enabled AND c.enabled AND c.buyer_revision=$4 RETURNING c.buyer_revision",
    )
    .bind(application)
    .bind(realm)
    .bind(c.tenant)
    .bind(req.expected_revision)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(application_conflict)?;
    let names: Vec<String> =
        db::raw("SELECT name FROM client_scopes WHERE realm_id=$1 AND tenant_id=$2 AND id=ANY($3)")
            .bind(realm)
            .bind(c.tenant)
            .bind(&ids)
            .fetch_scalar_all(&tx)
            .await
            .map_err(db_error)?;
    if names.len() != ids.len() || (!names.is_empty() && !names.iter().any(|name| name == "openid"))
    {
        return Err(invalid("choose scopes from this realm and include openid"));
    }
    let collision: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM client_scope_mappers WHERE tenant_id=$1 AND scope_id=ANY($2)
         GROUP BY config->>'claim' HAVING count(DISTINCT scope_id)>1)",
    )
    .bind(c.tenant)
    .bind(&ids)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;
    if collision {
        return Err(invalid("scope mappers have overlapping claims"));
    }
    client_scope_assignments::Entity::delete_many()
        .filter(client_scope_assignments::COLUMN.client_pk.eq(application))
        .filter(client_scope_assignments::COLUMN.realm_id.eq(realm))
        .filter(client_scope_assignments::COLUMN.tenant_id.eq(c.tenant))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    for item in &req.assignments {
        client_scope_assignments::Entity::insert(client_scope_assignments::ActiveModel {
            client_pk: Set(application),
            realm_id: Set(realm),
            tenant_id: Set(c.tenant),
            scope_id: Set(item.scope_id),
            kind: Set(item.kind.clone()),
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    audit_user(&tx, c.tenant, c.user, "application.scopes_updated", application,
        serde_json::json!({"realm_id": realm, "revision": revision, "assignments": req.assignments})).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(crate) struct ActivityQuery {
    days: Option<i32>,
    action: Option<String>,
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct ActivityEvent {
    id: Uuid,
    action: String,
    actor_kind: String,
    actor_id: Option<Uuid>,
    actor_label: String,
    resource_id: Option<Uuid>,
    client_ip: Option<String>,
    user_agent: Option<String>,
    recorded_at: String,
}

pub(crate) async fn activity(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Query(query): Query<ActivityQuery>,
) -> Result<Json<Vec<ActivityEvent>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    if !has_root_permission(&s, &c, "admin:audit:read").await? {
        return Err(forbidden());
    }
    let days = query.days.unwrap_or(7);
    if !matches!(days, 1 | 7 | 30) || query.action.as_ref().is_some_and(|value| value.len() > 100) {
        return Err(invalid("invalid activity filter"));
    }
    db::raw(
        "SELECT a.id, a.action, a.actor_kind, a.actor_id,
          CASE a.actor_kind
            WHEN 'operator' THEN 'System operator'
            WHEN 'historical' THEN 'Historical record'
            WHEN 'system' THEN 'Identity service'
            ELSE COALESCE(NULLIF(trim(concat_ws(' ', NULLIF(trim(u.first_name), ''), NULLIF(trim(u.last_name), ''))), ''), u.email, u.username, 'Workspace member')
          END AS actor_label,
          a.resource_id, NULLIF(a.details->>'client_ip', '') AS client_ip,
          NULLIF(a.details->>'user_agent', '') AS user_agent,
          to_char(a.recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS recorded_at
         FROM audit_events a LEFT JOIN users u ON u.tenant_id=a.tenant_id AND u.id=a.actor_id
         WHERE a.tenant_id=$1 AND a.recorded_at>=now()-make_interval(days=>$2)
           AND ($3::text IS NULL OR a.action=$3)
           AND (a.realm_id=$4 OR (a.realm_id IS NULL AND (u.realm_id=$4 OR a.details->>'realm_id'=$4::text)))
         ORDER BY a.recorded_at DESC, a.id DESC LIMIT 100",
    )
    .bind(c.tenant)
    .bind(days)
    .bind(query.action)
    .bind(c.realm)
    .fetch_model_all(&s.pool)
    .await
    .map(Json)
    .map_err(db_error)
}

#[derive(Serialize)]
pub(crate) struct ActivitySummary {
    users: i64,
    applications: i64,
    api_clients: i64,
    connections: i64,
}

/// Counts are scoped to the caller's tenant. API clients are enabled, non-deleted
/// OAuth applications; there is no separate resource-server registry in this model.
pub(crate) async fn activity_summary(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<ActivitySummary>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    if !has_root_permission(&s, &c, "admin:audit:read").await? {
        return Err(forbidden());
    }
    let row = db::raw(
        "SELECT
           (SELECT count(*) FROM users u WHERE u.tenant_id=$1 AND u.realm_id=$2) AS users,
           (SELECT count(*) FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
             WHERE r.tenant_id=$1 AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL) AS applications,
           (SELECT count(*) FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
             WHERE r.tenant_id=$1 AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL AND c.enabled) AS api_clients,
           (SELECT count(*) FROM external_identity_providers p JOIN realms r ON r.id=p.realm_id
             WHERE r.tenant_id=$1 AND p.buyer_managed) AS connections",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .fetch_one(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(ActivitySummary {
        users: row.col("users").map_err(db_error)?,
        applications: row.col("applications").map_err(db_error)?,
        api_clients: row.col("api_clients").map_err(db_error)?,
        connections: row.col("connections").map_err(db_error)?,
    }))
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct ActivityDailyMetric {
    day: String,
    daily_active_users: i64,
    signups: i64,
    failed_logins: i64,
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct ActivityRetentionMetric {
    cohort: String,
    signups: i64,
    day_1_percent: Option<f64>,
    day_7_percent: Option<f64>,
}

#[derive(Serialize)]
pub(crate) struct ActivityAnalytics {
    daily: Vec<ActivityDailyMetric>,
    retention: Vec<ActivityRetentionMetric>,
}

/// Thirty days of tenant-isolated activity. Signups and failed password logins
/// are measured from migration 0056 onward; older user rows remain unbackfilled.
pub(crate) async fn activity_analytics(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<ActivityAnalytics>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    if !has_root_permission(&s, &c, "admin:audit:read").await? {
        return Err(forbidden());
    }
    let daily = db::raw(
        "WITH dates AS (
           SELECT generate_series(((now() AT TIME ZONE 'UTC')::date - 29),
                                  (now() AT TIME ZONE 'UTC')::date, interval '1 day')::date AS day
         ), active AS (
           SELECT (a.recorded_at AT TIME ZONE 'UTC')::date AS day, count(DISTINCT a.actor_id)::bigint AS value
           FROM audit_events a
           WHERE a.tenant_id=$1 AND a.action='session.started' AND a.actor_id IS NOT NULL
             AND EXISTS (SELECT 1 FROM users au WHERE au.tenant_id=a.tenant_id
                         AND au.id=a.actor_id AND au.realm_id=$2)
             AND (a.recorded_at AT TIME ZONE 'UTC')::date >= (now() AT TIME ZONE 'UTC')::date - 29
           GROUP BY 1
         ), signups AS (
           SELECT (u.created_at AT TIME ZONE 'UTC')::date AS day, count(*)::bigint AS value
           FROM users u
           WHERE u.tenant_id=$1 AND u.realm_id=$2 AND u.created_at IS NOT NULL
             AND (u.created_at AT TIME ZONE 'UTC')::date >= (now() AT TIME ZONE 'UTC')::date - 29
           GROUP BY 1
         )
         SELECT to_char(d.day, 'YYYY-MM-DD') AS day,
                COALESCE(a.value,0)::bigint AS daily_active_users,
                COALESCE(s.value,0)::bigint AS signups,
                COALESCE(f.failures,0)::bigint AS failed_logins
         FROM dates d
         LEFT JOIN active a ON a.day=d.day
         LEFT JOIN signups s ON s.day=d.day
         LEFT JOIN realm_daily_login_failures f ON f.tenant_id=$1 AND f.realm_id=$2 AND f.activity_date=d.day
         ORDER BY d.day",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .fetch_model_all::<ActivityDailyMetric, _>(&s.pool)
    .await
    .map_err(db_error)?;

    let retention = db::raw(
        "WITH dates AS (
           SELECT generate_series(((now() AT TIME ZONE 'UTC')::date - 29),
                                  (now() AT TIME ZONE 'UTC')::date, interval '1 day')::date AS cohort_day
         ), cohorts AS (
           SELECT (u.created_at AT TIME ZONE 'UTC')::date AS cohort_day, u.id AS user_id
           FROM users u
           WHERE u.tenant_id=$1 AND u.realm_id=$2 AND u.created_at IS NOT NULL
             AND (u.created_at AT TIME ZONE 'UTC')::date >= (now() AT TIME ZONE 'UTC')::date - 29
         ), cohort_sizes AS (
           SELECT cohort_day, count(*)::bigint AS size FROM cohorts GROUP BY cohort_day
         ), retained AS (
           SELECT c.cohort_day,
             count(*) FILTER (WHERE EXISTS (
               SELECT 1 FROM audit_events a WHERE a.tenant_id=$1 AND a.actor_id=c.user_id
                 AND a.action='session.started'
                 AND (a.recorded_at AT TIME ZONE 'UTC')::date=c.cohort_day+1
             ))::bigint AS day_1,
             count(*) FILTER (WHERE EXISTS (
               SELECT 1 FROM audit_events a WHERE a.tenant_id=$1 AND a.actor_id=c.user_id
                 AND a.action='session.started'
                 AND (a.recorded_at AT TIME ZONE 'UTC')::date=c.cohort_day+7
             ))::bigint AS day_7
           FROM cohorts c GROUP BY c.cohort_day
         )
         SELECT to_char(d.cohort_day, 'YYYY-MM-DD') AS cohort,
                COALESCE(cs.size,0)::bigint AS signups,
                CASE WHEN d.cohort_day+1 < (now() AT TIME ZONE 'UTC')::date AND cs.size>0
                  THEN 100.0 * COALESCE(r.day_1,0) / cs.size ELSE NULL END::double precision AS day_1_percent,
                CASE WHEN d.cohort_day+7 < (now() AT TIME ZONE 'UTC')::date AND cs.size>0
                  THEN 100.0 * COALESCE(r.day_7,0) / cs.size ELSE NULL END::double precision AS day_7_percent
         FROM dates d LEFT JOIN cohort_sizes cs ON cs.cohort_day=d.cohort_day
         LEFT JOIN retained r ON r.cohort_day=d.cohort_day
         ORDER BY d.cohort_day",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .fetch_model_all::<ActivityRetentionMetric, _>(&s.pool)
    .await
    .map_err(db_error)?;

    Ok(Json(ActivityAnalytics { daily, retention }))
}

pub(crate) async fn authentication_policy(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<flows::Policy>, ApiError> {
    let c = owner(&s, &headers, &method, realm, SUBSCRIPTION_READ).await?;
    if !has_root_permission(&s, &c, "admin:authentication:manage").await? {
        return Err(forbidden());
    }
    Ok(Json(flows::policy(&s.pool, realm).await?))
}

#[derive(Serialize)]
pub(crate) struct AuthenticationRole {
    id: Uuid,
    name: String,
}

pub(crate) async fn authentication_roles(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<AuthenticationRole>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, SUBSCRIPTION_READ).await?;
    if !has_root_permission(&s, &c, "admin:authentication:manage").await? {
        return Err(forbidden());
    }
    let roles = roles::Entity::find()
        .filter(roles::COLUMN.tenant_id.eq(c.tenant))
        .filter(roles::COLUMN.realm_id.eq(c.realm))
        .order_by_asc(roles::Column::Name)
        .order_by_asc(roles::Column::Id)
        .all(&s.pool)
        .await
        .map_err(db_error)?
        .into_iter()
        .map(|r| AuthenticationRole {
            id: r.id,
            name: r.name,
        })
        .collect();
    Ok(Json(roles))
}

pub(crate) async fn update_authentication_policy(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(mut policy): Json<flows::Policy>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:authentication:manage").await?;
    flows::validate_policy(&policy)?;
    policy.otp_roles.sort();
    policy.otp_roles.dedup();
    let role_count: i64 =
        db::raw("SELECT count(*) FROM roles WHERE tenant_id=$1 AND id=ANY($2) AND realm_id=$3")
            .bind(c.tenant)
            .bind(&policy.otp_roles)
            .bind(c.realm)
            .fetch_scalar_one(&s.pool)
            .await
            .map_err(db_error)?;
    if role_count != policy.otp_roles.len() as i64 {
        return Err(invalid("OTP roles must belong to this environment"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("INSERT INTO realm_authentication_policies(realm_id,otp,otp_roles,verify_email,terms_required,reset_password_allowed,passwordless_email) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(realm_id) DO UPDATE SET otp=EXCLUDED.otp,otp_roles=EXCLUDED.otp_roles,verify_email=EXCLUDED.verify_email,terms_required=EXCLUDED.terms_required,reset_password_allowed=EXCLUDED.reset_password_allowed,passwordless_email=EXCLUDED.passwordless_email,updated_at=now()")
        .bind(realm).bind(&policy.otp).bind(&policy.otp_roles).bind(policy.verify_email)
        .bind(policy.terms_required).bind(policy.reset_password_allowed).bind(policy.passwordless_email)
        .execute(&tx).await.map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "realm.authentication_policy.updated",
        realm,
        serde_json::json!({"otp": policy.otp, "otp_roles": policy.otp_roles,
          "verify_email": policy.verify_email, "terms_required": policy.terms_required,
          "reset_password_allowed": policy.reset_password_allowed,
          "passwordless_email": policy.passwordless_email}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_security_policy(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<security_policy::TenantSecurityPolicy>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:authentication:manage").await?;
    Ok(Json(security_policy::load(&s.pool, c.tenant).await?))
}

pub(crate) async fn update_security_policy(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(policy): Json<security_policy::TenantSecurityPolicy>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:authentication:manage").await?;
    policy.validate()?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    security_policy::store(&tx, c.tenant, policy).await?;
    db::raw("UPDATE user_sessions SET expires_at=LEAST(expires_at,created_at+make_interval(mins=>$2)) WHERE tenant_id=$1 AND expires_at>now()")
        .bind(c.tenant)
        .bind(i32::from(policy.session_lifetime_minutes))
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "tenant.security_policy.updated",
        c.tenant,
        serde_json::to_value(policy).map_err(|_| invalid("invalid security policy"))?,
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct LoginBranding {
    pub brand_name: String,
    pub welcome_message: String,
    pub primary_color: String,
    #[serde(skip_deserializing)]
    pub logo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_css: Option<String>,
}

impl Default for LoginBranding {
    fn default() -> Self {
        Self {
            brand_name: "Identity".into(),
            welcome_message:
                "Use your account credentials or a passkey to continue to your organization.".into(),
            primary_color: "#174B70".into(),
            logo_url: None,
            favicon_url: None,
            background_color: None,
            custom_css: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrandingLogoUpload {
    data_base64: String,
}

fn png_crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb88320 & mask);
        }
    }
    !crc
}

pub(crate) fn validate_branding_png(bytes: &[u8]) -> Result<(i32, i32), ApiError> {
    const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 45 || bytes.len() > 1_048_576 || !bytes.starts_with(SIGNATURE) {
        return Err(invalid("logo must be a PNG image no larger than 1 MiB"));
    }
    let mut offset = 8usize;
    let mut dimensions = None;
    let mut image_data = Vec::new();
    let mut saw_data = false;
    let mut ended_data = false;
    let mut saw_end = false;
    while offset + 12 <= bytes.len() {
        let length = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        let chunk_end = offset
            .checked_add(12)
            .and_then(|end| end.checked_add(length))
            .filter(|end| *end <= bytes.len())
            .ok_or(invalid("invalid PNG chunk"))?;
        let kind = &bytes[offset + 4..offset + 8];
        let data = &bytes[offset + 8..offset + 8 + length];
        let expected_crc =
            u32::from_be_bytes(bytes[offset + 8 + length..chunk_end].try_into().unwrap());
        if png_crc32(&bytes[offset + 4..offset + 8 + length]) != expected_crc {
            return Err(invalid("invalid PNG checksum"));
        }
        match kind {
            b"IHDR" if dimensions.is_none() && length == 13 => {
                let width = u32::from_be_bytes(data[..4].try_into().unwrap());
                let height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                if width == 0
                    || height == 0
                    || width > 2048
                    || height > 2048
                    || width.saturating_mul(height) > 4_194_304
                    || data[8] != 8
                    || data[9] != 6
                    || data[10] != 0
                    || data[11] != 0
                    || data[12] != 0
                {
                    return Err(invalid(
                        "logo PNG must be non-interlaced 8-bit RGBA and at most 2048 by 2048",
                    ));
                }
                dimensions = Some((width as i32, height as i32));
            }
            b"IDAT" if dimensions.is_some() && !ended_data => {
                saw_data = true;
                if image_data.len().saturating_add(data.len()) > 1_048_576 {
                    return Err(invalid("logo PNG data is too large"));
                }
                image_data.extend_from_slice(data);
            }
            b"IEND" if saw_data && length == 0 => {
                saw_end = true;
                offset = chunk_end;
                break;
            }
            b"acTL" => return Err(invalid("animated PNG logos are not supported")),
            _ if kind[0].is_ascii_uppercase() => return Err(invalid("unsupported PNG chunk")),
            _ if saw_data => ended_data = true,
            _ => {}
        }
        offset = chunk_end;
    }
    let (width, height) = dimensions.ok_or(invalid("invalid PNG header"))?;
    if !saw_end || offset != bytes.len() || image_data.is_empty() {
        return Err(invalid("invalid PNG structure"));
    }
    let expected = ((width as usize) * 4 + 1) * height as usize;
    let mut decoded = Vec::new();
    flate2::read::ZlibDecoder::new(image_data.as_slice())
        .take((expected + 1) as u64)
        .read_to_end(&mut decoded)
        .map_err(|_| invalid("invalid PNG image data"))?;
    if decoded.len() != expected
        || decoded
            .iter()
            .step_by(width as usize * 4 + 1)
            .any(|filter| *filter > 4)
    {
        return Err(invalid("invalid PNG image data"));
    }
    Ok((width, height))
}

pub(crate) fn validate_branding_favicon(
    bytes: &[u8],
) -> Result<(i32, i32, &'static str), ApiError> {
    const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 45 || bytes.len() > 262_144 {
        return Err(invalid("favicon must be between 45 B and 256 KiB"));
    }
    if bytes.starts_with(PNG_SIGNATURE) {
        let (width, height) = validate_branding_png(bytes)?;
        if width > 512 || height > 512 {
            return Err(invalid("favicon dimensions must not exceed 512x512"));
        }
        return Ok((width, height, "image/png"));
    }
    if bytes.len() >= 22 && bytes[0..4] == [0, 0, 1, 0] {
        let count = u16::from_le_bytes([bytes[4], bytes[5]]);
        if count == 0 {
            return Err(invalid("invalid ICO header"));
        }
        let width = if bytes[6] == 0 { 256 } else { bytes[6] as i32 };
        let height = if bytes[7] == 0 { 256 } else { bytes[7] as i32 };
        return Ok((width, height, "image/x-icon"));
    }
    Err(invalid("favicon must be a valid PNG or ICO file"))
}

async fn delete_asset_if_unused(tx: &DbTx, asset_id: Uuid) -> Result<(), ApiError> {
    let is_used: bool = db::raw(
        "SELECT EXISTS (
           SELECT 1 FROM realm_login_branding WHERE logo_asset_id=$1 OR favicon_asset_id=$1
           UNION ALL
           SELECT 1 FROM application_login_branding WHERE logo_asset_id=$1 OR favicon_asset_id=$1
           UNION ALL
           SELECT 1 FROM organization_login_branding WHERE logo_asset_id=$1 OR favicon_asset_id=$1
         )",
    )
    .bind(asset_id)
    .fetch_scalar_one(tx)
    .await
    .map_err(db_error)?;

    if !is_used {
        login_branding_assets::Entity::delete_many()
            .filter(login_branding_assets::COLUMN.id.eq(asset_id))
            .exec(tx)
            .await
            .map_err(db_error)?;
    }
    Ok(())
}

pub(crate) async fn upload_realm_logo(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<BrandingLogoUpload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    if req.data_base64.len() > 1_398_104 {
        return Err(invalid("logo PNG data is too large"));
    }
    let content = STANDARD
        .decode(req.data_base64)
        .map_err(|_| invalid("logo must be base64 PNG data"))?;
    let (width, height) = validate_branding_png(&content)?;
    let id = Uuid::new_v4();
    let hash = sha2::Sha256::digest(&content).to_vec();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let previous = db::raw(
        "SELECT b.logo_asset_id FROM realm_login_branding b JOIN realms r ON r.id=b.realm_id
         WHERE b.realm_id=$1 AND r.tenant_id=$2 AND r.enabled",
    )
    .bind(realm)
    .bind(c.tenant)
    .fetch_scalar_optional::<Option<Uuid>, _>(&tx)
    .await
    .map_err(db_error)?
    .flatten();
    login_branding_assets::Entity::insert(login_branding_assets::ActiveModel {
        id: Set(id),
        realm_id: Set(realm),
        content: Set(content),
        sha256: Set(hash.clone()),
        width: Set(width),
        height: Set(height),
        content_type: Set("image/png".to_owned()),
        asset_type: Set("logo".to_owned()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    let result = db::raw(
        "INSERT INTO realm_login_branding(realm_id,brand_name,welcome_message,primary_color,logo_asset_id)
         SELECT r.id,'Identity','Use your account credentials or a passkey to continue to your organization.','#174B70',$3
         FROM realms r WHERE r.id=$1 AND r.tenant_id=$2 AND r.enabled
         ON CONFLICT(realm_id) DO UPDATE SET logo_asset_id=EXCLUDED.logo_asset_id,updated_at=now()",
    )
    .bind(realm).bind(c.tenant).bind(id)
    .execute(&tx).await.map_err(db_error)?;
    if result != 1 {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    audit_user(&tx, c.tenant, c.user, "realm.login_branding.logo_updated", realm,
        serde_json::json!({"content_type":"image/png","width":width,"height":height,"sha256":hex::encode(hash)})).await?;
    if let Some(previous) = previous {
        delete_asset_if_unused(&tx, previous).await?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"logo_url":format!("/browser/login-assets/{id}")})),
    ))
}

pub(crate) async fn clear_realm_logo(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = db::raw(
        "SELECT b.logo_asset_id FROM realm_login_branding b JOIN realms r ON r.id=b.realm_id
         WHERE b.realm_id=$1 AND r.tenant_id=$2 AND r.enabled",
    )
    .bind(realm)
    .bind(c.tenant)
    .fetch_tuple_optional::<(Option<Uuid>,), _>(&tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "realm branding not found".into()))?;
    let asset = row
        .0
        .ok_or((StatusCode::NOT_FOUND, "logo not configured".into()))?;
    db::raw(
        "UPDATE realm_login_branding SET logo_asset_id=NULL,updated_at=now() WHERE realm_id=$1",
    )
    .bind(realm)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "realm.login_branding.logo_cleared",
        realm,
        serde_json::json!({"asset_id":asset}),
    )
    .await?;
    delete_asset_if_unused(&tx, asset).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn upload_realm_favicon(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<BrandingLogoUpload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    if req.data_base64.len() > 349_525 {
        return Err(invalid("favicon data is too large"));
    }
    let content = STANDARD
        .decode(req.data_base64)
        .map_err(|_| invalid("favicon must be base64 data"))?;
    let (width, height, content_type) = validate_branding_favicon(&content)?;
    let id = Uuid::new_v4();
    let hash = sha2::Sha256::digest(&content).to_vec();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let previous = db::raw(
        "SELECT b.favicon_asset_id FROM realm_login_branding b JOIN realms r ON r.id=b.realm_id
         WHERE b.realm_id=$1 AND r.tenant_id=$2 AND r.enabled",
    )
    .bind(realm)
    .bind(c.tenant)
    .fetch_scalar_optional::<Option<Uuid>, _>(&tx)
    .await
    .map_err(db_error)?
    .flatten();
    login_branding_assets::Entity::insert(login_branding_assets::ActiveModel {
        id: Set(id),
        realm_id: Set(realm),
        content: Set(content),
        sha256: Set(hash.clone()),
        width: Set(width),
        height: Set(height),
        content_type: Set(content_type.to_owned()),
        asset_type: Set("favicon".to_owned()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    let result = db::raw(
        "INSERT INTO realm_login_branding(realm_id,brand_name,welcome_message,primary_color,favicon_asset_id)
         SELECT r.id,'Identity','Use your account credentials or a passkey to continue to your organization.','#174B70',$3
         FROM realms r WHERE r.id=$1 AND r.tenant_id=$2 AND r.enabled
         ON CONFLICT(realm_id) DO UPDATE SET favicon_asset_id=EXCLUDED.favicon_asset_id,updated_at=now()",
    )
    .bind(realm).bind(c.tenant).bind(id)
    .execute(&tx).await.map_err(db_error)?;
    if result != 1 {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    audit_user(&tx, c.tenant, c.user, "realm.login_branding.favicon_updated", realm,
        serde_json::json!({"content_type":content_type,"width":width,"height":height,"sha256":hex::encode(hash)})).await?;
    if let Some(previous) = previous {
        delete_asset_if_unused(&tx, previous).await?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"favicon_url":format!("/browser/login-assets/{id}")})),
    ))
}

pub(crate) async fn clear_realm_favicon(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = db::raw(
        "SELECT b.favicon_asset_id FROM realm_login_branding b JOIN realms r ON r.id=b.realm_id
         WHERE b.realm_id=$1 AND r.tenant_id=$2 AND r.enabled",
    )
    .bind(realm)
    .bind(c.tenant)
    .fetch_tuple_optional::<(Option<Uuid>,), _>(&tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "realm branding not found".into()))?;
    let asset = row
        .0
        .ok_or((StatusCode::NOT_FOUND, "favicon not configured".into()))?;
    db::raw(
        "UPDATE realm_login_branding SET favicon_asset_id=NULL,updated_at=now() WHERE realm_id=$1",
    )
    .bind(realm)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "realm.login_branding.favicon_cleared",
        realm,
        serde_json::json!({"asset_id":asset}),
    )
    .await?;
    delete_asset_if_unused(&tx, asset).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn upload_scoped_logo(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, scope, target)): Path<(Uuid, String, Uuid)>,
    Json(req): Json<BrandingLogoUpload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    if req.data_base64.len() > 1_398_104 {
        return Err(invalid("logo PNG data is too large"));
    }
    let content = STANDARD
        .decode(req.data_base64)
        .map_err(|_| invalid("logo must be base64 PNG data"))?;
    let (width, height) = validate_branding_png(&content)?;
    let id = Uuid::new_v4();
    let hash = sha2::Sha256::digest(&content).to_vec();
    let tx = s.pool.begin().await.map_err(db_error)?;

    let (previous, affected) = match scope.as_str() {
        "application" => {
            let prev = db::raw(
                "SELECT b.logo_asset_id FROM application_login_branding b
                 JOIN oauth_clients c ON c.id=b.application_id JOIN realms r ON r.id=c.realm_id
                 WHERE b.application_id=$1 AND c.realm_id=$2 AND r.tenant_id=$3 AND r.enabled AND c.enabled AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL",
            )
            .bind(target).bind(realm).bind(c.tenant)
            .fetch_scalar_optional::<Option<Uuid>, _>(&tx).await.map_err(db_error)?.flatten();

            login_branding_assets::Entity::insert(login_branding_assets::ActiveModel {
                id: Set(id),
                realm_id: Set(realm),
                content: Set(content),
                sha256: Set(hash.clone()),
                width: Set(width),
                height: Set(height),
                content_type: Set("image/png".to_owned()),
                asset_type: Set("logo".to_owned()),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;

            let aff = db::raw(
                "INSERT INTO application_login_branding(application_id,brand_name,welcome_message,primary_color,logo_asset_id)
                 SELECT c.id,'Identity','Use your account credentials or a passkey to continue to your organization.','#174B70',$4
                 FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
                 WHERE c.id=$1 AND c.realm_id=$2 AND r.tenant_id=$3 AND r.enabled AND c.enabled AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL
                 ON CONFLICT(application_id) DO UPDATE SET logo_asset_id=EXCLUDED.logo_asset_id,updated_at=now()",
            )
            .bind(target).bind(realm).bind(c.tenant).bind(id)
            .execute(&tx).await.map_err(db_error)?;
            (prev, aff)
        }
        "organization" => {
            let prev = db::raw(
                "SELECT b.logo_asset_id FROM organization_login_branding b
                 JOIN organizations o ON o.id=b.organization_id AND o.tenant_id=b.tenant_id
                 JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
                 WHERE b.organization_id=$1 AND b.tenant_id=$2 AND r.id=$3 AND r.enabled",
            )
            .bind(target)
            .bind(c.tenant)
            .bind(realm)
            .fetch_scalar_optional::<Option<Uuid>, _>(&tx)
            .await
            .map_err(db_error)?
            .flatten();

            login_branding_assets::Entity::insert(login_branding_assets::ActiveModel {
                id: Set(id),
                realm_id: Set(realm),
                content: Set(content),
                sha256: Set(hash.clone()),
                width: Set(width),
                height: Set(height),
                content_type: Set("image/png".to_owned()),
                asset_type: Set("logo".to_owned()),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;

            let aff = db::raw(
                "INSERT INTO organization_login_branding(tenant_id,organization_id,brand_name,welcome_message,primary_color,logo_asset_id)
                 SELECT o.tenant_id,o.id,'Identity','Use your account credentials or a passkey to continue to your organization.','#174B70',$4
                 FROM organizations o JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
                 WHERE o.id=$1 AND o.tenant_id=$2 AND r.id=$3 AND r.enabled
                 ON CONFLICT(tenant_id,organization_id) DO UPDATE SET logo_asset_id=EXCLUDED.logo_asset_id,updated_at=now()",
            )
            .bind(target).bind(c.tenant).bind(realm).bind(id)
            .execute(&tx).await.map_err(db_error)?;
            (prev, aff)
        }
        _ => return Err(invalid("unknown branding scope")),
    };

    if affected != 1 {
        return Err((StatusCode::NOT_FOUND, "branding target not found".into()));
    }

    audit_user(&tx, c.tenant, c.user, &format!("realm.login_branding.{scope}_logo_updated"), target,
        serde_json::json!({"content_type":"image/png","width":width,"height":height,"sha256":hex::encode(hash)})).await?;

    if let Some(prev) = previous {
        delete_asset_if_unused(&tx, prev).await?;
    }

    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"logo_url":format!("/browser/login-assets/{id}")})),
    ))
}

pub(crate) async fn clear_scoped_logo(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, scope, target)): Path<(Uuid, String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;

    let asset = match scope.as_str() {
        "application" => {
            let row = db::raw(
                "SELECT b.logo_asset_id FROM application_login_branding b
                 JOIN oauth_clients c ON c.id=b.application_id JOIN realms r ON r.id=c.realm_id
                 WHERE b.application_id=$1 AND c.realm_id=$2 AND r.tenant_id=$3 AND r.enabled AND c.enabled AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL",
            )
            .bind(target).bind(realm).bind(c.tenant)
            .fetch_scalar_optional::<Option<Uuid>, _>(&tx).await.map_err(db_error)?
            .ok_or((StatusCode::NOT_FOUND, "branding target not found".into()))?
            .ok_or((StatusCode::NOT_FOUND, "logo not configured".into()))?;

            db::raw("UPDATE application_login_branding SET logo_asset_id=NULL,updated_at=now() WHERE application_id=$1")
                .bind(target).execute(&tx).await.map_err(db_error)?;
            row
        }
        "organization" => {
            let row = db::raw(
                "SELECT b.logo_asset_id FROM organization_login_branding b
                 JOIN organizations o ON o.id=b.organization_id AND o.tenant_id=b.tenant_id
                 JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
                 WHERE b.organization_id=$1 AND b.tenant_id=$2 AND r.id=$3 AND r.enabled",
            )
            .bind(target)
            .bind(c.tenant)
            .bind(realm)
            .fetch_scalar_optional::<Option<Uuid>, _>(&tx)
            .await
            .map_err(db_error)?
            .ok_or((StatusCode::NOT_FOUND, "branding target not found".into()))?
            .ok_or((StatusCode::NOT_FOUND, "logo not configured".into()))?;

            db::raw("UPDATE organization_login_branding SET logo_asset_id=NULL,updated_at=now() WHERE organization_id=$1 AND tenant_id=$2")
                .bind(target).bind(c.tenant).execute(&tx).await.map_err(db_error)?;
            row
        }
        _ => return Err(invalid("unknown branding scope")),
    };

    audit_user(
        &tx,
        c.tenant,
        c.user,
        &format!("realm.login_branding.{scope}_logo_cleared"),
        target,
        serde_json::json!({"asset_id":asset}),
    )
    .await?;

    delete_asset_if_unused(&tx, asset).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn upload_scoped_favicon(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, scope, target)): Path<(Uuid, String, Uuid)>,
    Json(req): Json<BrandingLogoUpload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    if req.data_base64.len() > 349_525 {
        return Err(invalid("favicon data is too large"));
    }
    let content = STANDARD
        .decode(req.data_base64)
        .map_err(|_| invalid("favicon must be base64 data"))?;
    let (width, height, content_type) = validate_branding_favicon(&content)?;
    let id = Uuid::new_v4();
    let hash = sha2::Sha256::digest(&content).to_vec();
    let tx = s.pool.begin().await.map_err(db_error)?;

    let (previous, affected) = match scope.as_str() {
        "application" => {
            let prev = db::raw(
                "SELECT b.favicon_asset_id FROM application_login_branding b
                 JOIN oauth_clients c ON c.id=b.application_id JOIN realms r ON r.id=c.realm_id
                 WHERE b.application_id=$1 AND c.realm_id=$2 AND r.tenant_id=$3 AND r.enabled AND c.enabled AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL",
            )
            .bind(target).bind(realm).bind(c.tenant)
            .fetch_scalar_optional::<Option<Uuid>, _>(&tx).await.map_err(db_error)?.flatten();

            login_branding_assets::Entity::insert(login_branding_assets::ActiveModel {
                id: Set(id),
                realm_id: Set(realm),
                content: Set(content),
                sha256: Set(hash.clone()),
                width: Set(width),
                height: Set(height),
                content_type: Set(content_type.to_owned()),
                asset_type: Set("favicon".to_owned()),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;

            let aff = db::raw(
                "INSERT INTO application_login_branding(application_id,brand_name,welcome_message,primary_color,favicon_asset_id)
                 SELECT c.id,'Identity','Use your account credentials or a passkey to continue to your organization.','#174B70',$4
                 FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
                 WHERE c.id=$1 AND c.realm_id=$2 AND r.tenant_id=$3 AND r.enabled AND c.enabled AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL
                 ON CONFLICT(application_id) DO UPDATE SET favicon_asset_id=EXCLUDED.favicon_asset_id,updated_at=now()",
            )
            .bind(target).bind(realm).bind(c.tenant).bind(id)
            .execute(&tx).await.map_err(db_error)?;
            (prev, aff)
        }
        "organization" => {
            let prev = db::raw(
                "SELECT b.favicon_asset_id FROM organization_login_branding b
                 JOIN organizations o ON o.id=b.organization_id AND o.tenant_id=b.tenant_id
                 JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
                 WHERE b.organization_id=$1 AND b.tenant_id=$2 AND r.id=$3 AND r.enabled",
            )
            .bind(target)
            .bind(c.tenant)
            .bind(realm)
            .fetch_scalar_optional::<Option<Uuid>, _>(&tx)
            .await
            .map_err(db_error)?
            .flatten();

            login_branding_assets::Entity::insert(login_branding_assets::ActiveModel {
                id: Set(id),
                realm_id: Set(realm),
                content: Set(content),
                sha256: Set(hash.clone()),
                width: Set(width),
                height: Set(height),
                content_type: Set(content_type.to_owned()),
                asset_type: Set("favicon".to_owned()),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;

            let aff = db::raw(
                "INSERT INTO organization_login_branding(tenant_id,organization_id,brand_name,welcome_message,primary_color,favicon_asset_id)
                 SELECT o.tenant_id,o.id,'Identity','Use your account credentials or a passkey to continue to your organization.','#174B70',$4
                 FROM organizations o JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
                 WHERE o.id=$1 AND o.tenant_id=$2 AND r.id=$3 AND r.enabled
                 ON CONFLICT(tenant_id,organization_id) DO UPDATE SET favicon_asset_id=EXCLUDED.favicon_asset_id,updated_at=now()",
            )
            .bind(target).bind(c.tenant).bind(realm).bind(id)
            .execute(&tx).await.map_err(db_error)?;
            (prev, aff)
        }
        _ => return Err(invalid("unknown branding scope")),
    };

    if affected != 1 {
        return Err((StatusCode::NOT_FOUND, "branding target not found".into()));
    }

    audit_user(&tx, c.tenant, c.user, &format!("realm.login_branding.{scope}_favicon_updated"), target,
        serde_json::json!({"content_type":content_type,"width":width,"height":height,"sha256":hex::encode(hash)})).await?;

    if let Some(prev) = previous {
        delete_asset_if_unused(&tx, prev).await?;
    }

    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"favicon_url":format!("/browser/login-assets/{id}")})),
    ))
}

pub(crate) async fn clear_scoped_favicon(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, scope, target)): Path<(Uuid, String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;

    let asset = match scope.as_str() {
        "application" => {
            let row = db::raw(
                "SELECT b.favicon_asset_id FROM application_login_branding b
                 JOIN oauth_clients c ON c.id=b.application_id JOIN realms r ON r.id=c.realm_id
                 WHERE b.application_id=$1 AND c.realm_id=$2 AND r.tenant_id=$3 AND r.enabled AND c.enabled AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL",
            )
            .bind(target).bind(realm).bind(c.tenant)
            .fetch_scalar_optional::<Option<Uuid>, _>(&tx).await.map_err(db_error)?
            .ok_or((StatusCode::NOT_FOUND, "branding target not found".into()))?
            .ok_or((StatusCode::NOT_FOUND, "favicon not configured".into()))?;

            db::raw("UPDATE application_login_branding SET favicon_asset_id=NULL,updated_at=now() WHERE application_id=$1")
                .bind(target).execute(&tx).await.map_err(db_error)?;
            row
        }
        "organization" => {
            let row = db::raw(
                "SELECT b.favicon_asset_id FROM organization_login_branding b
                 JOIN organizations o ON o.id=b.organization_id AND o.tenant_id=b.tenant_id
                 JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
                 WHERE b.organization_id=$1 AND b.tenant_id=$2 AND r.id=$3 AND r.enabled",
            )
            .bind(target)
            .bind(c.tenant)
            .bind(realm)
            .fetch_scalar_optional::<Option<Uuid>, _>(&tx)
            .await
            .map_err(db_error)?
            .ok_or((StatusCode::NOT_FOUND, "branding target not found".into()))?
            .ok_or((StatusCode::NOT_FOUND, "favicon not configured".into()))?;

            db::raw("UPDATE organization_login_branding SET favicon_asset_id=NULL,updated_at=now() WHERE organization_id=$1 AND tenant_id=$2")
                .bind(target).bind(c.tenant).execute(&tx).await.map_err(db_error)?;
            row
        }
        _ => return Err(invalid("unknown branding scope")),
    };

    audit_user(
        &tx,
        c.tenant,
        c.user,
        &format!("realm.login_branding.{scope}_favicon_cleared"),
        target,
        serde_json::json!({"asset_id":asset}),
    )
    .await?;

    delete_asset_if_unused(&tx, asset).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn serve_realm_logo(
    State(s): State<Shared>,
    Path(asset): Path<Uuid>,
) -> Result<Response, ApiError> {
    let row = db::raw(
        "SELECT a.content, a.content_type FROM login_branding_assets a JOIN realms r ON r.id=a.realm_id
         WHERE a.id=$1 AND r.enabled
           AND (
             EXISTS (SELECT 1 FROM realm_login_branding b WHERE b.realm_id=a.realm_id AND (b.logo_asset_id=a.id OR b.favicon_asset_id=a.id))
             OR EXISTS (SELECT 1 FROM application_login_branding ab JOIN oauth_clients c ON c.id=ab.application_id WHERE c.realm_id=a.realm_id AND (ab.logo_asset_id=a.id OR ab.favicon_asset_id=a.id))
             OR EXISTS (SELECT 1 FROM organization_login_branding ob JOIN organizations o ON o.id=ob.organization_id AND o.tenant_id=ob.tenant_id WHERE o.realm_id=a.realm_id AND (ob.logo_asset_id=a.id OR ob.favicon_asset_id=a.id))
           )",
    )
    .bind(asset)
    .fetch_tuple_optional::<(Vec<u8>, String), _>(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "asset not found".into()))?;

    let content_type = if row.1.is_empty() {
        "image/png"
    } else {
        &row.1
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, row.0.len())
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        )
        .body(Body::from(row.0))
        .map_err(|_| invalid("asset response unavailable"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateCustomDomain {
    domain: String,
}

#[derive(Serialize)]
pub(crate) struct CustomDomain {
    id: Uuid,
    domain: String,
    verification_token: String,
    challenge_url: String,
    verified: bool,
    created_at: String,
    verified_at: Option<String>,
}

fn normalized_custom_domain(input: &str) -> Result<String, ApiError> {
    if input.trim() != input || input.is_empty() || input.len() > 253 {
        return Err(invalid(
            "enter a bare DNS hostname without a scheme or path",
        ));
    }
    let parsed = url::Url::parse(&format!("https://{input}/"))
        .map_err(|_| invalid("invalid custom domain"))?;
    let host = match parsed.host() {
        Some(url::Host::Domain(host)) => host.trim_end_matches('.').to_ascii_lowercase(),
        _ => {
            return Err(invalid(
                "custom domain must be a DNS hostname, not an IP address",
            ));
        }
    };
    if parsed.port().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.username() != ""
        || parsed.password().is_some()
    {
        return Err(invalid(
            "enter a bare DNS hostname without a scheme or path",
        ));
    }
    let private_suffix = [
        ".localhost",
        ".local",
        ".internal",
        ".test",
        ".invalid",
        ".example",
    ]
    .iter()
    .any(|suffix| host.ends_with(suffix));
    if (!host.contains('.') || private_suffix)
        && !crate::federation_net::private_host_allowed(&host)
    {
        return Err(invalid("custom domain must be a public DNS hostname"));
    }
    if host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(invalid("invalid custom domain labels"));
    }
    Ok(host)
}

fn custom_domain_challenge_url(domain: &str, token: &str) -> String {
    let test_port = crate::federation_net::private_host_allowed(domain)
        .then(|| {
            env::var("CUSTOM_DOMAIN_TEST_PORT")
                .ok()?
                .parse::<u16>()
                .ok()
        })
        .flatten();
    let origin = test_port.map_or_else(
        || format!("https://{domain}"),
        |port| format!("https://{domain}:{port}"),
    );
    format!("{origin}/.well-known/identity-domain-verification/{token}")
}

pub(crate) async fn list_custom_domains(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<CustomDomain>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let rows = db::raw("SELECT id,domain,verification_token,verified_at IS NOT NULL AS verified,created_at::text AS created_at,verified_at::text AS verified_at FROM realm_custom_domains WHERE tenant_id=$1 AND realm_id=$2 ORDER BY domain")
        .bind(c.tenant).bind(realm).fetch_all(&s.pool).await.map_err(db_error)?;
    let domains = rows
        .into_iter()
        .map(|row| {
            let domain: String = row.col("domain").map_err(db_error)?;
            let token: String = row.col("verification_token").map_err(db_error)?;
            Ok(CustomDomain {
                id: row.col("id").map_err(db_error)?,
                challenge_url: custom_domain_challenge_url(&domain, &token),
                domain,
                verification_token: token,
                verified: row.col("verified").map_err(db_error)?,
                created_at: row.col("created_at").map_err(db_error)?,
                verified_at: row.col("verified_at").map_err(db_error)?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(domains))
}

pub(crate) async fn create_custom_domain(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateCustomDomain>,
) -> Result<(StatusCode, Json<CustomDomain>), ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let domain = normalized_custom_domain(&req.domain)?;
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let token = URL_SAFE_NO_PAD.encode(random);
    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let created = db::raw("INSERT INTO realm_custom_domains(id,tenant_id,realm_id,domain,verification_token) SELECT $1,r.tenant_id,r.id,$4,$5 FROM realms r WHERE r.id=$2 AND r.tenant_id=$3 AND r.enabled RETURNING created_at::text AS created_at")
        .bind(id).bind(realm).bind(c.tenant).bind(&domain).bind(&token)
        .fetch_optional(&tx).await.map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    let created_at: String = created.col("created_at").map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "realm.custom_domain.created",
        id,
        serde_json::json!({"domain":domain}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(CustomDomain {
            id,
            challenge_url: custom_domain_challenge_url(&domain, &token),
            domain,
            verification_token: token,
            verified: false,
            created_at,
            verified_at: None,
        }),
    ))
}

pub(crate) async fn verify_custom_domain(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let row = realm_custom_domains::Entity::find()
        .filter(realm_custom_domains::COLUMN.id.eq(domain_id))
        .filter(realm_custom_domains::COLUMN.tenant_id.eq(c.tenant))
        .filter(realm_custom_domains::COLUMN.realm_id.eq(realm))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "custom domain not found".into()))?;
    let url = custom_domain_challenge_url(&row.domain, &row.verification_token);
    crate::federation_net::remote_url(&url)
        .map_err(|_| invalid("custom domain verification URL is invalid"))?;
    let client = crate::federation_net::client()?;
    let mut response = client.get(&url).send().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "custom domain HTTPS verification unavailable".into(),
        )
    })?;
    if !response.status().is_success()
        || response.content_length().is_some_and(|length| length > 128)
    {
        return Err((
            StatusCode::BAD_GATEWAY,
            "custom domain HTTPS verification unavailable".into(),
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "custom domain HTTPS verification unavailable".into(),
        )
    })? {
        body.extend_from_slice(&chunk);
        if body.len() > 128 {
            return Err((
                StatusCode::BAD_GATEWAY,
                "custom domain HTTPS verification unavailable".into(),
            ));
        }
    }
    use subtle::ConstantTimeEq as _;
    if body
        .as_slice()
        .ct_eq(row.verification_token.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(invalid("custom domain challenge response did not match"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("UPDATE realm_custom_domains SET verified_at=now() WHERE id=$1 AND tenant_id=$2 AND realm_id=$3")
        .bind(domain_id).bind(c.tenant).bind(realm).execute(&tx).await.map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "realm.custom_domain.verified",
        domain_id,
        serde_json::json!({"domain":row.domain,"https_tls_validated":true}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn delete_custom_domain(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let domain = db::raw("DELETE FROM realm_custom_domains WHERE id=$1 AND tenant_id=$2 AND realm_id=$3 RETURNING domain")
        .bind(domain_id).bind(c.tenant).bind(realm).fetch_scalar_optional::<String, _>(&tx).await.map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "custom domain not found".into()))?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "realm.custom_domain.deleted",
        domain_id,
        serde_json::json!({"domain":domain}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn login_branding(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<LoginBranding>, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    read_login_branding(&s, c.tenant, realm).await.map(Json)
}

pub(crate) async fn read_login_branding(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
) -> Result<LoginBranding, ApiError> {
    let row = db::raw(
        "SELECT b.brand_name, b.welcome_message, b.primary_color, b.logo_asset_id,
                b.favicon_asset_id, b.background_color, b.custom_css
         FROM realm_login_branding b JOIN realms r ON r.id=b.realm_id
         WHERE b.realm_id=$1 AND r.tenant_id=$2 AND r.enabled",
    )
    .bind(realm)
    .bind(tenant)
    .fetch_tuple_optional::<(
        String,
        String,
        String,
        Option<Uuid>,
        Option<Uuid>,
        Option<String>,
        Option<String>,
    ), _>(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(row
        .map(
            |(
                brand_name,
                welcome_message,
                primary_color,
                logo_asset_id,
                favicon_asset_id,
                background_color,
                custom_css,
            )| LoginBranding {
                brand_name,
                welcome_message,
                primary_color,
                logo_url: logo_asset_id.map(|id| format!("/browser/login-assets/{id}")),
                favicon_url: favicon_asset_id.map(|id| format!("/browser/login-assets/{id}")),
                background_color,
                custom_css,
            },
        )
        .unwrap_or_default())
}

#[derive(Serialize)]
pub(crate) struct BrandingTarget {
    id: Uuid,
    name: String,
}

#[derive(Serialize)]
pub(crate) struct BrandingScopes {
    applications: Vec<BrandingTarget>,
    organizations: Vec<BrandingTarget>,
}

pub(crate) async fn branding_scopes(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<BrandingScopes>, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let applications = db::raw(
        "SELECT c.id, c.client_id FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
         WHERE c.realm_id=$1 AND r.tenant_id=$2 AND r.enabled AND c.enabled
           AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL ORDER BY c.client_id",
    )
    .bind(realm)
    .bind(c.tenant)
    .fetch_tuple_all::<(Uuid, String), _>(&s.pool)
    .await
    .map_err(db_error)?
    .into_iter()
    .map(|(id, name)| BrandingTarget { id, name })
    .collect();
    let organizations = organizations::Entity::find()
        .filter(organizations::COLUMN.tenant_id.eq(c.tenant))
        .filter(organizations::COLUMN.realm_id.eq(c.realm))
        .order_by_asc(organizations::Column::Name)
        .order_by_asc(organizations::Column::Id)
        .all(&s.pool)
        .await
        .map_err(db_error)?
        .into_iter()
        .map(|o| BrandingTarget {
            id: o.id,
            name: o.name,
        })
        .collect();
    Ok(Json(BrandingScopes {
        applications,
        organizations,
    }))
}

async fn read_branding_override(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
    scope: &str,
    target: Uuid,
) -> Result<Option<LoginBranding>, ApiError> {
    let row = match scope {
        "application" => db::raw(
            "SELECT b.brand_name, b.welcome_message, b.primary_color, b.logo_asset_id,
                    b.favicon_asset_id, b.background_color, b.custom_css
             FROM application_login_branding b JOIN oauth_clients c ON c.id=b.application_id
             JOIN realms r ON r.id=c.realm_id
             WHERE b.application_id=$1 AND c.realm_id=$2 AND r.tenant_id=$3
               AND r.enabled AND c.enabled AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL",
        )
        .bind(target)
        .bind(realm)
        .bind(tenant)
        .fetch_tuple_optional::<(
            String,
            String,
            String,
            Option<Uuid>,
            Option<Uuid>,
            Option<String>,
            Option<String>,
        ), _>(&s.pool)
        .await
        .map_err(db_error)?,
        "organization" => db::raw(
            "SELECT b.brand_name, b.welcome_message, b.primary_color, b.logo_asset_id,
                    b.favicon_asset_id, b.background_color, b.custom_css
             FROM organization_login_branding b JOIN organizations o
               ON o.id=b.organization_id AND o.tenant_id=b.tenant_id
             JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
             WHERE b.organization_id=$1 AND b.tenant_id=$2 AND r.id=$3 AND r.enabled",
        )
        .bind(target)
        .bind(tenant)
        .bind(realm)
        .fetch_tuple_optional::<(
            String,
            String,
            String,
            Option<Uuid>,
            Option<Uuid>,
            Option<String>,
            Option<String>,
        ), _>(&s.pool)
        .await
        .map_err(db_error)?,
        _ => return Err(invalid("unknown branding scope")),
    };
    Ok(row.map(
        |(
            brand_name,
            welcome_message,
            primary_color,
            logo_asset_id,
            favicon_asset_id,
            background_color,
            custom_css,
        )| LoginBranding {
            brand_name,
            welcome_message,
            primary_color,
            logo_url: logo_asset_id.map(|id| format!("/browser/login-assets/{id}")),
            favicon_url: favicon_asset_id.map(|id| format!("/browser/login-assets/{id}")),
            background_color,
            custom_css,
        },
    ))
}

pub(crate) async fn branding_override(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, scope, target)): Path<(Uuid, String, Uuid)>,
) -> Result<Json<Option<LoginBranding>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    Ok(Json(
        read_branding_override(&s, c.tenant, realm, &scope, target).await?,
    ))
}

fn normalize_branding(mut branding: LoginBranding) -> Result<LoginBranding, ApiError> {
    branding.brand_name = branding.brand_name.trim().to_owned();
    branding.welcome_message = branding.welcome_message.trim().to_owned();
    branding.primary_color = branding.primary_color.to_ascii_uppercase();
    if branding.brand_name.is_empty()
        || branding.brand_name.len() > 80
        || branding.welcome_message.is_empty()
        || branding.welcome_message.len() > 180
        || branding.primary_color.len() != 7
        || !branding.primary_color.starts_with('#')
        || !branding.primary_color[1..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(invalid("invalid login branding"));
    }
    if let Some(bg) = &mut branding.background_color {
        let trimmed = bg.trim().to_ascii_uppercase();
        if trimmed.is_empty() {
            branding.background_color = None;
        } else if trimmed.len() != 7
            || !trimmed.starts_with('#')
            || !trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid("invalid background color hex value"));
        } else {
            branding.background_color = Some(trimmed);
        }
    }
    if let Some(css) = &mut branding.custom_css {
        let trimmed = css.trim().to_owned();
        if trimmed.is_empty() {
            branding.custom_css = None;
        } else {
            if trimmed.len() > 8192 {
                return Err(invalid("custom CSS exceeds 8192 characters"));
            }
            check_login_css(&trimmed)?;
            branding.custom_css = Some(trimmed);
        }
    }
    Ok(branding)
}

/// Content rules for CSS injected into login pages (realm branding and installed themes). The
/// page CSP (`img-src 'self' data:`, no external fonts or connections) is the second layer.
pub(crate) fn check_login_css(css: &str) -> Result<(), ApiError> {
    let lower = css.to_ascii_lowercase();
    if lower.contains("<script")
        || lower.contains("</style")
        || lower.contains("javascript:")
        || lower.contains("expression(")
        || lower.contains("@import")
        || lower.contains("behavior:")
        || lower.contains("-moz-binding")
    {
        return Err(invalid(
            "custom CSS contains disallowed content or directives",
        ));
    }
    Ok(())
}

pub(crate) async fn save_branding_override(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, scope, target)): Path<(Uuid, String, Uuid)>,
    Json(branding): Json<LoginBranding>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let branding = normalize_branding(branding)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let result = match scope.as_str() {
        "application" => db::raw(
            "INSERT INTO application_login_branding(application_id,brand_name,welcome_message,primary_color,background_color,custom_css)
             SELECT c.id,$4,$5,$6,$7,$8 FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
             WHERE c.id=$1 AND c.realm_id=$2 AND r.tenant_id=$3 AND r.enabled AND c.enabled
               AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL
             ON CONFLICT (application_id) DO UPDATE SET brand_name=EXCLUDED.brand_name,
               welcome_message=EXCLUDED.welcome_message,primary_color=EXCLUDED.primary_color,
               background_color=EXCLUDED.background_color,custom_css=EXCLUDED.custom_css,
               updated_at=now()",
        )
        .bind(target)
        .bind(realm)
        .bind(c.tenant)
        .bind(&branding.brand_name)
        .bind(&branding.welcome_message)
        .bind(&branding.primary_color)
        .bind(&branding.background_color)
        .bind(&branding.custom_css)
        .execute(&tx)
        .await
        .map_err(db_error)?,
        "organization" => db::raw(
            "INSERT INTO organization_login_branding(tenant_id,organization_id,brand_name,welcome_message,primary_color,background_color,custom_css)
             SELECT o.tenant_id,o.id,$4,$5,$6,$7,$8 FROM organizations o JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
             WHERE o.id=$1 AND o.tenant_id=$3 AND r.id=$2 AND r.enabled
             ON CONFLICT (tenant_id,organization_id) DO UPDATE SET brand_name=EXCLUDED.brand_name,
               welcome_message=EXCLUDED.welcome_message,primary_color=EXCLUDED.primary_color,
               background_color=EXCLUDED.background_color,custom_css=EXCLUDED.custom_css,
               updated_at=now()",
        )
        .bind(target)
        .bind(realm)
        .bind(c.tenant)
        .bind(&branding.brand_name)
        .bind(&branding.welcome_message)
        .bind(&branding.primary_color)
        .bind(&branding.background_color)
        .bind(&branding.custom_css)
        .execute(&tx)
        .await
        .map_err(db_error)?,
        _ => return Err(invalid("unknown branding scope")),
    };
    if result != 1 {
        return Err((StatusCode::NOT_FOUND, "branding target not found".into()));
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        &format!("realm.login_branding.{scope}_updated"),
        target,
        serde_json::json!({
            "scope": scope,
            "brand_name": branding.brand_name,
            "welcome_message": branding.welcome_message,
            "primary_color": branding.primary_color,
            "background_color": branding.background_color,
            "has_custom_css": branding.custom_css.is_some(),
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn delete_branding_override(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, scope, target)): Path<(Uuid, String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let (affected, logo_id, favicon_id) = match scope.as_str() {
        "application" => {
            let row = db::raw(
                "DELETE FROM application_login_branding b USING oauth_clients c,realms r
                 WHERE b.application_id=$1 AND c.id=b.application_id AND c.realm_id=$2
                   AND r.id=c.realm_id AND r.tenant_id=$3
                 RETURNING b.logo_asset_id, b.favicon_asset_id",
            )
            .bind(target)
            .bind(realm)
            .bind(c.tenant)
            .fetch_tuple_optional::<(Option<Uuid>, Option<Uuid>), _>(&tx)
            .await
            .map_err(db_error)?;
            match row {
                Some((logo, fav)) => (1, logo, fav),
                None => (0, None, None),
            }
        }
        "organization" => {
            let row = db::raw(
                "DELETE FROM organization_login_branding WHERE organization_id=$1 AND tenant_id=$2
                 RETURNING logo_asset_id, favicon_asset_id",
            )
            .bind(target)
            .bind(c.tenant)
            .fetch_tuple_optional::<(Option<Uuid>, Option<Uuid>), _>(&tx)
            .await
            .map_err(db_error)?;
            match row {
                Some((logo, fav)) => (1, logo, fav),
                None => (0, None, None),
            }
        }
        _ => return Err(invalid("unknown branding scope")),
    };
    if affected != 1 {
        return Err((StatusCode::NOT_FOUND, "branding override not found".into()));
    }
    for asset in [logo_id, favicon_id].into_iter().flatten() {
        delete_asset_if_unused(&tx, asset).await?;
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        &format!("realm.login_branding.{scope}_cleared"),
        target,
        serde_json::json!({"scope": scope}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn resolve_login_branding(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
    return_to: &str,
) -> Result<(LoginBranding, String, serde_json::Value), ApiError> {
    let mut client_id = None;
    let mut organization_id = None;
    if let Some((path, query)) = return_to.split_once('?')
        && path.ends_with("/protocol/openid-connect/auth")
    {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            let slot = match key.as_ref() {
                "client_id" => &mut client_id,
                "organization_id" => &mut organization_id,
                _ => continue,
            };
            if slot.replace(value.into_owned()).is_some() {
                return Err(invalid("duplicate branding context"));
            }
        }
    }
    let (base, messages) = crate::themes::apply(
        s,
        tenant,
        realm,
        read_login_branding(s, tenant, realm).await?,
    )
    .await?;

    let mut app_branding = None;
    if let Some(client_id_val) = client_id {
        let target = db::raw(
            "SELECT c.id FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
             WHERE c.realm_id=$1 AND r.tenant_id=$2 AND r.enabled AND c.enabled
               AND c.buyer_deleted_at IS NULL AND c.client_id=$3",
        )
        .bind(realm)
        .bind(tenant)
        .bind(client_id_val)
        .fetch_scalar_optional::<Uuid, _>(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or(invalid("application context unavailable"))?;
        app_branding = read_branding_override(s, tenant, realm, "application", target).await?;
    }

    let mut org_branding = None;
    if let Some(value) = organization_id {
        let target =
            Uuid::parse_str(&value).map_err(|_| invalid("invalid organization context"))?;
        let exists: bool = db::raw(
            "SELECT EXISTS(SELECT 1 FROM organizations o JOIN realms r ON r.tenant_id=o.tenant_id AND r.id=o.realm_id
             WHERE o.id=$1 AND o.tenant_id=$2 AND r.id=$3 AND r.enabled)",
        )
        .bind(target)
        .bind(tenant)
        .bind(realm)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)?;
        if !exists {
            return Err(invalid("organization context unavailable"));
        }
        org_branding = read_branding_override(s, tenant, realm, "organization", target).await?;
    }

    if let Some(org) = org_branding {
        let app = app_branding.as_ref();
        let effective = LoginBranding {
            brand_name: org.brand_name,
            welcome_message: org.welcome_message,
            primary_color: org.primary_color,
            background_color: org
                .background_color
                .or_else(|| app.and_then(|a| a.background_color.clone()))
                .or(base.background_color),
            custom_css: org
                .custom_css
                .or_else(|| app.and_then(|a| a.custom_css.clone()))
                .or(base.custom_css),
            logo_url: org
                .logo_url
                .or_else(|| app.and_then(|a| a.logo_url.clone()))
                .or(base.logo_url),
            favicon_url: org
                .favicon_url
                .or_else(|| app.and_then(|a| a.favicon_url.clone()))
                .or(base.favicon_url),
        };
        return Ok((effective, "organization".into(), messages));
    }

    if let Some(app) = app_branding {
        let effective = LoginBranding {
            brand_name: app.brand_name,
            welcome_message: app.welcome_message,
            primary_color: app.primary_color,
            background_color: app.background_color.or(base.background_color),
            custom_css: app.custom_css.or(base.custom_css),
            logo_url: app.logo_url.or(base.logo_url),
            favicon_url: app.favicon_url.or(base.favicon_url),
        };
        return Ok((effective, "application".into(), messages));
    }

    Ok((base, "realm".into(), messages))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateConnection {
    alias: String,
    display_name: String,
    /// A social preset fixes the issuer or pinned endpoints; omit it for a custom OIDC provider.
    #[serde(default)]
    preset: Option<crate::social::Preset>,
    /// Custom OIDC providers only.
    #[serde(default)]
    issuer: Option<String>,
    client_id: String,
    /// Microsoft only: the Entra directory (tenant) ID.
    #[serde(default)]
    microsoft_tenant: Option<String>,
    /// Apple only: the 10-character team and key IDs for the client-secret JWT.
    #[serde(default)]
    apple_team_id: Option<String>,
    #[serde(default)]
    apple_key_id: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct BuyerConnection {
    id: Uuid,
    alias: String,
    display_name: String,
    preset: Option<String>,
    issuer: String,
    client_id: String,
    enabled: bool,
    validated: bool,
    secret_configured: bool,
    application_ids: Vec<Uuid>,
    callback_uri: Option<String>,
}

/// The protocol and stored configuration for a validated connection request.
fn connection_configuration(
    req: &CreateConnection,
) -> Result<(&'static str, serde_json::Value), ApiError> {
    validate_connection_input(req)?;
    let Some(preset) = req.preset else {
        if req.microsoft_tenant.is_some()
            || req.apple_team_id.is_some()
            || req.apple_key_id.is_some()
        {
            return Err(invalid(
                "provider-specific fields require the matching preset",
            ));
        }
        let issuer = req
            .issuer
            .as_deref()
            .ok_or(invalid("issuer is required for a custom OIDC connection"))?;
        return Ok((
            "oidc",
            serde_json::json!({ "issuer": issuer, "client_id": req.client_id }),
        ));
    };
    use crate::social::Preset;
    if req.issuer.is_some() {
        return Err(invalid("preset connections have a fixed issuer"));
    }
    if (preset == Preset::Microsoft) != req.microsoft_tenant.is_some()
        || (preset == Preset::Apple) != (req.apple_team_id.is_some() && req.apple_key_id.is_some())
        || (preset != Preset::Apple && (req.apple_team_id.is_some() || req.apple_key_id.is_some()))
    {
        return Err(invalid("provider-specific fields do not match the preset"));
    }
    let mut configuration = serde_json::json!({
        "preset": preset.as_str(),
        "issuer": preset.issuer(req.microsoft_tenant.as_deref())?,
        "client_id": req.client_id,
    });
    if let Some(tenant) = &req.microsoft_tenant {
        configuration["microsoft_tenant"] = tenant.clone().into();
    }
    if let (Some(team), Some(key)) = (&req.apple_team_id, &req.apple_key_id) {
        if !crate::social::valid_apple_id(team) || !crate::social::valid_apple_id(key) {
            return Err(invalid(
                "Apple team and key IDs are 10 uppercase letters or digits",
            ));
        }
        configuration["apple_team_id"] = team.clone().into();
        configuration["apple_key_id"] = key.clone().into();
    }
    Ok((preset.protocol(), configuration))
}

fn validate_connection_input(req: &CreateConnection) -> Result<(), ApiError> {
    if !(2..=100).contains(&req.alias.len())
        || !req
            .alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || req.display_name.trim().is_empty()
        || req.display_name.len() > 200
        || req.client_id.trim().is_empty()
        || req.client_id.len() > 250
    {
        return Err(invalid(
            "invalid connection alias, display name, or client ID",
        ));
    }
    if let Some(issuer) = &req.issuer {
        let issuer = crate::federation_net::remote_url(issuer)
            .map_err(|_| invalid("issuer must be a public HTTPS URL"))?;
        if issuer.query().is_some() || issuer.fragment().is_some() {
            return Err(invalid("issuer must not include query or fragment"));
        }
    }
    Ok(())
}

pub(crate) async fn list_connections(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<BuyerConnection>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, CONNECTIONS_MANAGE).await?;
    let rows = db::raw(
        "SELECT p.id,p.alias,p.display_name,p.configuration->>'issuer' AS issuer,
           p.configuration->>'preset' AS preset,
           p.configuration->>'client_id' AS client_id,p.enabled,
           (p.discovery_validated_at IS NOT NULL) AS validated,
           EXISTS(SELECT 1 FROM external_identity_provider_secrets z WHERE z.provider_id=p.id) AS secret_configured,
           ARRAY(SELECT a.client_pk FROM external_identity_provider_clients a
             WHERE a.provider_id=p.id ORDER BY a.client_pk) AS application_ids
         FROM external_identity_providers p JOIN realms r ON r.id=p.realm_id
         WHERE p.realm_id=$1 AND p.buyer_managed AND r.tenant_id=$2 AND r.enabled
         ORDER BY p.alias LIMIT 200",
    )
    .bind(realm)
    .bind(c.tenant)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let callback_base = crate::federation_oidc::browser_base().ok();
    rows.into_iter()
        .map(|row| {
            let id: Uuid = row.col("id").map_err(db_error)?;
            let alias: String = row.col("alias").map_err(db_error)?;
            Ok(BuyerConnection {
                id,
                alias: alias.clone(),
                display_name: row.col("display_name").map_err(db_error)?,
                preset: row.col("preset").map_err(db_error)?,
                issuer: row.col("issuer").map_err(db_error)?,
                client_id: row.col("client_id").map_err(db_error)?,
                enabled: row.col("enabled").map_err(db_error)?,
                validated: row.col("validated").map_err(db_error)?,
                secret_configured: row.col("secret_configured").map_err(db_error)?,
                application_ids: row.col("application_ids").map_err(db_error)?,
                callback_uri: callback_base
                    .as_ref()
                    .map(|base| format!("{base}/realms/{realm}/broker/{alias}/endpoint")),
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()
        .map(Json)
}

pub(crate) async fn create_connection(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateConnection>,
) -> Result<(StatusCode, Json<BuyerConnection>), ApiError> {
    let c = owner(&s, &headers, &method, realm, CONNECTIONS_MANAGE).await?;
    let (protocol, configuration) = connection_configuration(&req)?;
    let issuer = configuration["issuer"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = db::raw(
        "INSERT INTO external_identity_providers
           (id,realm_id,alias,protocol,display_name,configuration,buyer_managed)
         SELECT $1,r.id,$3,$7,$4,$5,true FROM realms r
         WHERE r.id=$2 AND r.tenant_id=$6 AND r.enabled
         ON CONFLICT (realm_id,alias) DO NOTHING RETURNING id",
    )
    .bind(id)
    .bind(realm)
    .bind(&req.alias)
    .bind(req.display_name.trim())
    .bind(configuration)
    .bind(c.tenant)
    .bind(protocol)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    if row.is_none() {
        let realm_exists = realms::Entity::find()
            .filter(realms::COLUMN.id.eq(realm))
            .filter(realms::COLUMN.tenant_id.eq(c.tenant))
            .filter(realms::COLUMN.enabled.eq(true))
            .one(&tx)
            .await
            .map_err(db_error)?
            .is_some();
        if !realm_exists {
            return Err((StatusCode::NOT_FOUND, "realm not found".into()));
        }
        return Err((
            StatusCode::CONFLICT,
            "connection alias already exists".into(),
        ));
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "identity_provider.buyer_created",
        id,
        serde_json::json!({"realm_id": realm, "alias": req.alias, "protocol": protocol,
          "preset": req.preset.map(crate::social::Preset::as_str)}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    let callback_uri = crate::federation_oidc::browser_base()
        .ok()
        .map(|base| format!("{base}/realms/{realm}/broker/{}/endpoint", req.alias));
    Ok((
        StatusCode::CREATED,
        Json(BuyerConnection {
            id,
            alias: req.alias,
            display_name: req.display_name.trim().into(),
            preset: req.preset.map(|p| p.as_str().to_owned()),
            issuer,
            client_id: req.client_id,
            enabled: false,
            validated: false,
            secret_configured: false,
            application_ids: Vec::new(),
            callback_uri,
        }),
    ))
}

async fn connection_preset(
    s: &AppState,
    provider: Uuid,
) -> Result<Option<crate::social::Preset>, ApiError> {
    let preset: Option<String> =
        db::raw("SELECT configuration->>'preset' FROM external_identity_providers WHERE id=$1")
            .bind(provider)
            .fetch_scalar_one(&s.pool)
            .await
            .map_err(db_error)?;
    Ok(preset.as_deref().and_then(crate::social::Preset::parse))
}

async fn buyer_connection(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
    provider: Uuid,
) -> Result<(String, String, bool, bool, bool, i64), ApiError> {
    let row = db::raw(
        "SELECT p.alias,p.configuration->>'issuer' AS issuer,p.enabled,
           p.discovery_validated_at IS NOT NULL AS validated,
           EXISTS(SELECT 1 FROM external_identity_provider_secrets z WHERE z.provider_id=p.id) AS has_secret,
           (SELECT count(*) FROM external_identity_provider_clients a WHERE a.provider_id=p.id) AS applications
         FROM external_identity_providers p JOIN realms r ON r.id=p.realm_id
         WHERE p.id=$1 AND p.realm_id=$2 AND p.buyer_managed AND r.tenant_id=$3 AND r.enabled",
    )
    .bind(provider)
    .bind(realm)
    .bind(tenant)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "connection not found".into()))?;
    Ok((
        row.col("alias").map_err(db_error)?,
        row.col("issuer").map_err(db_error)?,
        row.col("enabled").map_err(db_error)?,
        row.col("validated").map_err(db_error)?,
        row.col("has_secret").map_err(db_error)?,
        row.col("applications").map_err(db_error)?,
    ))
}

pub(crate) async fn validate_connection(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, provider)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, CONNECTIONS_MANAGE).await?;
    let (_, issuer, _, _, _, _) = buyer_connection(&s, c.tenant, realm, provider).await?;
    match connection_preset(&s, provider).await? {
        // OAuth 2.0 presets have no discovery; their endpoints are pinned in code.
        Some(preset) if !preset.is_oidc() => {}
        Some(preset) => {
            crate::federation_oidc::validate_discovery(&crate::social::effective(preset, &issuer)?)
                .await?
        }
        None => crate::federation_oidc::validate_discovery(&issuer).await?,
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("UPDATE external_identity_providers SET discovery_validated_at=now(),updated_at=now() WHERE id=$1 AND realm_id=$2")
        .bind(provider).bind(realm).execute(&tx).await.map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "identity_provider.discovery_validated",
        provider,
        serde_json::json!({"realm_id": realm}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectionSecret {
    client_secret: String,
}

pub(crate) async fn set_connection_secret(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, provider)): Path<(Uuid, Uuid)>,
    Json(req): Json<ConnectionSecret>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, CONNECTIONS_MANAGE).await?;
    buyer_connection(&s, c.tenant, realm, provider).await?;
    if !(16..=4096).contains(&req.client_secret.len()) {
        return Err(invalid("client secret must contain 16 to 4096 bytes"));
    }
    // Apple's "secret" is the team's ES256 private key; refuse anything that cannot sign.
    if connection_preset(&s, provider).await? == Some(crate::social::Preset::Apple)
        && jsonwebtoken::EncodingKey::from_ec_pem(req.client_secret.as_bytes()).is_err()
    {
        return Err(invalid(
            "Apple connections need the .p8 private key in PEM form",
        ));
    }
    let encrypted = s
        .oidc
        .encrypt_provider_secret(realm, provider, &req.client_secret)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw(
        "INSERT INTO external_identity_provider_secrets(provider_id,encrypted_client_secret)
         VALUES($1,$2) ON CONFLICT(provider_id) DO UPDATE
         SET encrypted_client_secret=EXCLUDED.encrypted_client_secret,updated_at=now()",
    )
    .bind(provider)
    .bind(encrypted)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "identity_provider.secret_rotated",
        provider,
        serde_json::json!({"realm_id": realm, "client_secret_configured": true}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn clear_connection_secret(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, provider)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, CONNECTIONS_MANAGE).await?;
    let (_, _, enabled, _, _, _) = buyer_connection(&s, c.tenant, realm, provider).await?;
    if enabled {
        return Err((
            StatusCode::CONFLICT,
            "disable the connection before clearing its secret".into(),
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let result = external_identity_provider_secrets::Entity::delete_many()
        .filter(
            external_identity_provider_secrets::COLUMN
                .provider_id
                .eq(provider),
        )
        .exec(&tx)
        .await
        .map_err(db_error)?
        .rows_affected;
    if result != 1 {
        return Err((
            StatusCode::NOT_FOUND,
            "connection secret not configured".into(),
        ));
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "identity_provider.secret_cleared",
        provider,
        serde_json::json!({"realm_id": realm}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectionApplications {
    application_ids: Vec<Uuid>,
}

pub(crate) async fn set_connection_applications(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, provider)): Path<(Uuid, Uuid)>,
    Json(mut req): Json<ConnectionApplications>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, CONNECTIONS_MANAGE).await?;
    buyer_connection(&s, c.tenant, realm, provider).await?;
    if req.application_ids.len() > 50 {
        return Err(invalid("up to 50 applications may be assigned"));
    }
    req.application_ids.sort();
    req.application_ids.dedup();
    let valid: i64 = db::raw(
        "SELECT count(*) FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
         WHERE c.realm_id=$1 AND r.tenant_id=$2 AND r.enabled AND c.enabled
           AND c.buyer_deleted_at IS NULL AND c.builtin IS NULL AND c.id=ANY($3)",
    )
    .bind(realm)
    .bind(c.tenant)
    .bind(&req.application_ids)
    .fetch_scalar_one(&s.pool)
    .await
    .map_err(db_error)?;
    if valid != req.application_ids.len() as i64 {
        return Err(invalid(
            "all applications must be enabled and belong to this realm",
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    external_identity_provider_clients::Entity::delete_many()
        .filter(
            external_identity_provider_clients::COLUMN
                .tenant_id
                .eq(c.tenant),
        )
        .filter(
            external_identity_provider_clients::COLUMN
                .realm_id
                .eq(realm),
        )
        .filter(
            external_identity_provider_clients::COLUMN
                .provider_id
                .eq(provider),
        )
        .exec(&tx)
        .await
        .map_err(db_error)?;
    for application in &req.application_ids {
        external_identity_provider_clients::Entity::insert(
            external_identity_provider_clients::ActiveModel {
                tenant_id: Set(c.tenant),
                realm_id: Set(realm),
                provider_id: Set(provider),
                client_pk: Set(*application),
                ..Default::default()
            },
        )
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "identity_provider.applications_updated",
        provider,
        serde_json::json!({"realm_id": realm, "application_ids": req.application_ids}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectionStatus {
    enabled: bool,
}

pub(crate) async fn set_connection_enabled(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, provider)): Path<(Uuid, Uuid)>,
    Json(req): Json<ConnectionStatus>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, CONNECTIONS_MANAGE).await?;
    let (_, _, _, validated, secret_configured, applications) =
        buyer_connection(&s, c.tenant, realm, provider).await?;
    if req.enabled && (!validated || !secret_configured || applications == 0) {
        return Err(invalid(
            "validate the issuer, configure a client secret, and assign an application before enabling",
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let validated: bool = db::raw(
        "UPDATE external_identity_providers p SET enabled=$4,updated_at=now()
         FROM realms r WHERE p.id=$1 AND p.realm_id=$2 AND r.id=p.realm_id AND r.tenant_id=$3
           AND p.buyer_managed AND ($4=false OR p.discovery_validated_at IS NOT NULL)
         RETURNING p.discovery_validated_at IS NOT NULL",
    )
    .bind(provider)
    .bind(realm)
    .bind(c.tenant)
    .bind(req.enabled)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or(invalid("issuer discovery must pass before enabling"))?;
    if req.enabled && !validated {
        return Err(invalid("issuer discovery must pass before enabling"));
    }
    if !req.enabled {
        db::raw("DELETE FROM user_sessions WHERE token_hash IN (SELECT session_hash FROM federation_oidc_sessions WHERE realm_id=$1 AND provider_id=$2)")
            .bind(realm).bind(provider).execute(&tx).await.map_err(db_error)?;
        federation_oidc_sessions::Entity::delete_many()
            .filter(federation_oidc_sessions::COLUMN.realm_id.eq(realm))
            .filter(federation_oidc_sessions::COLUMN.provider_id.eq(provider))
            .exec(&tx)
            .await
            .map_err(db_error)?;
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        if req.enabled {
            "identity_provider.enabled"
        } else {
            "identity_provider.disabled"
        },
        provider,
        serde_json::json!({"realm_id": realm, "enabled": req.enabled}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn update_login_branding(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(branding): Json<LoginBranding>,
) -> Result<StatusCode, ApiError> {
    let c = owner(&s, &headers, &method, realm, BRANDING_MANAGE).await?;
    let branding = normalize_branding(branding)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let result = db::raw(
        "INSERT INTO realm_login_branding(realm_id,brand_name,welcome_message,primary_color,background_color,custom_css)
         SELECT r.id,$3,$4,$5,$6,$7 FROM realms r WHERE r.id=$1 AND r.tenant_id=$2 AND r.enabled
         ON CONFLICT (realm_id) DO UPDATE SET brand_name=EXCLUDED.brand_name,
           welcome_message=EXCLUDED.welcome_message,primary_color=EXCLUDED.primary_color,
           background_color=EXCLUDED.background_color,custom_css=EXCLUDED.custom_css,
           updated_at=now()",
    )
    .bind(realm)
    .bind(c.tenant)
    .bind(&branding.brand_name)
    .bind(&branding.welcome_message)
    .bind(&branding.primary_color)
    .bind(&branding.background_color)
    .bind(&branding.custom_css)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    if result != 1 {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "realm.login_branding.updated",
        realm,
        serde_json::json!({
            "brand_name": branding.brand_name,
            "welcome_message": branding.welcome_message,
            "primary_color": branding.primary_color,
            "background_color": branding.background_color,
            "has_custom_css": branding.custom_css.is_some(),
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}
