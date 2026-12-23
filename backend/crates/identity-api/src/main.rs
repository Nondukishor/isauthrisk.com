//! ADMINISTRATIVE FOUNDATION ONLY. Not an OAuth/OIDC or Keycloak-compatible server.
//! Mandatory loopback bind, secure random admin bearer secret, and PostgreSQL.
mod account_rest;
mod actions;
mod assurance;
mod audit_integrity;
mod authz;
mod authz_services;
mod backchannel_logout;
mod browser;
mod buyer;
mod ciba;
mod client_assertion;
mod client_policy;
mod client_scopes;
mod client_types;
mod console;
mod console_admin;
mod db;
mod dcr;
mod device;
mod docker_registry;
mod dpop;
mod email;
mod email_mfa;
mod exchange;
mod federation_admin;
mod federation_kerberos;
mod federation_ldap;
mod federation_net;
mod federation_oidc;
mod federation_saml;
mod federation_saml_idp;
mod federation_saml_slo;
mod first_broker_login;
mod flows;
mod forms;
mod hooks;
mod hostname;
mod impersonation;
mod jar;
mod kc_admin;
mod kms;
mod kubernetes;
mod login_security;
mod mfa;
mod mtls;
mod oauth;
mod oid4vci;
mod oidc;
mod onboarding;
mod openapi;
mod operations;
mod paddle;
mod passwordless;
mod provisioning_tokens;
mod rate_limit;
mod realm_export;
mod recovery;
mod recovery_codes;
mod required_actions;
mod risk_gate;
mod rp_logout;
mod saml_keys;
mod scim;
mod screen;
mod security_policy;
mod session_refresh;
mod sessions;
mod social;
mod spiffe;
mod streams;
mod telemetry;
mod themes;
mod transient;
mod user_metadata;
mod webauthn;
mod workflows;
use crate::db::{DbPool, DbTx, RowExt};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use identity_entity::{
    action_tokens, audit_events, ldap_identity_links, memberships, mfa_pending, organizations,
    realms, role_permissions, roles, tenants, user_sessions, user_totp, users,
};
use password_hash::{SaltString, rand_core::OsRng};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveValue::NotSet, DatabaseConnection, DbErr, EntityTrait, QueryFilter, Set, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, env, sync::Arc};
use subtle::ConstantTimeEq;
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    pool: DatabaseConnection,
    admin_token_hash: [u8; 32],
    operator_token_tenant_routes_disabled: bool,
    oidc: oidc::OidcConfig,
    rate_limit: rate_limit::RateLimitConfig,
}
type Shared = Arc<AppState>;
type ApiError = (StatusCode, String);
/// The browser keeps the session cookie for the whole refresh window; the server enforces the
/// shorter access window (`user_sessions.expires_at`) on every request.
const SESSION_COOKIE_MAX_AGE: i64 = session_refresh::REFRESH_WINDOW_SECONDS;

fn invalid(message: &'static str) -> ApiError {
    (StatusCode::BAD_REQUEST, message.into())
}
fn db_error(e: DbErr) -> ApiError {
    db::db_error(e)
}

async fn guard(
    State(state): State<Shared>,
    headers: HeaderMap,
    mut request: axum::extract::Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let path = request.uri().path().to_owned();
    let caller = provisioning_tokens::authorize_request(&state, &headers, &path).await?;
    request.extensions_mut().insert(caller);
    Ok(next.run(request).await)
}

#[derive(Deserialize)]
struct CreateTenant {
    slug: String,
}
#[derive(Serialize)]
struct Tenant {
    id: Uuid,
    slug: String,
}
async fn create_tenant(
    State(s): State<Shared>,
    Json(req): Json<CreateTenant>,
) -> Result<(StatusCode, Json<Tenant>), ApiError> {
    let slug = req.slug.trim();
    if slug.len() < 2
        || slug.len() > 100
        || !slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(invalid("invalid tenant slug"));
    }
    let id = Uuid::new_v4();
    tenants::Entity::insert(tenants::ActiveModel {
        id: Set(id),
        slug: Set(slug.into()),
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    audit(&s.pool, id, "tenant.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(Tenant {
            id,
            slug: slug.into(),
        }),
    ))
}

#[derive(Deserialize)]
struct CreateOrg {
    tenant_id: Uuid,
    /// Environment for a root organization; a child always joins its parent's. Defaults to
    /// the tenant's first Development realm.
    realm_id: Option<Uuid>,
    parent_id: Option<Uuid>,
    name: String,
}
#[derive(Serialize)]
struct Organization {
    id: Uuid,
    tenant_id: Uuid,
    parent_id: Option<Uuid>,
    name: String,
}
async fn create_org(
    State(s): State<Shared>,
    Json(req): Json<CreateOrg>,
) -> Result<(StatusCode, Json<Organization>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(invalid("invalid organization name"));
    }
    let id = Uuid::new_v4();
    organizations::Entity::insert(organizations::ActiveModel {
        id: Set(id),
        tenant_id: Set(req.tenant_id),
        parent_id: Set(req.parent_id),
        name: Set(name.into()),
        realm_id: match req.realm_id {
            Some(r) => Set(r),
            None => NotSet,
        },
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    audit(&s.pool, req.tenant_id, "organization.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(Organization {
            id,
            tenant_id: req.tenant_id,
            parent_id: req.parent_id,
            name: name.into(),
        }),
    ))
}

#[derive(Deserialize)]
struct MoveOrg {
    tenant_id: Uuid,
    parent_id: Option<Uuid>,
}
async fn move_org(
    Path(id): Path<Uuid>,
    State(s): State<Shared>,
    Json(req): Json<MoveOrg>,
) -> Result<StatusCode, ApiError> {
    // DB trigger rejects all cycles and cross-tenant moves; row locks serialize competing changes.
    let done = organizations::Entity::update_many()
        .col_expr(organizations::Column::ParentId, Expr::value(req.parent_id))
        .filter(organizations::COLUMN.id.eq(id))
        .filter(organizations::COLUMN.tenant_id.eq(req.tenant_id))
        .exec(&s.pool)
        .await
        .map_err(db_error)?;
    if done.rows_affected == 0 {
        return Err((StatusCode::NOT_FOUND, "organization not found".into()));
    }
    audit(&s.pool, req.tenant_id, "organization.moved", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CreateUser {
    tenant_id: Uuid,
    /// Environment to create this in; defaults to the tenant's first Development realm.
    realm_id: Option<Uuid>,
    username: String,
}
#[derive(Serialize)]
struct User {
    id: Uuid,
    tenant_id: Uuid,
    username: String,
    enabled: bool,
}
async fn create_user(
    State(s): State<Shared>,
    Json(req): Json<CreateUser>,
) -> Result<(StatusCode, Json<User>), ApiError> {
    let name = req.username.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(invalid("invalid username"));
    }
    let id = Uuid::new_v4();
    users::Entity::insert(users::ActiveModel {
        id: Set(id),
        tenant_id: Set(req.tenant_id),
        username: Set(name.into()),
        realm_id: match req.realm_id {
            Some(r) => Set(r),
            None => NotSet,
        },
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    audit(&s.pool, req.tenant_id, "user.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(User {
            id,
            tenant_id: req.tenant_id,
            username: name.into(),
            enabled: true,
        }),
    ))
}
#[derive(Deserialize)]
struct Membership {
    tenant_id: Uuid,
    user_id: Uuid,
    organization_id: Uuid,
}
async fn add_member(
    State(s): State<Shared>,
    Json(req): Json<Membership>,
) -> Result<StatusCode, ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, req.tenant_id).await?;
    memberships::Entity::insert(memberships::ActiveModel {
        tenant_id: Set(req.tenant_id),
        user_id: Set(req.user_id),
        organization_id: Set(req.organization_id),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit(&tx, req.tenant_id, "membership.created", req.user_id).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::CREATED)
}
#[derive(Deserialize)]
struct CreateRole {
    tenant_id: Uuid,
    /// Environment to create this in; defaults to the tenant's first Development realm.
    realm_id: Option<Uuid>,
    name: String,
    permissions: HashSet<String>,
}
#[derive(Serialize)]
struct Role {
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    permissions: HashSet<String>,
}
async fn create_role(
    State(s): State<Shared>,
    Json(req): Json<CreateRole>,
) -> Result<(StatusCode, Json<Role>), ApiError> {
    if req.name.trim().is_empty()
        || req.name.len() > 200
        || req.permissions.len() > 1000
        || req
            .permissions
            .iter()
            .any(|p| p.is_empty() || p.len() > 200)
    {
        return Err(invalid("invalid role"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let id = Uuid::new_v4();
    roles::Entity::insert(roles::ActiveModel {
        id: Set(id),
        tenant_id: Set(req.tenant_id),
        name: Set(req.name.clone()),
        realm_id: match req.realm_id {
            Some(r) => Set(r),
            None => NotSet,
        },
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    for p in &req.permissions {
        role_permissions::Entity::insert(role_permissions::ActiveModel {
            tenant_id: Set(req.tenant_id),
            role_id: Set(id),
            permission: Set(p.clone()),
            // role_permissions_assign_realm trigger copies the role's realm.
            realm_id: NotSet,
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    audit(&s.pool, req.tenant_id, "role.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(Role {
            id,
            tenant_id: req.tenant_id,
            name: req.name,
            permissions: req.permissions,
        }),
    ))
}
#[derive(Deserialize)]
struct AssignRole {
    tenant_id: Uuid,
    user_id: Uuid,
    role_id: Uuid,
    organization_id: Uuid,
    scope: String,
}
async fn assign_role(
    State(s): State<Shared>,
    Json(req): Json<AssignRole>,
) -> Result<StatusCode, ApiError> {
    if req.scope != "local" && req.scope != "subtree" {
        return Err(invalid("invalid scope"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, req.tenant_id).await?;
    // Existence, tenancy, active membership and enabled user all checked in one statement.
    let done = db::raw("INSERT INTO role_assignments(id,tenant_id,role_id,user_id,organization_id,scope) SELECT $1,$2,r.id,u.id,m.organization_id,$6 FROM roles r JOIN users u ON u.tenant_id=r.tenant_id AND u.realm_id=r.realm_id JOIN memberships m ON m.tenant_id=u.tenant_id AND m.realm_id=u.realm_id AND m.user_id=u.id WHERE r.id=$3 AND u.id=$4 AND m.organization_id=$5 AND r.tenant_id=$2 AND m.active AND u.enabled")
        .bind(Uuid::new_v4())
        .bind(req.tenant_id)
        .bind(req.role_id)
        .bind(req.user_id)
        .bind(req.organization_id)
        .bind(req.scope)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    if done == 0 {
        return Err((
            StatusCode::FORBIDDEN,
            "assignment requirements not met".into(),
        ));
    }
    audit(&tx, req.tenant_id, "role.assigned", req.user_id).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::CREATED)
}
#[derive(Deserialize)]
struct CheckAccess {
    tenant_id: Uuid,
    user_id: Uuid,
    organization_id: Uuid,
    permission: String,
}
#[derive(Serialize)]
struct AccessResult {
    allowed: bool,
}
async fn check(
    State(s): State<Shared>,
    Json(req): Json<CheckAccess>,
) -> Result<Json<AccessResult>, ApiError> {
    // Direct, group-derived and composite grants are resolved by the shared engine.
    Ok(Json(AccessResult {
        allowed: authz::allowed(
            &s.pool,
            req.tenant_id,
            req.user_id,
            req.organization_id,
            &req.permission,
        )
        .await?,
    }))
}

// Initial realm and client registry. No OAuth endpoints or issued OAuth tokens exist.
#[derive(Deserialize)]
struct CreateRealm {
    tenant_id: Uuid,
    name: String,
}
#[derive(Serialize)]
struct Realm {
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    enabled: bool,
}
async fn create_realm(
    State(s): State<Shared>,
    Json(req): Json<CreateRealm>,
) -> Result<(StatusCode, Json<Realm>), ApiError> {
    let name = req.name.trim();
    if name.len() < 2
        || name.len() > 100
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(invalid("invalid realm name"));
    }
    let id = Uuid::new_v4();
    realms::Entity::insert(realms::ActiveModel {
        id: Set(id),
        tenant_id: Set(req.tenant_id),
        name: Set(name.into()),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    oidc::ensure_key(&s.pool, &s.oidc, id).await?;
    audit(&s.pool, req.tenant_id, "realm.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(Realm {
            id,
            tenant_id: req.tenant_id,
            name: name.into(),
            enabled: true,
        }),
    ))
}
#[derive(Deserialize)]
struct RegisterClient {
    realm_id: Uuid,
    client_id: String,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    backchannel_logout_uri: Option<String>,
    #[serde(default)]
    backchannel_logout_session_required: Option<bool>,
    confidential: Option<bool>,
    #[serde(default)]
    standard_flow_enabled: Option<bool>,
    #[serde(default)]
    third_party: Option<bool>,
    #[serde(default)]
    device_authorization_enabled: Option<bool>,
    #[serde(default)]
    ciba_enabled: Option<bool>,
    #[serde(default)]
    client_credentials_enabled: Option<bool>,
    #[serde(default)]
    access_token_lifetime_seconds: Option<i32>,
    #[serde(default)]
    refresh_token_idle_seconds: Option<i32>,
    #[serde(default)]
    refresh_token_absolute_seconds: Option<i32>,
    #[serde(default)]
    refresh_token_leeway_seconds: Option<i32>,
    #[serde(default)]
    id_token_lifetime_seconds: Option<i32>,
    /// Named client type (`spa`, `service-account`, or realm-defined type; `KC-CLIENT-TYPES`).
    #[serde(default)]
    client_type_name: Option<String>,
    /// Public JWK set for `private_key_jwt`. Replaces the generated secret.
    #[serde(default)]
    jwks: Option<serde_json::Value>,
    /// HTTPS URL of the client's public JWK set for `private_key_jwt` (instead of `jwks`).
    #[serde(default)]
    jwks_uri: Option<String>,
    /// External OIDC provider alias in the same realm for `federated_jwt` (`KC-CLIENT-AUTH-FEDERATED`).
    #[serde(default)]
    federated_idp_alias: Option<String>,
    /// Expected `sub` claim in the IdP-issued JWT for `federated_jwt`.
    #[serde(default)]
    federated_subject: Option<String>,
    /// Expected SPIFFE ID (`spiffe://<trust-domain>/<path>`) for `spiffe_jwt` (`KC-SPIFFE`).
    #[serde(default)]
    spiffe_id: Option<String>,
    /// Kubernetes cluster alias in the same realm for `kubernetes_jwt` (`KC-KUBERNETES-SERVICE-ACCOUNTS`).
    #[serde(default)]
    kubernetes_cluster_alias: Option<String>,
    /// Kubernetes namespace (DNS-1123 label) for `kubernetes_jwt`.
    #[serde(default)]
    kubernetes_namespace: Option<String>,
    /// Kubernetes service account name (DNS-1123 subdomain) for `kubernetes_jwt`.
    #[serde(default)]
    kubernetes_service_account: Option<String>,
    /// RFC 7591 / Keycloak method: `none`, `client_secret_basic`, `client_secret_post`,
    /// `client_secret_jwt`, `private_key_jwt`, `federated_jwt`, `spiffe_jwt`, or `kubernetes_jwt`.
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    /// RFC 9101: require every authorization request for this client to carry a signed Request Object.
    #[serde(default)]
    require_signed_request_object: bool,
}
#[derive(Serialize)]
struct Client {
    id: Uuid,
    realm_id: Uuid,
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_type_name: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    standard_flow_enabled: bool,
    device_authorization_enabled: bool,
    #[serde(default)]
    ciba_enabled: bool,
    client_credentials_enabled: bool,
    require_signed_request_object: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_token_lifetime_seconds: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token_idle_seconds: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token_absolute_seconds: Option<i32>,
    refresh_token_leeway_seconds: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token_lifetime_seconds: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    federated_idp_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    federated_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spiffe_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kubernetes_cluster_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kubernetes_namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kubernetes_service_account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}
async fn register_client(
    State(s): State<Shared>,
    Json(req): Json<RegisterClient>,
) -> Result<(StatusCode, Json<Client>), ApiError> {
    if req.client_id.len() < 2
        || req.client_id.len() > 160
        || req.post_logout_redirect_uris.len() > 20
        || req.post_logout_redirect_uris.iter().any(|u| {
            u.len() > 2048 || !u.starts_with("https://") || u.contains('#') || u.contains('*')
        })
        || req.redirect_uris.len() > 20
        || req.redirect_uris.iter().any(|u| {
            u.len() > 2048 || !u.starts_with("https://") || u.contains('#') || u.contains('*')
        })
    {
        return Err(invalid(
            "invalid client or redirect URI (HTTPS exact URIs only)",
        ));
    }
    let backchannel_logout_uri =
        backchannel_logout::validate_optional_uri(req.backchannel_logout_uri.as_deref())?;
    let has_keys = req.jwks.is_some() || req.jwks_uri.is_some();
    if req.federated_idp_alias.is_some() != req.federated_subject.is_some() {
        return Err(invalid(
            "federated_idp_alias and federated_subject must be provided together",
        ));
    }
    let federated_subject = match &req.federated_subject {
        Some(sub) => {
            let trimmed = sub.trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > 512
                || trimmed.chars().any(char::is_control)
            {
                return Err(invalid(
                    "federated_subject must be 1 to 512 non-control characters",
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let has_federated = req.federated_idp_alias.is_some();
    let has_spiffe = req.spiffe_id.is_some();
    let k8s_count = usize::from(req.kubernetes_cluster_alias.is_some())
        + usize::from(req.kubernetes_namespace.is_some())
        + usize::from(req.kubernetes_service_account.is_some());
    if k8s_count != 0 && k8s_count != 3 {
        return Err(invalid(
            "kubernetes_cluster_alias, kubernetes_namespace and kubernetes_service_account must be provided together",
        ));
    }
    let has_k8s = k8s_count == 3;
    let derived_auth = if has_k8s {
        Some("kubernetes_jwt")
    } else if has_spiffe {
        Some("spiffe_jwt")
    } else if has_federated {
        Some("federated_jwt")
    } else if has_keys {
        Some("private_key_jwt")
    } else {
        None
    };
    let resolved_type = match &req.client_type_name {
        Some(tname) => Some(client_types::resolve_type(&s.pool, req.realm_id, tname).await?),
        None => None,
    };
    let type_cfg = resolved_type
        .as_ref()
        .map(|t| t.config.clone())
        .unwrap_or_default();
    let resolved = type_cfg.apply_registration(client_types::RegistrationInput {
        confidential: req.confidential,
        explicit_auth_method: req.token_endpoint_auth_method.as_deref(),
        derived_auth_method: derived_auth,
        standard_flow_enabled: req.standard_flow_enabled,
        redirect_uris: &req.redirect_uris,
        post_logout_redirect_uris: &req.post_logout_redirect_uris,
        backchannel_logout_uri: backchannel_logout_uri.as_deref(),
        backchannel_logout_session_required: req.backchannel_logout_session_required,
        device_authorization_enabled: req.device_authorization_enabled,
        ciba_enabled: req.ciba_enabled,
        client_credentials_enabled: req.client_credentials_enabled,
        third_party: req.third_party,
        access_token_lifetime_seconds: req.access_token_lifetime_seconds,
        refresh_token_idle_seconds: req.refresh_token_idle_seconds,
        refresh_token_absolute_seconds: req.refresh_token_absolute_seconds,
        refresh_token_leeway_seconds: req.refresh_token_leeway_seconds,
        id_token_lifetime_seconds: req.id_token_lifetime_seconds,
    })?;
    let confidential = resolved.confidential;
    let method = resolved.token_endpoint_auth_method.as_str();
    let backchannel_logout_session_required = resolved.backchannel_logout_session_required;
    if req.redirect_uris.is_empty()
        && !resolved.client_credentials_enabled
        && resolved.standard_flow_enabled
    {
        return Err(invalid(
            "invalid client or redirect URI (HTTPS exact URIs only)",
        ));
    }
    if (resolved.ciba_enabled || resolved.client_credentials_enabled) && !confidential {
        return Err(invalid(
            "CIBA and client_credentials require a confidential client",
        ));
    }
    let check_opt =
        |v: Option<i32>, min: i32, max: i32, name: &str| -> Result<Option<i32>, ApiError> {
            if let Some(n) = v
                && !(min..=max).contains(&n)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("{name} must be between {min} and {max}"),
                ));
            }
            Ok(v)
        };
    let access_ttl = check_opt(
        resolved.access_token_lifetime_seconds,
        60,
        86_400,
        "access_token_lifetime_seconds",
    )?;
    let idle_ttl = check_opt(
        resolved.refresh_token_idle_seconds,
        60,
        2_592_000,
        "refresh_token_idle_seconds",
    )?;
    let abs_ttl = check_opt(
        resolved.refresh_token_absolute_seconds,
        60,
        31_536_000,
        "refresh_token_absolute_seconds",
    )?;
    let leeway_ttl = resolved.refresh_token_leeway_seconds;
    if !(0..=300).contains(&leeway_ttl) {
        return Err(invalid(
            "refresh_token_leeway_seconds must be between 0 and 300",
        ));
    }
    let id_ttl = check_opt(
        resolved.id_token_lifetime_seconds,
        60,
        86_400,
        "id_token_lifetime_seconds",
    )?;
    if (method == "none") == confidential
        || (method == "private_key_jwt") != has_keys
        || (method == "federated_jwt") != has_federated
        || (method == "spiffe_jwt") != has_spiffe
        || (method == "kubernetes_jwt") != has_k8s
        || (req.jwks.is_some() && req.jwks_uri.is_some())
    {
        return Err(invalid(
            "token_endpoint_auth_method does not match confidential, jwks, jwks_uri, federated, spiffe_id and kubernetes fields",
        ));
    }
    if req.require_signed_request_object && !has_keys {
        return Err(invalid(
            "require_signed_request_object requires jwks or jwks_uri",
        ));
    }
    if let Some(jwks) = &req.jwks {
        client_assertion::validate_jwks(jwks)?;
    }
    client_policy::load(&s.pool, req.realm_id)
        .await?
        .admits(method)?;
    let federated_idp_id = match &req.federated_idp_alias {
        Some(alias) => {
            Some(federation_oidc::resolve_federated_client_idp(&s, req.realm_id, alias).await?)
        }
        None => None,
    };
    let (spiffe_trust_domain_id, spiffe_id) = match &req.spiffe_id {
        Some(raw) => {
            let (td_id, normalized) =
                spiffe::resolve_trust_domain_for_client(&s, req.realm_id, raw).await?;
            (Some(td_id), Some(normalized))
        }
        None => (None, None),
    };
    let (k8s_cluster_id, k8s_namespace, k8s_service_account) = match (
        &req.kubernetes_cluster_alias,
        &req.kubernetes_namespace,
        &req.kubernetes_service_account,
    ) {
        (Some(alias), Some(ns), Some(sa)) => {
            let (cid, clean_ns, clean_sa) =
                kubernetes::resolve_cluster_for_client(&s, req.realm_id, alias, ns, sa).await?;
            (Some(cid), Some(clean_ns), Some(clean_sa))
        }
        _ => (None, None, None),
    };
    // A remote key set is fetched (and validated) once now, so a bad URL fails registration.
    let jwks = match &req.jwks_uri {
        Some(uri) => Some(client_assertion::fetch_jwks(uri).await?),
        None => req.jwks.clone(),
    };
    let id = Uuid::new_v4();
    let secret = if matches!(method, "client_secret" | "client_secret_jwt") {
        Some(format!(
            "{}{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        ))
    } else {
        None
    };
    let hashed = if let Some(ref secret) = secret {
        Some(
            Argon2::default()
                .hash_password(secret.as_bytes(), &SaltString::generate(&mut OsRng))
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret hashing failed".into(),
                    )
                })?
                .to_string(),
        )
    } else {
        None
    };
    let kind = if confidential {
        "confidential"
    } else {
        "public"
    };
    let secret_jwt_encrypted = match (&secret, method) {
        (Some(secret), "client_secret_jwt") => Some(
            s.oidc
                .seal_bound(&client_assertion::secret_aad(id), secret.as_bytes())?,
        ),
        _ => None,
    };
    let type_name = resolved_type.map(|t| t.name);
    let row = db::raw(
        "INSERT INTO oauth_clients(id,realm_id,client_id,redirect_uris,client_type,secret_hash,device_authorization_enabled,ciba_enabled,post_logout_redirect_uris,backchannel_logout_uri,backchannel_logout_session_required,client_credentials_enabled,access_token_lifetime_seconds,refresh_token_idle_seconds,refresh_token_absolute_seconds,refresh_token_leeway_seconds,id_token_lifetime_seconds,jwks,jwks_uri,jwks_fetched_at,secret_jwt_encrypted,federated_idp_id,federated_subject,spiffe_trust_domain_id,spiffe_id,k8s_cluster_id,k8s_namespace,k8s_service_account,standard_flow_enabled,third_party,client_type_name,require_signed_request_object)
         SELECT $1,r.id,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,CASE WHEN $19::text IS NULL THEN NULL ELSE now() END,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31
         FROM realms r WHERE r.id=$2 AND r.enabled RETURNING id",
    )
    .bind(id)
    .bind(req.realm_id)
    .bind(&req.client_id)
    .bind(serde_json::json!(&req.redirect_uris))
    .bind(kind)
    .bind(hashed)
    .bind(resolved.device_authorization_enabled)
    .bind(resolved.ciba_enabled)
    .bind(serde_json::json!(&req.post_logout_redirect_uris))
    .bind(&backchannel_logout_uri)
    .bind(backchannel_logout_session_required)
    .bind(resolved.client_credentials_enabled)
    .bind(access_ttl)
    .bind(idle_ttl)
    .bind(abs_ttl)
    .bind(leeway_ttl)
    .bind(id_ttl)
    .bind(&jwks)
    .bind(&req.jwks_uri)
    .bind(&secret_jwt_encrypted)
    .bind(federated_idp_id)
    .bind(&federated_subject)
    .bind(spiffe_trust_domain_id)
    .bind(&spiffe_id)
    .bind(k8s_cluster_id)
    .bind(&k8s_namespace)
    .bind(&k8s_service_account)
    .bind(resolved.standard_flow_enabled)
    .bind(resolved.third_party)
    .bind(&type_name)
    .bind(req.require_signed_request_object)
    .fetch_optional(&s.pool)
    .await
    .map_err(|e| match db::db_constraint(&e) {
        Some("oauth_clients_federated_unique") => (
            StatusCode::CONFLICT,
            "federated identity provider and subject are already bound to another client".into(),
        ),
        Some("oauth_clients_spiffe_unique") => (
            StatusCode::CONFLICT,
            "spiffe_id is already bound to another client in this realm".into(),
        ),
        Some("oauth_clients_k8s_unique") => (
            StatusCode::CONFLICT,
            "kubernetes cluster, namespace and service account are already bound to another client"
                .into(),
        ),
        _ => db_error(e),
    })?;
    if row.is_none() {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let tenant = realms::Entity::find_by_id(req.realm_id)
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?
        .tenant_id;
    audit(&s.pool, tenant, "client.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(Client {
            id,
            realm_id: req.realm_id,
            client_id: req.client_id,
            client_type_name: type_name,
            redirect_uris: req.redirect_uris,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            backchannel_logout_uri,
            backchannel_logout_session_required,
            standard_flow_enabled: resolved.standard_flow_enabled,
            device_authorization_enabled: resolved.device_authorization_enabled,
            ciba_enabled: resolved.ciba_enabled,
            client_credentials_enabled: resolved.client_credentials_enabled,
            require_signed_request_object: req.require_signed_request_object,
            access_token_lifetime_seconds: access_ttl,
            refresh_token_idle_seconds: idle_ttl,
            refresh_token_absolute_seconds: abs_ttl,
            refresh_token_leeway_seconds: leeway_ttl,
            id_token_lifetime_seconds: id_ttl,
            federated_idp_alias: req.federated_idp_alias,
            federated_subject,
            spiffe_id,
            kubernetes_cluster_alias: req.kubernetes_cluster_alias,
            kubernetes_namespace: k8s_namespace,
            kubernetes_service_account: k8s_service_account,
            client_secret: secret,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateClient {
    confidential: Option<bool>,
    token_endpoint_auth_method: Option<String>,
    redirect_uris: Option<Vec<String>>,
    post_logout_redirect_uris: Option<Vec<String>>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: Option<bool>,
    standard_flow_enabled: Option<bool>,
    third_party: Option<bool>,
    device_authorization_enabled: Option<bool>,
    ciba_enabled: Option<bool>,
    client_credentials_enabled: Option<bool>,
    access_token_lifetime_seconds: Option<i32>,
    refresh_token_idle_seconds: Option<i32>,
    refresh_token_absolute_seconds: Option<i32>,
    refresh_token_leeway_seconds: Option<i32>,
    id_token_lifetime_seconds: Option<i32>,
    require_signed_request_object: Option<bool>,
}

async fn update_client(
    State(s): State<Shared>,
    Path((realm_id, client_id)): Path<(Uuid, String)>,
    Json(req): Json<UpdateClient>,
) -> Result<StatusCode, ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = db::raw(
        "SELECT c.id, r.tenant_id, c.client_type, c.client_type_name, c.standard_flow_enabled,
                c.redirect_uris, c.post_logout_redirect_uris, c.backchannel_logout_uri,
                c.backchannel_logout_session_required, c.device_authorization_enabled,
                c.ciba_enabled, c.client_credentials_enabled, c.third_party,
                c.access_token_lifetime_seconds, c.refresh_token_idle_seconds,
                c.refresh_token_absolute_seconds, c.refresh_token_leeway_seconds,
                c.id_token_lifetime_seconds, c.require_signed_request_object,
                (c.jwks IS NOT NULL) AS has_jwks,
                CASE WHEN c.client_type='public' THEN 'none'
                     WHEN c.k8s_cluster_id IS NOT NULL THEN 'kubernetes_jwt'
                     WHEN c.spiffe_trust_domain_id IS NOT NULL THEN 'spiffe_jwt'
                     WHEN c.federated_idp_id IS NOT NULL THEN 'federated_jwt'
                     WHEN c.jwks IS NOT NULL THEN 'private_key_jwt'
                     WHEN c.secret_jwt_encrypted IS NOT NULL THEN 'client_secret_jwt'
                     ELSE 'client_secret' END AS method
         FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
         WHERE c.realm_id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled AND c.builtin IS NULL
         FOR UPDATE OF c",
    )
    .bind(realm_id)
    .bind(&client_id)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "client not found".into()))?;
    let id: Uuid = row.col("id").map_err(db_error)?;
    let tenant_id: Uuid = row.col("tenant_id").map_err(db_error)?;
    let stored_conf = row.col::<String>("client_type").map_err(db_error)? == "confidential";
    let stored_method: String = row.col("method").map_err(db_error)?;
    if req.confidential.is_some_and(|c| c != stored_conf) {
        return Err(invalid(
            "client confidentiality cannot be changed after registration",
        ));
    }
    if let Some(m) = &req.token_endpoint_auth_method {
        let canon = client_types::canonical_auth_method(m)?;
        if canon != stored_method {
            return Err(invalid(
                "client token_endpoint_auth_method cannot be changed after registration",
            ));
        }
    }
    let redirect_uris: Vec<String> = match req.redirect_uris {
        Some(u) => u,
        None => serde_json::from_value(row.col("redirect_uris").map_err(db_error)?)
            .map_err(|_| invalid("invalid stored redirect_uris"))?,
    };
    let post_logout_redirect_uris: Vec<String> = match req.post_logout_redirect_uris {
        Some(u) => u,
        None => serde_json::from_value(row.col("post_logout_redirect_uris").map_err(db_error)?)
            .map_err(|_| invalid("invalid stored post_logout_redirect_uris"))?,
    };
    if redirect_uris.len() > 20
        || redirect_uris.iter().any(|u| {
            u.len() > 2048 || !u.starts_with("https://") || u.contains('#') || u.contains('*')
        })
        || post_logout_redirect_uris.len() > 20
        || post_logout_redirect_uris.iter().any(|u| {
            u.len() > 2048 || !u.starts_with("https://") || u.contains('#') || u.contains('*')
        })
    {
        return Err(invalid("invalid redirect URI (HTTPS exact URIs only)"));
    }
    let backchannel_logout_uri = match &req.backchannel_logout_uri {
        Some(raw) => backchannel_logout::validate_optional_uri(Some(raw.as_str()))?,
        None => row.col("backchannel_logout_uri").map_err(db_error)?,
    };
    let backchannel_logout_session_required = req.backchannel_logout_session_required.unwrap_or(
        row.col("backchannel_logout_session_required")
            .map_err(db_error)?,
    );
    let standard_flow_enabled = req
        .standard_flow_enabled
        .unwrap_or(row.col("standard_flow_enabled").map_err(db_error)?);
    let third_party = req
        .third_party
        .unwrap_or(row.col("third_party").map_err(db_error)?);
    let device_authorization_enabled = req
        .device_authorization_enabled
        .unwrap_or(row.col("device_authorization_enabled").map_err(db_error)?);
    let ciba_enabled = req
        .ciba_enabled
        .unwrap_or(row.col("ciba_enabled").map_err(db_error)?);
    let client_credentials_enabled = req
        .client_credentials_enabled
        .unwrap_or(row.col("client_credentials_enabled").map_err(db_error)?);
    let require_signed_request_object = req
        .require_signed_request_object
        .unwrap_or(row.col("require_signed_request_object").map_err(db_error)?);
    let has_jwks: bool = row.col("has_jwks").map_err(db_error)?;
    if require_signed_request_object && !has_jwks {
        return Err(invalid(
            "require_signed_request_object requires jwks or jwks_uri",
        ));
    }
    if (ciba_enabled || client_credentials_enabled) && !stored_conf {
        return Err(invalid(
            "CIBA and client_credentials require a confidential client",
        ));
    }
    if standard_flow_enabled && redirect_uris.is_empty() && !client_credentials_enabled {
        return Err(invalid(
            "standard_flow_enabled requires at least one HTTPS redirect_uri",
        ));
    }
    if !standard_flow_enabled
        && (!redirect_uris.is_empty()
            || !post_logout_redirect_uris.is_empty()
            || backchannel_logout_uri.is_some())
    {
        return Err(invalid(
            "standard_flow_enabled=false forbids redirect and logout URIs",
        ));
    }
    let check_opt =
        |v: Option<i32>, min: i32, max: i32, name: &str| -> Result<Option<i32>, ApiError> {
            if let Some(n) = v
                && !(min..=max).contains(&n)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("{name} must be between {min} and {max}"),
                ));
            }
            Ok(v)
        };
    let access_ttl = check_opt(
        req.access_token_lifetime_seconds
            .or(row.col("access_token_lifetime_seconds").map_err(db_error)?),
        60,
        86_400,
        "access_token_lifetime_seconds",
    )?;
    let idle_ttl = check_opt(
        req.refresh_token_idle_seconds
            .or(row.col("refresh_token_idle_seconds").map_err(db_error)?),
        60,
        2_592_000,
        "refresh_token_idle_seconds",
    )?;
    let abs_ttl = check_opt(
        req.refresh_token_absolute_seconds.or(row
            .col("refresh_token_absolute_seconds")
            .map_err(db_error)?),
        60,
        31_536_000,
        "refresh_token_absolute_seconds",
    )?;
    let leeway_ttl = req
        .refresh_token_leeway_seconds
        .unwrap_or(row.col("refresh_token_leeway_seconds").map_err(db_error)?);
    if !(0..=300).contains(&leeway_ttl) {
        return Err(invalid(
            "refresh_token_leeway_seconds must be between 0 and 300",
        ));
    }
    let id_ttl = check_opt(
        req.id_token_lifetime_seconds
            .or(row.col("id_token_lifetime_seconds").map_err(db_error)?),
        60,
        86_400,
        "id_token_lifetime_seconds",
    )?;
    if let Some(tname) = row
        .col::<Option<String>>("client_type_name")
        .map_err(db_error)?
    {
        let resolved_type = client_types::resolve_type(&s.pool, realm_id, &tname).await?;
        resolved_type
            .config
            .check_snapshot(&client_types::ClientSnapshot {
                confidential: stored_conf,
                token_endpoint_auth_method: &stored_method,
                standard_flow_enabled,
                redirect_uris: &redirect_uris,
                post_logout_redirect_uris: &post_logout_redirect_uris,
                backchannel_logout_uri: backchannel_logout_uri.as_deref(),
                backchannel_logout_session_required,
                device_authorization_enabled,
                ciba_enabled,
                client_credentials_enabled,
                third_party,
                access_token_lifetime_seconds: access_ttl,
                refresh_token_idle_seconds: idle_ttl,
                refresh_token_absolute_seconds: abs_ttl,
                refresh_token_leeway_seconds: leeway_ttl,
                id_token_lifetime_seconds: id_ttl,
            })?;
    }
    db::raw(
        "UPDATE oauth_clients
         SET redirect_uris=$2, post_logout_redirect_uris=$3, backchannel_logout_uri=$4,
             backchannel_logout_session_required=$5, standard_flow_enabled=$6, third_party=$7,
             device_authorization_enabled=$8, ciba_enabled=$9, client_credentials_enabled=$10,
             access_token_lifetime_seconds=$11, refresh_token_idle_seconds=$12,
             refresh_token_absolute_seconds=$13, refresh_token_leeway_seconds=$14,
             id_token_lifetime_seconds=$15, require_signed_request_object=$16, updated_at=now()
         WHERE id=$1",
    )
    .bind(id)
    .bind(serde_json::json!(redirect_uris))
    .bind(serde_json::json!(post_logout_redirect_uris))
    .bind(&backchannel_logout_uri)
    .bind(backchannel_logout_session_required)
    .bind(standard_flow_enabled)
    .bind(third_party)
    .bind(device_authorization_enabled)
    .bind(ciba_enabled)
    .bind(client_credentials_enabled)
    .bind(access_ttl)
    .bind(idle_ttl)
    .bind(abs_ttl)
    .bind(leeway_ttl)
    .bind(id_ttl)
    .bind(require_signed_request_object)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    audit(&s.pool, tenant_id, "client.updated", id).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
struct ClientJwks {
    jwks: serde_json::Value,
}
/// Replaces the public keys of a `private_key_jwt` client (key rotation). Secret clients cannot
/// switch method here, so a leaked operator call cannot silently downgrade or upgrade auth.
async fn replace_client_jwks(
    State(s): State<Shared>,
    Path((realm_id, client_id)): Path<(Uuid, String)>,
    Json(req): Json<ClientJwks>,
) -> Result<StatusCode, ApiError> {
    client_assertion::validate_jwks(&req.jwks)?;
    let row = db::raw(
        "UPDATE oauth_clients c SET jwks=$3 FROM realms r
         WHERE r.id=c.realm_id AND c.realm_id=$1 AND c.client_id=$2 AND c.jwks IS NOT NULL AND c.jwks_uri IS NULL AND c.enabled
         RETURNING c.id, r.tenant_id",
    )
    .bind(realm_id)
    .bind(&client_id)
    .bind(&req.jwks)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "private_key_jwt client not found".into()))?;
    audit(
        &s.pool,
        row.col("tenant_id").map_err(db_error)?,
        "client.jwks_rotated",
        row.col("id").map_err(db_error)?,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn audit<C: sea_orm::ConnectionTrait>(
    db: &C,
    tenant: Uuid,
    action: &str,
    resource: Uuid,
) -> Result<(), ApiError> {
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("operator".into()),
        action: Set(action.into()),
        resource_id: Set(Some(resource)),
        ..Default::default()
    })
    .exec_without_returning(db)
    .await
    .map_err(db_error)?;
    Ok(())
}
/// Records a completed user action. Callers must not put tokens, passwords, or hashes in `details`.
pub(crate) async fn audit_user(
    tx: &DbTx,
    tenant: Uuid,
    user: Uuid,
    action: &str,
    resource: Uuid,
    details: serde_json::Value,
) -> Result<(), ApiError> {
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("user".into()),
        actor_id: Set(Some(user)),
        action: Set(action.into()),
        resource_id: Set(Some(resource)),
        details: Set(details),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    Ok(())
}
// Credential registration is privileged; never return password hashes through APIs.
#[derive(Deserialize)]
struct SetPassword {
    tenant_id: Uuid,
    user_id: Uuid,
    password: String,
}
async fn set_password(
    State(s): State<Shared>,
    Json(req): Json<SetPassword>,
) -> Result<StatusCode, ApiError> {
    if req.password.len() < 12 || req.password.len() > 1024 {
        return Err(invalid("password must be 12-1024 bytes"));
    }
    if ldap_identity_links::Entity::find()
        .filter(ldap_identity_links::COLUMN.tenant_id.eq(req.tenant_id))
        .filter(ldap_identity_links::COLUMN.user_id.eq(req.user_id))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some()
    {
        return Err((
            StatusCode::CONFLICT,
            "directory passwords are managed by the LDAP provider".into(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(req.password.as_bytes(), &salt)
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "password hashing failed".into(),
            )
        })?
        .to_string();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let result = db::raw("INSERT INTO user_credentials(tenant_id,user_id,password_hash) SELECT $1,u.id,$3 FROM users u WHERE u.id=$2 AND u.tenant_id=$1 AND u.enabled FOR UPDATE OF u ON CONFLICT(tenant_id,user_id) DO UPDATE SET password_hash=EXCLUDED.password_hash,updated_at=now() RETURNING user_id")
        .bind(req.tenant_id)
        .bind(req.user_id)
        .bind(hash)
        .fetch_optional(&tx)
        .await
        .map_err(db_error)?;
    if result.is_none() {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.tenant_id.eq(req.tenant_id))
        .filter(user_sessions::COLUMN.user_id.eq(req.user_id))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    mfa_pending::Entity::delete_many()
        .filter(mfa_pending::COLUMN.tenant_id.eq(req.tenant_id))
        .filter(mfa_pending::COLUMN.user_id.eq(req.user_id))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    action_tokens::Entity::delete_many()
        .filter(action_tokens::COLUMN.tenant_id.eq(req.tenant_id))
        .filter(action_tokens::COLUMN.user_id.eq(req.user_id))
        .filter(action_tokens::COLUMN.kind.eq("reset_password"))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(req.tenant_id),
        actor_kind: Set("operator".into()),
        action: Set("credential.rotated".into()),
        resource_id: Set(Some(req.user_id)),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    hooks::notify(
        s.clone(),
        req.tenant_id,
        None,
        hooks::Trigger::PostChangePassword,
        req.user_id,
        serde_json::json!({ "user": { "id": req.user_id }, "method": "operator" }),
    );
    Ok(StatusCode::NO_CONTENT)
}
async fn issue_session(
    s: &AppState,
    tenant: Uuid,
    user: Uuid,
    assurance: &assurance::Assurance,
    expected_auth_version: i64,
) -> Result<String, ApiError> {
    issue_session_with_source(s, tenant, user, assurance, expected_auth_version, None).await
}

async fn issue_browser_session(
    s: &AppState,
    tenant: Uuid,
    user: Uuid,
    assurance: &assurance::Assurance,
    expected_auth_version: i64,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    let details = browser::session_activity_details(headers, &assurance.acr);
    issue_session_with_source_and_details(
        s,
        tenant,
        user,
        assurance,
        expected_auth_version,
        None,
        details,
    )
    .await
}

async fn issue_browser_session_with_source(
    s: &AppState,
    tenant: Uuid,
    user: Uuid,
    assurance: &assurance::Assurance,
    expected_auth_version: i64,
    source: Option<&[u8]>,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    let details = browser::session_activity_details(headers, &assurance.acr);
    issue_session_with_source_and_details(
        s,
        tenant,
        user,
        assurance,
        expected_auth_version,
        source,
        details,
    )
    .await
}

async fn issue_session_with_source(
    s: &AppState,
    tenant: Uuid,
    user: Uuid,
    assurance: &assurance::Assurance,
    expected_auth_version: i64,
    source: Option<&[u8]>,
) -> Result<String, ApiError> {
    issue_session_with_source_and_details(
        s,
        tenant,
        user,
        assurance,
        expected_auth_version,
        source,
        serde_json::json!({"acr": assurance.acr}),
    )
    .await
}

async fn issue_session_with_source_and_details(
    s: &AppState,
    tenant: Uuid,
    user: Uuid,
    assurance: &assurance::Assurance,
    expected_auth_version: i64,
    source: Option<&[u8]>,
    details: serde_json::Value,
) -> Result<String, ApiError> {
    let token = format!(
        "{}{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = db::raw(
        "SELECT auth_version FROM users WHERE tenant_id=$1 AND id=$2 AND enabled FOR UPDATE",
    )
    .bind(tenant)
    .bind(user)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::UNAUTHORIZED,
        "authentication state changed".into(),
    ))?;
    let auth_version: i64 = row.col("auth_version").map_err(db_error)?;
    if auth_version != expected_auth_version {
        return Err((
            StatusCode::UNAUTHORIZED,
            "authentication state changed; sign in again".into(),
        ));
    }
    // The tenant's session-lifetime policy is the access window; refreshing extends it.
    let session_lifetime = security_policy::session_lifetime_seconds(&s.pool, tenant).await? as f64;
    db::raw("INSERT INTO user_sessions(tenant_id,user_id,token_hash,expires_at,amr,acr) VALUES($1,$2,$3,now()+make_interval(secs=>$6),$4,$5)")
        .bind(tenant)
        .bind(user)
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .bind(serde_json::to_value(&assurance.amr).map_err(|_| invalid("invalid assurance"))?)
        .bind(&assurance.acr)
        .bind(session_lifetime)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    if let Some(source) = source {
        mfa::retire_stepped_up(&tx, tenant, user, source, &token).await?;
    }
    audit_user(&tx, tenant, user, "session.started", user, details).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(token)
}
#[derive(Deserialize)]
struct Login {
    tenant_id: Uuid,
    #[serde(default)]
    realm_id: Option<Uuid>,
    username: String,
    password: String,
}
#[derive(Serialize)]
struct LoginResult {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}
struct AuthenticatedIdentity {
    user: Uuid,
    auth_version: i64,
}
async fn current_auth_version(pool: &DbPool, tenant: Uuid, user: Uuid) -> Result<i64, ApiError> {
    let row = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.id.eq(user))
        .filter(users::COLUMN.enabled.eq(true))
        .one(pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::UNAUTHORIZED, "user is disabled".into()))?;
    Ok(row.auth_version)
}
/// Record a failed password attempt and return the uniform client error.
/// An unknown tenant has no throttle row (foreign key), so it must look like bad credentials too.
async fn fail_login(s: &AppState, tenant: Uuid, realm: Option<Uuid>, username: &str) -> ApiError {
    match login_security::failed(s, tenant, realm, username).await {
        Err((StatusCode::NOT_FOUND, _)) | Ok(()) => {
            (StatusCode::UNAUTHORIZED, "invalid credentials".into())
        }
        Err(error) => error,
    }
}

async fn password_identity(
    s: &AppState,
    tenant: Uuid,
    realm: Option<Uuid>,
    username: &str,
    password: &str,
) -> Result<AuthenticatedIdentity, ApiError> {
    if username.is_empty() || username.len() > 200 || password.is_empty() || password.len() > 1024 {
        return Err((StatusCode::UNAUTHORIZED, "invalid credentials".into()));
    }
    login_security::check_throttle(s, tenant, username).await?;
    match federation_ldap::authenticate(s, tenant, realm, username, password).await {
        Ok(Some(user)) => {
            let in_realm: bool = db::raw("SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2 AND enabled AND ($3::uuid IS NULL OR realm_id=$3))")
                .bind(tenant)
                .bind(user)
                .bind(realm)
                .fetch_scalar_one(&s.pool)
                .await
                .map_err(db_error)?;
            if !in_realm {
                return Err(fail_login(s, tenant, realm, username).await);
            }
            login_security::successful(s, tenant, username).await?;
            return Ok(AuthenticatedIdentity {
                user,
                auth_version: current_auth_version(&s.pool, tenant, user).await?,
            });
        }
        Ok(None) => {}
        Err(error) => {
            login_security::failed(s, tenant, realm, username).await?;
            return Err(error);
        }
    }
    let rows = db::raw("SELECT u.id,u.auth_version,c.password_hash FROM users u JOIN user_credentials c ON c.tenant_id=u.tenant_id AND c.user_id=u.id AND c.realm_id=u.realm_id WHERE u.tenant_id=$1 AND ($2::uuid IS NULL OR u.realm_id=$2) AND u.username=$3 AND u.enabled LIMIT 2")
        .bind(tenant)
        .bind(realm)
        .bind(username)
        .fetch_all(&s.pool)
        .await
        .map_err(db_error)?;
    if rows.len() != 1 {
        return Err(fail_login(s, tenant, realm, username).await);
    }
    let row = &rows[0];
    let hash: String = row.col("password_hash").map_err(db_error)?;
    let parsed = PasswordHash::new(&hash).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid stored credential".into(),
        )
    })?;
    if Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_err()
    {
        return Err(fail_login(s, tenant, realm, username).await);
    }
    login_security::successful(s, tenant, username).await?;
    Ok(AuthenticatedIdentity {
        user: row.col("id").map_err(db_error)?,
        auth_version: row.col("auth_version").map_err(db_error)?,
    })
}
async fn login(
    State(s): State<Shared>,
    Json(req): Json<Login>,
) -> Result<Json<LoginResult>, ApiError> {
    if req.username.len() > 200 || req.password.len() > 1024 || req.username.is_empty() {
        telemetry::record_auth("password", "failure", None);
        return Err((StatusCode::UNAUTHORIZED, "invalid credentials".into()));
    }
    // Older API clients without an environment target remain pinned to the
    // tenant's designated Development realm. They cannot authenticate into an
    // arbitrary realm merely by using a duplicate username.
    let realm = match req.realm_id {
        Some(realm) => realm,
        // The function yields one row holding NULL for an unknown or realm-less tenant.
        None => match db::raw("SELECT default_development_realm($1)")
            .bind(req.tenant_id)
            .fetch_scalar_one::<Option<Uuid>, _>(&s.pool)
            .await
            .map_err(db_error)?
        {
            Some(r) => r,
            None => {
                telemetry::record_auth("password", "failure", None);
                return Err((StatusCode::UNAUTHORIZED, "invalid credentials".into()));
            }
        },
    };
    let identity =
        match password_identity(&s, req.tenant_id, Some(realm), &req.username, &req.password).await
        {
            Ok(id) => id,
            Err(e) => {
                telemetry::record_auth("password", "failure", None);
                return Err(e);
            }
        };
    let user = identity.user;
    let enabled = db::raw(mfa::has_totp_query())
        .bind(req.tenant_id)
        .bind(user)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if enabled {
        let challenge = mfa::pending(&s, req.tenant_id, user, None, identity.auth_version).await?;
        telemetry::record_mfa("totp", "pending");
        return Ok(Json(LoginResult {
            access_token: challenge,
            token_type: "MFAChallenge",
            expires_in: 300,
        }));
    }
    let token = issue_session(
        &s,
        req.tenant_id,
        user,
        &assurance::Assurance::password(),
        identity.auth_version,
    )
    .await?;
    telemetry::record_auth("password", "success", None);
    telemetry::record_session_event("created");
    telemetry::record_token_issued("access_token");
    let expires_in = security_policy::session_lifetime_seconds(&s.pool, req.tenant_id).await?;
    Ok(Json(LoginResult {
        access_token: token,
        token_type: "Bearer",
        expires_in: expires_in as u64,
    }))
}
async fn session_identity(
    s: &AppState,
    headers: &HeaderMap,
) -> Result<(Uuid, Uuid, Vec<u8>), ApiError> {
    let token = match headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .filter(|t| t.len() == 96)
    {
        Some(t) => t,
        None => {
            telemetry::record_token_validated("invalid");
            return Err((StatusCode::UNAUTHORIZED, "missing session".into()));
        }
    };
    // A browser cookie that has since been rotated must not keep working as a bearer token.
    let hash = match session_refresh::binding_hash(s, token, true).await? {
        Some(h) => h,
        None => {
            telemetry::record_token_validated("invalid");
            return Err((StatusCode::UNAUTHORIZED, "invalid session".into()));
        }
    };
    let row = match db::raw("SELECT ss.id,ss.tenant_id,COALESCE(ss.user_id,ss.transient_subject) AS user_id FROM user_sessions ss LEFT JOIN users u ON u.id=ss.user_id AND u.tenant_id=ss.tenant_id WHERE ss.token_hash=$1 AND ss.expires_at>now() AND (ss.transient_subject IS NOT NULL OR COALESCE(u.enabled,false))")
        .bind(&hash)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
    {
        Some(r) => r,
        None => {
            telemetry::record_token_validated("invalid");
            return Err((StatusCode::UNAUTHORIZED, "invalid session".into()));
        }
    };
    telemetry::record_token_validated("valid");
    browser::record_session_mdc(&row)?;
    Ok((
        row.col("tenant_id").map_err(db_error)?,
        row.col("user_id").map_err(db_error)?,
        hash,
    ))
}
#[derive(Serialize)]
struct WhoAmI {
    tenant_id: Uuid,
    user_id: Uuid,
}
async fn me(State(s): State<Shared>, headers: HeaderMap) -> Result<Json<WhoAmI>, ApiError> {
    let (tenant_id, user_id, _) = session_identity(&s, &headers).await?;
    Ok(Json(WhoAmI { tenant_id, user_id }))
}
async fn logout(State(s): State<Shared>, headers: HeaderMap) -> Result<StatusCode, ApiError> {
    let (tenant, user, hash) = session_identity(&s, &headers).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("SELECT set_config('identity.bcl_initiator','idp_logout',true)")
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let deleted = user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.token_hash.eq(hash))
        .exec(&tx)
        .await
        .map_err(db_error)?
        .rows_affected;
    if deleted > 0 {
        audit_user(
            &tx,
            tenant,
            user,
            "session.revoked",
            user,
            serde_json::json!({ "source": "api_logout" }),
        )
        .await?;
    }
    tx.commit().await.map_err(db_error)?;
    telemetry::record_session_event("logout");
    telemetry::record_session_event("revoked");
    Ok(StatusCode::NO_CONTENT)
}

async fn health() -> &'static str {
    "ok"
}
async fn swagger_ui() -> axum::response::Redirect {
    axum::response::Redirect::temporary("/swagger-ui/")
}
async fn check_rolling_update(url: &str) -> i32 {
    let pool = match db::connect(url).await {
        Ok(p) => p,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({
                    "compatible": false,
                    "app_version": env!("CARGO_PKG_VERSION"),
                    "issues": [format!("database connection failed: {e}")],
                })
            );
            return 2;
        }
    };
    let has_seaql: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='seaql_migrations')",
    )
    .fetch_scalar_one(&pool)
    .await
    .unwrap_or(false);
    let has_legacy: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='_sqlx_migrations')",
    )
    .fetch_scalar_one(&pool)
    .await
    .unwrap_or(false);

    let mut applied_versions = std::collections::HashSet::new();
    let mut issues: Vec<String> = Vec::new();
    let mut max_db_version: Option<i64> = None;

    if has_seaql {
        let rows = db::raw("SELECT version FROM seaql_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap_or_default();
        for r in rows {
            let name: String = r.col("version").unwrap_or_default();
            if let Some(v) = identity_migration::version_from_name(&name) {
                max_db_version = Some(max_db_version.map_or(v, |cur| cur.max(v)));
                applied_versions.insert(v);
            }
        }
    } else if has_legacy {
        let rows = db::raw("SELECT version, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap_or_default();
        for r in rows {
            let v: i64 = r.col("version").unwrap_or_default();
            let ok: bool = r.col("success").unwrap_or(false);
            max_db_version = Some(max_db_version.map_or(v, |cur| cur.max(v)));
            if !ok {
                issues.push(format!("migration {v} is in failed state"));
            } else {
                applied_versions.insert(v);
            }
        }
    }

    let max_app_version = identity_migration::MIGRATIONS
        .iter()
        .map(|m| m.version)
        .max();
    if let (Some(db_v), Some(app_v)) = (max_db_version, max_app_version)
        && db_v > app_v
    {
        issues.push(format!(
            "database schema version {db_v} is newer than binary max version {app_v} (incompatible downgrade)"
        ));
    }

    let mut pending_count = 0usize;
    for m in identity_migration::MIGRATIONS {
        if !applied_versions.contains(&m.version) {
            pending_count += 1;
            let upper = m.sql.to_ascii_uppercase();
            let marked_safe = m.sql.contains("-- rolling-safe");
            if !marked_safe
                && (upper.contains("DROP TABLE")
                    || upper.contains("DROP COLUMN")
                    || (upper.contains("ALTER COLUMN") && upper.contains(" TYPE ")))
            {
                issues.push(format!(
                    "pending migration {} ({}) contains destructive DDL unsafe for rolling updates",
                    m.version, m.description
                ));
            }
        }
    }

    let compatible = issues.is_empty();
    println!(
        "{}",
        serde_json::json!({
            "compatible": compatible,
            "app_version": env!("CARGO_PKG_VERSION"),
            "applied_count": applied_versions.len(),
            "pending_count": pending_count,
            "max_db_version": max_db_version,
            "max_app_version": max_app_version,
            "issues": issues,
        })
    );
    if compatible { 0 } else { 2 }
}

#[tokio::main]
async fn main() {
    let url = env::var("DATABASE_URL").expect("DATABASE_URL must be configured");
    if env::args().any(|a| a == "--check-rolling-update") {
        std::process::exit(check_rolling_update(&url).await);
    }
    if env::args().any(|a| a == "--verify-audit") {
        std::process::exit(audit_integrity::cli_verify_all(&url).await);
    }
    if let Err(e) = telemetry::init_mdc() {
        panic!("{e}");
    }
    let secret = env::var("ADMIN_API_TOKEN").expect("ADMIN_API_TOKEN must be configured");
    assert!(
        secret.len() >= 32 && secret.len() <= 4096,
        "ADMIN_API_TOKEN requires 32-4096 bytes"
    );
    let pool = db::connect(&url)
        .await
        .expect("PostgreSQL connection failed");
    identity_migration::migrate_up(&pool)
        .await
        .expect("migrations failed");
    operations::purge(&pool)
        .await
        .expect("expired protocol record retention failed");
    let roots = kms::load().await.expect("valid root-key backend required");
    let oidc = oidc::OidcConfig::from_env(roots.as_ref().map(|r| r.oidc))
        .expect("valid OIDC configuration required");
    let rate_limit =
        rate_limit::RateLimitConfig::from_env().expect("valid rate-limit configuration required");
    if let Some(roots) = roots {
        mfa::set_key(roots.mfa).expect("MFA key initialized once");
        if let Some(totp) = user_totp::Entity::find()
            .filter(user_totp::COLUMN.enabled.eq(true))
            .one(&pool)
            .await
            .expect("load MFA key probe")
        {
            mfa::unseal(&totp.seed_encrypted).expect("valid existing MFA envelope key required");
        }
    }
    // Provision active signing keys for realms already in the database on startup.
    let active_realms = realms::Entity::find()
        .filter(realms::COLUMN.enabled.eq(true))
        .all(&pool)
        .await
        .expect("load realms failed");
    for realm in active_realms {
        oidc::ensure_key(&pool, &oidc, realm.id)
            .await
            .expect("signing-key initialization failed");
    }
    audit_integrity::ensure_signing_key(&pool, &oidc)
        .await
        .expect("audit signing-key initialization failed");
    let state = Arc::new(AppState {
        pool,
        admin_token_hash: Sha256::digest(secret.as_bytes()).into(),
        operator_token_tenant_routes_disabled:
            provisioning_tokens::operator_tenant_routes_disabled_from_env(),
        oidc,
        rate_limit,
    });
    actions::init().await;
    telemetry::init();
    hooks::spawn_worker(state.clone());
    streams::spawn_worker(state.clone());
    backchannel_logout::spawn_worker(state.clone());
    workflows::spawn_worker(state.clone());
    federation_ldap::spawn_sync_worker(state.clone());
    let protected = Router::new()
        .route("/v1/tenants", post(create_tenant))
        .route(
            "/v1/tenants/{tenant_id}/provisioning-tokens",
            get(provisioning_tokens::v1_list).post(provisioning_tokens::v1_create),
        )
        .route(
            "/v1/tenants/{tenant_id}/provisioning-tokens/{token_id}",
            axum::routing::delete(provisioning_tokens::v1_revoke),
        )
        .route("/v1/identity-providers", post(federation_admin::create))
        .route("/v1/identity-links", post(federation_oidc::link))
        .route("/v1/kerberos-links", post(federation_kerberos::link))
        .route(
            "/v1/realms/{realm_id}/identity-providers/{alias}/ldap/sync",
            post(federation_ldap::sync),
        )
        .route(
            "/v1/realms/{realm_id}/identity-providers",
            get(federation_admin::list),
        )
        .route(
            "/v1/realms/{realm_id}/identity-providers/{alias}",
            axum::routing::delete(federation_admin::remove).patch(federation_admin::set_enabled),
        )
        .route("/v1/ops/metrics", get(operations::metrics))
        .route("/v1/ops/retention", post(operations::retain))
        .route("/v1/ops/audit/keys", get(audit_integrity::operator_keys))
        .route(
            "/v1/ops/audit/keys/rotate",
            post(audit_integrity::operator_rotate_key),
        )
        .route(
            "/v1/ops/audit/tenants/{tenant_id}/verify",
            get(audit_integrity::operator_verify_get).post(audit_integrity::operator_verify_post),
        )
        .route(
            "/v1/ops/audit/tenants/{tenant_id}/checkpoints",
            get(audit_integrity::operator_list_checkpoints)
                .post(audit_integrity::operator_create_checkpoint),
        )
        .route(
            "/v1/ops/audit/tenants/{tenant_id}/export",
            get(audit_integrity::operator_export),
        )
        .route("/v1/required-actions", post(required_actions::assign))
        .route(
            "/v1/realms/{realm_id}/exchange-permissions",
            post(exchange::allow),
        )
        .route(
            "/v1/realms/{realm_id}/exchange-permissions/{source}/{target}",
            axum::routing::delete(exchange::disallow),
        )
        .route(
            "/v1/realms/{realm_id}/external-exchange-permissions",
            post(exchange::allow_external),
        )
        .route(
            "/v1/realms/{realm_id}/external-exchange-permissions/{client}/{alias}",
            axum::routing::delete(exchange::disallow_external),
        )
        .route(
            "/v1/tenants/{tenant_id}/users/{user_id}/required-actions",
            get(required_actions::list),
        )
        .route(
            "/v1/tenants/{tenant_id}/users/{user_id}/profile",
            axum::routing::put(flows::put_profile),
        )
        .route(
            "/v1/tenants/{tenant_id}/users/{user_id}/metadata",
            get(user_metadata::operator_get).put(user_metadata::operator_put),
        )
        .route(
            "/v1/realms/{realm_id}/authentication-policy",
            get(flows::get_policy).put(flows::put_policy),
        )
        .route("/v1/realms", post(create_realm))
        .route(
            "/v1/realms/{realm_id}/export",
            get(realm_export::operator_export),
        )
        .route(
            "/v1/realms/{realm_id}/import",
            post(realm_export::operator_import),
        )
        .route("/v1/clients", post(register_client))
        .route(
            "/v1/realms/{realm_id}/clients/{client_id}",
            axum::routing::patch(update_client),
        )
        .route(
            "/v1/realms/{realm_id}/clients/{client_id}/jwks",
            axum::routing::put(replace_client_jwks),
        )
        .route(
            "/v1/realms/{realm_id}/client-policies",
            get(client_policy::get).put(client_policy::put),
        )
        .route(
            "/v1/realms/{realm_id}/saml-idp/clients",
            get(federation_saml_idp::operator_list_clients)
                .post(federation_saml_idp::operator_create_client),
        )
        .route(
            "/v1/realms/{realm_id}/saml-idp/clients/{client_id}",
            axum::routing::patch(federation_saml_idp::operator_update_client),
        )
        .route(
            "/v1/realms/{realm_id}/dcr/policy",
            get(dcr::get_policy).put(dcr::put_policy),
        )
        .route(
            "/v1/realms/{realm_id}/dcr/initial-access-tokens",
            get(dcr::list_iats).post(dcr::create_iat),
        )
        .route(
            "/v1/realms/{realm_id}/dcr/initial-access-tokens/{token_id}",
            axum::routing::delete(dcr::revoke_iat),
        )
        .route(
            "/v1/realms/{realm_id}/client-types",
            get(client_types::list).post(client_types::create),
        )
        .route(
            "/v1/realms/{realm_id}/client-types/{name}",
            axum::routing::put(client_types::update).delete(client_types::delete),
        )
        .route(
            "/v1/realms/{realm_id}/spiffe-trust-domains",
            get(spiffe::list).post(spiffe::create),
        )
        .route(
            "/v1/realms/{realm_id}/spiffe-trust-domains/{trust_domain}",
            axum::routing::patch(spiffe::update).delete(spiffe::delete),
        )
        .route(
            "/v1/realms/{realm_id}/kubernetes-clusters",
            get(kubernetes::list).post(kubernetes::create),
        )
        .route(
            "/v1/realms/{realm_id}/kubernetes-clusters/{alias}",
            axum::routing::patch(kubernetes::update).delete(kubernetes::delete),
        )
        .route(
            "/v1/realms/{realm_id}/docker-registries",
            get(docker_registry::list_registries).post(docker_registry::upsert_registry),
        )
        .route(
            "/v1/realms/{realm_id}/oid4vci/credential-configurations",
            get(oid4vci::list_configs).post(oid4vci::create_config),
        )
        .route(
            "/v1/realms/{realm_id}/oid4vci/credential-configurations/{config_id}",
            axum::routing::put(oid4vci::update_config).delete(oid4vci::delete_config),
        )
        .route(
            "/v1/realms/{realm_id}/oid4vci/credential-offers",
            post(oid4vci::create_offer),
        )
        .route(
            "/v1/realms/{realm_id}/workflows",
            get(workflows::list).post(workflows::create),
        )
        .route(
            "/v1/realms/{realm_id}/workflows/evaluate",
            post(workflows::evaluate_realm),
        )
        .route(
            "/v1/realms/{realm_id}/workflows/{workflow_id}",
            axum::routing::put(workflows::update).delete(workflows::remove),
        )
        .route(
            "/v1/realms/{realm_id}/workflows/{workflow_id}/rotate-secret",
            post(workflows::rotate_secret),
        )
        .route(
            "/v1/realms/{realm_id}/workflows/{workflow_id}/executions",
            get(workflows::executions),
        )
        .route(
            "/v1/realms/{realm_id}/client-scopes",
            get(client_scopes::list_scopes).post(client_scopes::create_scope),
        )
        .route(
            "/v1/realms/{realm_id}/client-scopes/{scope_id}/mappers",
            post(client_scopes::create_mapper),
        )
        .route(
            "/v1/realms/{realm_id}/client-scopes/{scope_id}/policies",
            post(client_scopes::create_policy),
        )
        .route(
            "/v1/realms/{realm_id}/clients/{client_id}/scopes",
            post(client_scopes::assign_scope),
        )
        .route(
            "/v1/realms/{realm_id}/clients/{client_id}/role-mappings",
            post(client_scopes::map_role),
        )
        .route(
            "/realms/{realm_id}/scim/v2/ServiceProviderConfig",
            get(scim::service_provider_config),
        )
        .route(
            "/realms/{realm_id}/scim/v2/ResourceTypes",
            get(scim::resource_types),
        )
        .route("/realms/{realm_id}/scim/v2/Schemas", get(scim::schemas))
        .route(
            "/realms/{realm_id}/scim/v2/Users",
            get(scim::list_users).post(scim::create_user),
        )
        .route(
            "/realms/{realm_id}/scim/v2/Users/{user_id}",
            get(scim::get_user)
                .put(scim::replace_user)
                .patch(scim::patch_user)
                .delete(scim::delete_user),
        )
        .route("/realms/{realm_id}/scim/v2/Bulk", post(scim::bulk))
        .route(
            "/realms/{realm_id}/scim/v2/Groups",
            get(scim::list_groups).post(scim::create_group),
        )
        .route(
            "/realms/{realm_id}/scim/v2/Groups/{group_id}",
            get(scim::get_group)
                .put(scim::replace_group)
                .patch(scim::patch_group)
                .delete(scim::delete_group),
        )
        .route(
            "/v1/realms/{realm_id}/signing-keys/rotate",
            post(oidc::rotate),
        )
        .route("/v1/credentials/password", post(set_password))
        .route("/v1/organizations", post(create_org))
        .route("/v1/organizations/{id}/move", post(move_org))
        .route("/v1/users", post(create_user))
        .route("/v1/memberships", post(add_member))
        .route("/v1/roles", post(create_role))
        .route("/v1/role-assignments", post(assign_role))
        .route("/v1/authorization/check", post(check))
        .route("/v1/groups", post(authz::create_group))
        .route("/v1/groups/{id}/move", post(authz::move_group))
        .route(
            "/v1/group-members",
            post(authz::add_group_member).delete(authz::remove_group_member),
        )
        .route("/v1/group-role-assignments", post(authz::assign_group_role))
        .route("/v1/role-composites", post(authz::add_role_composite))
        .route(
            "/v1/tenants/{tenant_id}/users/{user_id}/effective-permissions",
            get(authz::effective_access),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), guard));
    let console_api = Router::new()
        .route("/buyer-api/workspaces", get(buyer::workspaces))
        .route(
            "/realms/{realm_id}/buyer-api/workspaces",
            post(buyer::create_workspace),
        )
        .route(
            "/realms/{realm_id}/buyer-api/workspaces/{workspace_id}/environments",
            post(buyer::create_environment),
        )
        .route(
            "/realms/{realm_id}/buyer-api/provisioning-tokens",
            get(provisioning_tokens::buyer_list).post(provisioning_tokens::buyer_create),
        )
        .route(
            "/realms/{realm_id}/buyer-api/provisioning-tokens/{token_id}",
            axum::routing::delete(provisioning_tokens::buyer_revoke),
        )
        .route("/realms/{realm_id}/account-api", get(console::account))
        .route(
            "/realms/{realm_id}/account-api/profile",
            axum::routing::put(console::update_profile),
        )
        .route(
            "/realms/{realm_id}/account-api/metadata",
            axum::routing::put(user_metadata::account_put),
        )
        .route(
            "/realms/{realm_id}/account-api/password",
            post(console::change_password),
        )
        .route(
            "/realms/{realm_id}/account-api/totp",
            post(console::start_totp),
        )
        .route(
            "/realms/{realm_id}/account-api/recovery-codes",
            post(recovery_codes::generate),
        )
        .route(
            "/realms/{realm_id}/account-api/email-mfa",
            post(email_mfa::enable).delete(email_mfa::disable),
        )
        .route(
            "/realms/{realm_id}/account-api/sessions",
            get(console::list_sessions),
        )
        .route(
            "/realms/{realm_id}/account-api/sessions/{id}",
            axum::routing::delete(console::end_session),
        )
        .route(
            "/realms/{realm_id}/account-api/linked-accounts/{alias}",
            axum::routing::delete(console::unlink),
        )
        .route(
            "/realms/{realm_id}/account-api/passkeys/{id}",
            axum::routing::delete(console::remove_passkey),
        )
        .route(
            "/realms/{realm_id}/admin-api/scopes",
            get(console_admin::scopes),
        )
        .route("/realms/{realm_id}/buyer-api/summary", get(buyer::summary))
        .route(
            "/realms/{realm_id}/buyer-api/authentication-policy",
            get(buyer::authentication_policy).put(buyer::update_authentication_policy),
        )
        .route(
            "/realms/{realm_id}/buyer-api/authentication-roles",
            get(buyer::authentication_roles),
        )
        .route(
            "/realms/{realm_id}/buyer-api/security-policy",
            get(buyer::get_security_policy).put(buyer::update_security_policy),
        )
        .route(
            "/realms/{realm_id}/buyer-api/branding",
            get(buyer::login_branding)
                .put(buyer::update_login_branding)
                .delete(buyer::clear_realm_logo),
        )
        .route(
            "/realms/{realm_id}/buyer-api/realm/export",
            get(realm_export::buyer_export),
        )
        .route(
            "/realms/{realm_id}/buyer-api/realm/import",
            post(realm_export::buyer_import),
        )
        .route(
            "/realms/{realm_id}/buyer-api/authz/resources",
            get(authz_services::list_resources).post(authz_services::create_resource),
        )
        .route(
            "/realms/{realm_id}/buyer-api/authz/scopes",
            get(authz_services::list_scopes).post(authz_services::create_scope),
        )
        .route(
            "/realms/{realm_id}/buyer-api/authz/policies",
            get(authz_services::list_policies).post(authz_services::create_policy),
        )
        .route(
            "/realms/{realm_id}/buyer-api/authz/permissions",
            get(authz_services::list_permissions).post(authz_services::create_permission),
        )
        .route(
            "/realms/{realm_id}/buyer-api/authz/evaluate",
            post(authz_services::evaluate),
        )
        .route(
            "/realms/{realm_id}/buyer-api/saml-idp/clients",
            get(federation_saml_idp::list_clients).post(federation_saml_idp::create_client),
        )
        .route(
            "/realms/{realm_id}/buyer-api/saml-idp/clients/{client_id}",
            axum::routing::patch(federation_saml_idp::update_client),
        )
        .route(
            "/realms/{realm_id}/protocol/saml/metadata",
            get(federation_saml_idp::metadata),
        )
        .route(
            "/realms/{realm_id}/protocol/saml/sso",
            get(federation_saml_idp::sso).post(federation_saml_idp::sso_post),
        )
        .route(
            "/realms/{realm_id}/protocol/saml/slo",
            get(federation_saml_idp::slo_redirect).post(federation_saml_idp::slo_post),
        )
        .route(
            "/realms/{realm_id}/protocol/saml/idp-init",
            get(federation_saml_idp::idp_init),
        )
        .route(
            "/realms/{realm_id}/buyer-api/branding/logo",
            axum::routing::put(buyer::upload_realm_logo)
                .delete(buyer::clear_realm_logo),
        )
        .route(
            "/realms/{realm_id}/buyer-api/branding/favicon",
            axum::routing::put(buyer::upload_realm_favicon)
                .delete(buyer::clear_realm_favicon),
        )
        .route(
            "/realms/{realm_id}/buyer-api/domains",
            get(buyer::list_custom_domains).post(buyer::create_custom_domain),
        )
        .route(
            "/realms/{realm_id}/buyer-api/domains/{domain_id}/verify",
            post(buyer::verify_custom_domain),
        )
        .route(
            "/realms/{realm_id}/buyer-api/domains/{domain_id}",
            axum::routing::delete(buyer::delete_custom_domain),
        )
        .route(
            "/realms/{realm_id}/buyer-api/branding/scopes",
            get(buyer::branding_scopes),
        )
        .route(
            "/realms/{realm_id}/buyer-api/branding/{scope}/{target}",
            get(buyer::branding_override)
                .put(buyer::save_branding_override)
                .delete(buyer::delete_branding_override),
        )
        .route(
            "/realms/{realm_id}/buyer-api/branding/{scope}/{target}/logo",
            axum::routing::put(buyer::upload_scoped_logo)
                .delete(buyer::clear_scoped_logo),
        )
        .route(
            "/realms/{realm_id}/buyer-api/branding/{scope}/{target}/favicon",
            axum::routing::put(buyer::upload_scoped_favicon)
                .delete(buyer::clear_scoped_favicon),
        )
        .route(
            "/realms/{realm_id}/buyer-api/email-provider",
            get(email::get_provider)
                .put(email::put_provider)
                .delete(email::delete_provider),
        )
        .route(
            "/realms/{realm_id}/buyer-api/email-provider/test",
            post(email::test_provider),
        )
        .route(
            "/realms/{realm_id}/buyer-api/email-templates",
            get(email::list_templates),
        )
        .route(
            "/realms/{realm_id}/buyer-api/email-templates/{kind}",
            axum::routing::put(email::put_template).delete(email::reset_template),
        )
        .route(
            "/realms/{realm_id}/buyer-api/email-templates/{kind}/preview",
            post(email::preview_template),
        )
        .route(
            "/realms/{realm_id}/buyer-api/email-templates/{kind}/test-send",
            post(email::test_send_template),
        )
        .route(
            "/realms/{realm_id}/buyer-api/connections",
            get(buyer::list_connections).post(buyer::create_connection),
        )
        .route(
            "/realms/{realm_id}/buyer-api/connections/{provider_id}/validate",
            post(buyer::validate_connection),
        )
        .route(
            "/realms/{realm_id}/buyer-api/connections/{provider_id}/secret",
            axum::routing::put(buyer::set_connection_secret).delete(buyer::clear_connection_secret),
        )
        .route(
            "/realms/{realm_id}/buyer-api/connections/{provider_id}/applications",
            axum::routing::put(buyer::set_connection_applications),
        )
        .route(
            "/realms/{realm_id}/buyer-api/connections/{provider_id}",
            axum::routing::patch(buyer::set_connection_enabled),
        )
        .route(
            "/realms/{realm_id}/buyer-api/activity",
            get(buyer::activity),
        )
        .route(
            "/realms/{realm_id}/buyer-api/activity-summary",
            get(buyer::activity_summary),
        )
        .route(
            "/realms/{realm_id}/buyer-api/activity-analytics",
            get(buyer::activity_analytics),
        )
        .route(
            "/realms/{realm_id}/buyer-api/audit/keys",
            get(audit_integrity::buyer_keys),
        )
        .route(
            "/realms/{realm_id}/buyer-api/audit/verify",
            get(audit_integrity::buyer_verify_get).post(audit_integrity::buyer_verify_post),
        )
        .route(
            "/realms/{realm_id}/buyer-api/audit/checkpoints",
            get(audit_integrity::buyer_list_checkpoints)
                .post(audit_integrity::buyer_create_checkpoint),
        )
        .route(
            "/realms/{realm_id}/buyer-api/audit/export",
            get(audit_integrity::buyer_export),
        )
        .route(
            "/realms/{realm_id}/buyer-api/environments",
            get(buyer::environments),
        )
        .route(
            "/realms/{realm_id}/buyer-api/plan",
            post(buyer::request_plan),
        )
        .route(
            "/realms/{realm_id}/buyer-api/checkout",
            post(paddle::create_checkout),
        )
        .route(
            "/realms/{realm_id}/buyer-api/applications",
            get(buyer::applications).post(buyer::create_application),
        )
        .route(
            "/realms/{realm_id}/buyer-api/applications/{application_id}",
            axum::routing::patch(buyer::edit_application),
        )
        .route(
            "/realms/{realm_id}/buyer-api/application-metadata",
            post(buyer::import_application_metadata),
        )
        .route(
            "/realms/{realm_id}/buyer-api/forms",
            get(forms::list).post(forms::create),
        )
        .route(
            "/realms/{realm_id}/buyer-api/forms/{form_id}",
            axum::routing::patch(forms::update).delete(forms::delete),
        )
        .route(
            "/realms/{realm_id}/buyer-api/forms/{form_id}/responses",
            get(forms::responses),
        )
        .route(
            "/realms/{realm_id}/buyer-api/hooks",
            get(hooks::list).post(hooks::create),
        )
        .route(
            "/realms/{realm_id}/buyer-api/hooks/{hook_id}",
            axum::routing::patch(hooks::update).delete(hooks::delete),
        )
        .route(
            "/realms/{realm_id}/buyer-api/hooks/{hook_id}/rotate-secret",
            post(hooks::rotate_secret),
        )
        .route(
            "/realms/{realm_id}/buyer-api/hooks/{hook_id}/deliveries",
            get(hooks::deliveries),
        )
        .route(
            "/realms/{realm_id}/buyer-api/actions",
            get(actions::list).post(actions::create),
        )
        .route(
            "/realms/{realm_id}/buyer-api/actions/runtime",
            get(actions::runtime_status),
        )
        .route(
            "/realms/{realm_id}/buyer-api/actions/{action_id}",
            axum::routing::patch(actions::update).delete(actions::delete),
        )
        .route(
            "/realms/{realm_id}/buyer-api/actions/{action_id}/versions",
            get(actions::versions).post(actions::create_version),
        )
        .route(
            "/realms/{realm_id}/buyer-api/actions/{action_id}/versions/{version_id}/{step}",
            post(actions::transition),
        )
        .route(
            "/realms/{realm_id}/buyer-api/hooks/{hook_id}/queue",
            get(hooks::queue),
        )
        .route(
            "/realms/{realm_id}/buyer-api/hooks/{hook_id}/queue/{delivery_id}/retry",
            post(hooks::retry),
        )
        .route(
            "/realms/{realm_id}/buyer-api/streams",
            get(streams::list).post(streams::create),
        )
        .route(
            "/realms/{realm_id}/buyer-api/streams/{stream_id}",
            axum::routing::patch(streams::update).delete(streams::delete),
        )
        .route(
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/rotate-secret",
            post(streams::rotate_secret),
        )
        .route(
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/test",
            post(streams::send_test),
        )
        .route(
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/deliveries",
            get(streams::deliveries),
        )
        .route(
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/queue",
            get(streams::queue),
        )
        .route(
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/queue/{delivery_id}/retry",
            post(streams::retry),
        )
        .route(
            "/realms/{realm_id}/buyer-api/application-scopes",
            get(buyer::application_scope_catalog),
        )
        .route(
            "/realms/{realm_id}/buyer-api/applications/{application_id}/scopes",
            axum::routing::put(buyer::set_application_scopes),
        )
        .route(
            "/realms/{realm_id}/buyer-api/applications/{application_id}/lifecycle",
            post(buyer::application_lifecycle),
        )
        .route(
            "/realms/{realm_id}/buyer-api/applications/{application_id}/rotate-secret",
            post(buyer::rotate_application_secret),
        )
        .route(
            "/realms/{realm_id}/buyer-api/themes",
            get(themes::list).post(themes::install),
        )
        .route(
            "/realms/{realm_id}/buyer-api/themes/{theme_id}",
            axum::routing::delete(themes::remove),
        )
        .route(
            "/realms/{realm_id}/buyer-api/themes/{theme_id}/package",
            get(themes::export),
        )
        .route(
            "/realms/{realm_id}/buyer-api/login-theme",
            axum::routing::put(themes::select),
        )
        .route(
            "/realms/{realm_id}/buyer-api/applications/{application_id}/rotated-secret",
            axum::routing::delete(buyer::invalidate_rotated_application_secret),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/transfer",
            post(console_admin::transfer_membership),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/membership",
            axum::routing::delete(console_admin::remove_membership),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/memberships",
            post(console_admin::add_membership),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/memberships/{target_org_id}",
            axum::routing::delete(console_admin::remove_target_membership),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/lifecycle",
            post(console_admin::organization_lifecycle),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/organizations",
            get(console_admin::organizations),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users",
            get(console_admin::users).post(console_admin::create_user),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/invitations",
            post(console_admin::invite_user),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}",
            get(console_admin::user)
                .patch(console_admin::update_user)
                .delete(console_admin::delete_user),
        )
        .route(
            "/realms/{realm_id}/admin-api/permissions",
            get(console_admin::permissions_catalog),
        )
        .route(
            "/realms/{realm_id}/admin-api/roles",
            get(console_admin::all_roles).post(console_admin::create_role),
        )
        .route(
            "/realms/{realm_id}/admin-api/roles/{role_id}",
            get(console_admin::role_detail)
                .patch(console_admin::update_role)
                .delete(console_admin::delete_role),
        )
        .route(
            "/realms/{realm_id}/admin-api/roles/{role_id}/permissions",
            axum::routing::put(console_admin::update_role_permissions)
                .post(console_admin::add_role_permission),
        )
        .route(
            "/realms/{realm_id}/admin-api/roles/{role_id}/permissions/{permission}",
            axum::routing::delete(console_admin::remove_role_permission),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/metadata",
            axum::routing::put(console_admin::set_metadata),
        )
        .route(
            "/realms/{realm_id}/admin-api/app-permissions",
            get(console_admin::app_permissions).post(console_admin::create_app_permission),
        )
        .route(
            "/realms/{realm_id}/admin-api/app-permissions/{permission_id}",
            axum::routing::patch(console_admin::update_app_permission)
                .delete(console_admin::delete_app_permission),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/email-verified",
            axum::routing::put(console_admin::set_email_verified),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/enabled",
            axum::routing::put(console_admin::set_enabled),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/required-actions",
            post(console_admin::require_action),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/verification",
            post(console_admin::resend_verification),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/sessions",
            axum::routing::delete(console_admin::end_sessions),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/impersonate",
            post(impersonation::start),
        )
        .route(
            "/realms/{realm_id}/admin-api/orgs/{org_id}/roles",
            get(console_admin::roles),
        )
        .route(
            "/realms/{realm_id}/admin-api/role-assignments",
            post(console_admin::grant),
        )
        .route(
            "/realms/{realm_id}/admin-api/role-assignments/{id}",
            axum::routing::delete(console_admin::revoke),
        )
        .route_layer(middleware::from_fn(console::api_headers));
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/webhooks/paddle", post(paddle::webhook))
        .route("/v1/public/onboarding", post(onboarding::signup))
        .route("/v1/public/onboarding/resend", post(onboarding::resend))
        .route("/swagger", get(swagger_ui))
        .merge(
            utoipa_swagger_ui::SwaggerUi::new("/swagger-ui")
                .external_url_unchecked("/openapi.json", openapi::document()),
        )
        .route("/v1/login", post(login))
        .route("/v1/login/negotiate", post(federation_kerberos::login))
        .route("/v1/me", get(me))
        .route("/v1/logout", post(logout))
        .route("/v1/sessions", get(sessions::list))
        .route("/v1/sessions/{id}", axum::routing::delete(sessions::revoke))
        .route("/v1/sessions/revoke-all", post(sessions::logout_all))
        .route(
            "/v1/delegated/role-assignments",
            post(authz::delegated_assign),
        )
        .route("/browser/logout", post(sessions::browser_logout))
        .route("/browser/session/refresh", post(session_refresh::refresh))
        .route(
            "/realms/{realm_id}/broker/{alias}/login",
            get(federation_oidc::start),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/saml/login",
            get(federation_saml::start),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/saml/metadata",
            get(federation_saml::metadata),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/saml/acs",
            post(federation_saml::acs),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/saml/logout",
            post(federation_saml_slo::logout_start),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/saml/slo",
            get(federation_saml_slo::slo_redirect).post(federation_saml_slo::slo_post),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/endpoint",
            get(federation_oidc::callback),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/logout",
            post(federation_oidc::logout_start),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/logout/callback",
            get(federation_oidc::logout_callback),
        )
        .route(
            "/realms/{realm_id}/broker/{alias}/backchannel-logout",
            post(federation_oidc::backchannel_logout),
        )
        .route("/browser/step-up", get(browser::step_up))
        .route(
            "/realms/{realm_id}/broker/{alias}/kerberos",
            get(federation_kerberos::browser),
        )
        .route("/realms/{realm_id}/console/{kind}", get(console::page))
        .route("/console/console.js", get(console::script))
        .route("/console/console.css", get(console::stylesheet))
        .route(
            "/v1/passkeys/register/start",
            post(webauthn::registration_start),
        )
        .route(
            "/v1/passkeys/register/finish",
            post(webauthn::registration_finish),
        )
        .route(
            "/v1/passkeys/login/start",
            post(webauthn::authentication_start),
        )
        .route(
            "/v1/passkeys/login/finish",
            post(webauthn::authentication_finish),
        )
        .route(
            "/browser/passkeys/login/finish",
            post(webauthn::browser_login_finish),
        )
        .route("/browser/passkeys", get(browser::passkey_manage))
        .route("/browser/login.css", get(browser::login_stylesheet))
        .route("/browser/passkey.js", get(browser::passkey_script))
        .route("/v1/mfa/totp/setup", post(mfa::totp_setup))
        .route("/v1/mfa/totp/confirm", post(mfa::totp_confirm))
        .route("/v1/mfa/totp/verify-login", post(mfa::login_mfa))
        .route("/v1/mfa/email/send", post(email_mfa::api_send))
        .route("/browser/mfa/email", post(email_mfa::browser_send))
        .route("/browser/mfa", get(mfa::mfa_page).post(mfa::browser_mfa))
        .route(
            "/browser/signup",
            get(browser::signup_page).post(browser::signup_post),
        )
        .route(
            "/browser/passwordless",
            get(passwordless::start_page).post(passwordless::start),
        )
        .route(
            "/browser/passwordless/code",
            get(passwordless::code_page).post(passwordless::verify_code),
        )
        .route(
            "/browser/passwordless/link",
            get(passwordless::link_page).post(passwordless::verify_link),
        )
        .route(
            "/browser/login",
            get(browser::login_page).post(browser::login_post),
        )
        .route("/browser/buyer-login", post(browser::buyer_login_post))
        .route("/browser/login-config", get(browser::login_config))
        .route("/browser/theme-context", get(browser::theme_context))
        .route(
            "/browser/login-assets/{asset_id}",
            get(buyer::serve_realm_logo),
        )
        .route(
            "/browser/theme-assets/{theme_id}/{kind}",
            get(themes::asset),
        )
        .route(
            "/browser/consent",
            get(browser::consent_page).post(browser::consent_post),
        )
        .route("/realms/{realm_id}/ciba", get(ciba::inbox))
        .route(
            "/realms/{realm_id}/protocol/openid-connect/ext/ciba/auth",
            post(ciba::start),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/logout",
            get(rp_logout::page).post(rp_logout::decision),
        )
        .route("/browser/denied", get(browser::denied))
        .route(
            "/realms/{realm_id}/device",
            get(device::page).post(device::decision),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/auth/device",
            post(device::start),
        )
        .route(
            "/browser/required-actions",
            get(flows::actions_page).post(flows::actions_post),
        )
        .route(
            "/browser/reset-password",
            get(recovery::reset_page).post(recovery::reset_request),
        )
        .route(
            "/browser/reset-password/confirm",
            get(recovery::reset_confirm_page).post(recovery::reset_confirm),
        )
        .route(
            "/browser/verify-email",
            get(recovery::verify_page).post(recovery::verify_confirm),
        )
        .route(
            "/browser/first-broker-login",
            get(first_broker_login::page_get).post(first_broker_login::page_post),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/auth",
            get(oauth::authorize),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/token",
            post(oauth::token),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/ext/par/request",
            post(oauth::pushed_authorization),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/revoke",
            post(oauth::revoke),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/token/introspect",
            post(oauth::introspect),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/register",
            post(dcr::register),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/register/{client_id}",
            get(dcr::read_client)
                .put(dcr::update_client)
                .delete(dcr::delete_client),
        )
        .route(
            "/realms/{realm_id}/.well-known/openid-configuration",
            get(oidc::discovery),
        )
        .route(
            "/realms/{realm_id}/.well-known/openid-credential-issuer",
            get(oid4vci::issuer_metadata),
        )
        .route(
            "/.well-known/openid-credential-issuer/realms/{realm_id}",
            get(oid4vci::issuer_metadata),
        )
        .route(
            "/realms/{realm_id}/protocol/docker-v2/auth",
            get(docker_registry::token_endpoint),
        )
        .route(
            "/realms/{realm_id}/protocol/oid4vc/nonce",
            post(oid4vci::nonce_endpoint),
        )
        .route(
            "/realms/{realm_id}/protocol/oid4vc/credential",
            post(oid4vci::credential),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/certs",
            get(oidc::jwks),
        )
        .route(
            "/realms/{realm_id}/protocol/openid-connect/userinfo",
            get(oidc::userinfo).post(oidc::userinfo),
        )
        .merge(protected)
        .merge(console_api)
        .merge(account_rest::router())
        .merge(kc_admin::router())
        .layer(middleware::from_fn(oauth::protocol_response))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit::layer,
        ))
        .layer(middleware::from_fn(operations::observe))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            hostname::layer,
        ))
        .with_state(state.clone());
    federation_saml::log_xmlsec1_runtime();
    saml_keys::log_config();
    recovery::log_config();
    federation_kerberos::log_config();
    rate_limit::log_config(&state.rate_limit);
    let addr: std::net::SocketAddr = std::env::var("LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .expect("LISTEN_ADDR must be host:port");
    // Exposure is the reverse proxy's job; the API itself only listens on loopback.
    assert!(
        addr.ip().is_loopback(),
        "LISTEN_ADDR must be a loopback address"
    );
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("loopback bind failed");
    // The peer address lets `hostname` trust proxy headers from configured proxies only.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .expect("server failed");
}
