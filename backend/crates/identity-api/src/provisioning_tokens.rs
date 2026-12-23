//! Tenant-scoped provisioning tokens for `/v1/*` and SCIM routes.
//!
//! Reduces reliance on the single global bootstrap operator bearer (`ADMIN_API_TOKEN`) by allowing
//! platform operators and tenant workspace owners to mint short-lived, scope-limited, per-tenant
//! API tokens (`ist_prov_<64hex>`).
//!
//! Security invariants:
//! - Deny by default: tenant tokens are rejected (`403 Forbidden`) on platform-only routes
//!   (`/v1/tenants`, `/v1/ops/metrics`, `/v1/ops/retention`, `/v1/ops/audit/keys*`) and on any
//!   unclassified route that does not bind the target tenant or realm in the URL path.
//! - Cross-tenant isolation: tenant tokens can only access resources belonging to their bound
//!   `tenant_id` (verified directly for `/v1/tenants/{tenant_id}/...` and via `realms.tenant_id`
//!   for `/v1/realms/{realm_id}/...` and `/realms/{realm_id}/scim/v2/...`).
//! - Raw tokens are returned once at creation and stored exclusively as SHA-256 digests.
//! - Setting `OPERATOR_TOKEN_TENANT_ROUTES_DISABLED=true` prevents the global bootstrap token from
//!   calling tenant-scoped provisioning routes directly.

use crate::*;
use axum::http::Method;
use chrono::{Duration, Utc};
use identity_entity::tenant_provisioning_tokens;
use rand::RngCore;
use sea_orm::QueryOrder;
use serde::{Deserialize, Serialize};
use serde_json::json;

pub(crate) const TOKEN_PREFIX: &str = "ist_prov_";
const MIN_TTL_SECONDS: i64 = 60;
const MAX_TTL_SECONDS: i64 = 365 * 24 * 3600;
const MAX_SCOPES: usize = 16;

pub(crate) const ALLOWED_SCOPES: &[&str] = &[
    "*",
    "realms:write",
    "clients:write",
    "providers:write",
    "policies:write",
    "users:write",
    "roles:write",
    "organizations:write",
    "scim:write",
    "audit:read",
    "workflows:write",
    "dcr:write",
    "oid4vci:write",
    "docker:write",
    "spiffe:write",
    "kubernetes:write",
    "provisioning_tokens:manage",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CallerAuth {
    PlatformOperator,
    TenantToken {
        token_id: Uuid,
        tenant_id: Uuid,
        scopes: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RoutePolicy {
    /// Platform-wide routes: operator token only, never accessible to tenant tokens.
    PlatformOnly,
    /// Tenant provisioning token management: accessible to operator token (even when
    /// `OPERATOR_TOKEN_TENANT_ROUTES_DISABLED=true`) and to same-tenant tokens with
    /// `provisioning_tokens:manage` or `*`.
    TenantTokenAdmin { tenant_id: Uuid },
    /// Tenant-scoped `/v1/tenants/{tenant_id}/...` or `/v1/ops/audit/tenants/{tenant_id}/...`.
    TenantScoped {
        tenant_id: Uuid,
        required_scope: &'static str,
    },
    /// Realm-scoped `/v1/realms/{realm_id}/...` or `/realms/{realm_id}/scim/v2/...`.
    RealmScoped {
        realm_id: Uuid,
        required_scope: &'static str,
    },
    /// Routes whose tenant target is not in the URL path (body-scoped legacy `/v1/*` routes).
    /// Denied to tenant tokens by default.
    OperatorLegacy,
}

pub(crate) fn operator_tenant_routes_disabled_from_env() -> bool {
    env::var("OPERATOR_TOKEN_TENANT_ROUTES_DISABLED")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

pub(crate) fn classify_route(path: &str) -> RoutePolicy {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segs.as_slice() {
        // Platform-wide routes
        ["v1", "tenants"] => RoutePolicy::PlatformOnly,
        ["v1", "ops", "metrics"]
        | ["v1", "ops", "retention"]
        | ["v1", "ops", "audit", "keys"]
        | ["v1", "ops", "audit", "keys", "rotate"] => RoutePolicy::PlatformOnly,

        // Tenant provisioning token management
        ["v1", "tenants", tid, "provisioning-tokens"]
        | ["v1", "tenants", tid, "provisioning-tokens", _] => match Uuid::parse_str(tid) {
            Ok(tenant_id) => RoutePolicy::TenantTokenAdmin { tenant_id },
            Err(_) => RoutePolicy::OperatorLegacy,
        },

        // Tenant audit verification / checkpoints / export
        ["v1", "ops", "audit", "tenants", tid, ..] => match Uuid::parse_str(tid) {
            Ok(tenant_id) => RoutePolicy::TenantScoped {
                tenant_id,
                required_scope: "audit:read",
            },
            Err(_) => RoutePolicy::OperatorLegacy,
        },

        // Tenant user operations
        ["v1", "tenants", tid, "users", ..] => match Uuid::parse_str(tid) {
            Ok(tenant_id) => RoutePolicy::TenantScoped {
                tenant_id,
                required_scope: "users:write",
            },
            Err(_) => RoutePolicy::OperatorLegacy,
        },

        // SCIM 2.0 per-realm routes
        ["realms", rid, "scim", "v2", ..] => match Uuid::parse_str(rid) {
            Ok(realm_id) => RoutePolicy::RealmScoped {
                realm_id,
                required_scope: "scim:write",
            },
            Err(_) => RoutePolicy::OperatorLegacy,
        },

        // Realm-scoped `/v1/realms/{realm_id}/...` routes
        ["v1", "realms", rid, resource, ..] => {
            let Ok(realm_id) = Uuid::parse_str(rid) else {
                return RoutePolicy::OperatorLegacy;
            };
            let required_scope = match *resource {
                "clients"
                | "client-scopes"
                | "client-types"
                | "exchange-permissions"
                | "external-exchange-permissions"
                | "saml-idp" => "clients:write",
                "identity-providers" => "providers:write",
                "authentication-policy" | "client-policies" => "policies:write",
                "dcr" => "dcr:write",
                "workflows" => "workflows:write",
                "oid4vci" => "oid4vci:write",
                "docker-registries" => "docker:write",
                "spiffe-trust-domains" => "spiffe:write",
                "kubernetes-clusters" => "kubernetes:write",
                "export" | "import" | "signing-keys" => "realms:write",
                _ => return RoutePolicy::OperatorLegacy,
            };
            RoutePolicy::RealmScoped {
                realm_id,
                required_scope,
            }
        }

        _ => RoutePolicy::OperatorLegacy,
    }
}

pub(crate) fn has_scope(scopes: &[String], required: &str) -> bool {
    scopes.iter().any(|s| s == "*" || s == required)
}

pub(crate) fn validate_scopes(scopes: &[String]) -> Result<Vec<String>, ApiError> {
    if scopes.is_empty() || scopes.len() > MAX_SCOPES {
        return Err(invalid("scopes must contain between 1 and 16 entries"));
    }
    let mut normalized = Vec::with_capacity(scopes.len());
    let mut seen = HashSet::with_capacity(scopes.len());
    for raw in scopes {
        let s = raw.trim();
        if !ALLOWED_SCOPES.contains(&s) {
            return Err(invalid("unsupported provisioning token scope"));
        }
        if !seen.insert(s.to_owned()) {
            return Err(invalid("duplicate provisioning token scope"));
        }
        normalized.push(s.to_owned());
    }
    Ok(normalized)
}

pub(crate) fn generate_token() -> (String, String, [u8; 32]) {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let hex_secret = hex::encode(bytes);
    let plaintext = format!("{TOKEN_PREFIX}{hex_secret}");
    let prefix = plaintext[..17].to_owned(); // "ist_prov_" + 8 hex chars
    let hash: [u8; 32] = Sha256::digest(plaintext.as_bytes()).into();
    (plaintext, prefix, hash)
}

/// Evaluates whether an already-identified caller is authorized for `policy`.
/// `resolved_realm_tenant` is `Some(tenant_id)` when `policy` is `RoutePolicy::RealmScoped`.
pub(crate) fn check_policy(
    caller: &CallerAuth,
    policy: &RoutePolicy,
    resolved_realm_tenant: Option<Uuid>,
    operator_tenant_routes_disabled: bool,
) -> Result<(), StatusCode> {
    match caller {
        CallerAuth::PlatformOperator => {
            if operator_tenant_routes_disabled {
                match policy {
                    RoutePolicy::PlatformOnly | RoutePolicy::TenantTokenAdmin { .. } => Ok(()),
                    RoutePolicy::TenantScoped { .. }
                    | RoutePolicy::RealmScoped { .. }
                    | RoutePolicy::OperatorLegacy => Err(StatusCode::FORBIDDEN),
                }
            } else {
                Ok(())
            }
        }
        CallerAuth::TenantToken {
            tenant_id: caller_tenant,
            scopes,
            ..
        } => match policy {
            RoutePolicy::PlatformOnly | RoutePolicy::OperatorLegacy => Err(StatusCode::FORBIDDEN),
            RoutePolicy::TenantTokenAdmin { tenant_id } => {
                if tenant_id != caller_tenant || !has_scope(scopes, "provisioning_tokens:manage") {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(())
            }
            RoutePolicy::TenantScoped {
                tenant_id,
                required_scope,
            } => {
                if tenant_id != caller_tenant || !has_scope(scopes, required_scope) {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(())
            }
            RoutePolicy::RealmScoped { required_scope, .. } => {
                let Some(realm_tenant) = resolved_realm_tenant else {
                    return Err(StatusCode::NOT_FOUND);
                };
                if realm_tenant != *caller_tenant || !has_scope(scopes, required_scope) {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(())
            }
        },
    }
}

/// Authenticates and authorizes a `/v1/*` or SCIM request in `guard`.
pub(crate) async fn authorize_request(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
) -> Result<CallerAuth, StatusCode> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let caller = if bool::from(hash.ct_eq(&state.admin_token_hash)) {
        CallerAuth::PlatformOperator
    } else if token.starts_with(TOKEN_PREFIX) && token.len() == TOKEN_PREFIX.len() + 64 {
        let record = tenant_provisioning_tokens::Entity::find()
            .filter(
                tenant_provisioning_tokens::COLUMN
                    .token_hash
                    .eq(hash.to_vec()),
            )
            .filter(tenant_provisioning_tokens::COLUMN.revoked_at.is_null())
            .one(&state.pool)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if record.expires_at <= Utc::now().fixed_offset() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        CallerAuth::TenantToken {
            token_id: record.id,
            tenant_id: record.tenant_id,
            scopes: record.scopes,
        }
    } else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    let policy = classify_route(path);
    let resolved_realm_tenant = match (&caller, &policy) {
        (CallerAuth::TenantToken { .. }, RoutePolicy::RealmScoped { realm_id, .. }) => {
            realms::Entity::find_by_id(*realm_id)
                .one(&state.pool)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .map(|r| r.tenant_id)
        }
        _ => None,
    };

    check_policy(
        &caller,
        &policy,
        resolved_realm_tenant,
        state.operator_token_tenant_routes_disabled,
    )?;

    if let CallerAuth::TenantToken { token_id, .. } = &caller {
        let _ = tenant_provisioning_tokens::Entity::update_many()
            .col_expr(
                tenant_provisioning_tokens::Column::LastUsedAt,
                Expr::value(Utc::now().fixed_offset()),
            )
            .filter(tenant_provisioning_tokens::COLUMN.id.eq(*token_id))
            .exec(&state.pool)
            .await;
    }

    Ok(caller)
}

#[derive(Deserialize)]
pub(crate) struct CreateProvisioningTokenRequest {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_in_seconds: Option<i64>,
}

#[derive(Serialize)]
pub(crate) struct CreatedProvisioningToken {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub token: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: String,
    pub created_at: String,
}

#[derive(Serialize)]
pub(crate) struct ProvisioningTokenSummary {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub created_by_user_id: Option<Uuid>,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_at: String,
}

async fn create_token_inner(
    s: &AppState,
    tenant_id: Uuid,
    created_by_user_id: Option<Uuid>,
    req: CreateProvisioningTokenRequest,
) -> Result<(StatusCode, Json<CreatedProvisioningToken>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(invalid("invalid provisioning token name"));
    }
    let scopes = validate_scopes(&req.scopes)?;
    let ttl = req.expires_in_seconds.unwrap_or(30 * 24 * 3600);
    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl) {
        return Err(invalid("expires_in_seconds out of allowed range"));
    }
    let now = Utc::now();
    let expires_at = now + Duration::seconds(ttl);
    let id = Uuid::new_v4();
    let (plaintext, prefix, hash) = generate_token();

    tenant_provisioning_tokens::Entity::insert(tenant_provisioning_tokens::ActiveModel {
        id: Set(id),
        tenant_id: Set(tenant_id),
        name: Set(name.to_owned()),
        token_prefix: Set(prefix.clone()),
        token_hash: Set(hash.to_vec()),
        scopes: Set(scopes.clone()),
        created_by_user_id: Set(created_by_user_id),
        expires_at: Set(expires_at.fixed_offset()),
        revoked_at: Set(None),
        last_used_at: Set(None),
        created_at: Set(now.fixed_offset()),
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;

    let (actor_kind, actor_id) = match created_by_user_id {
        Some(uid) => ("user", Some(uid)),
        None => ("operator", None),
    };
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant_id),
        actor_kind: Set(actor_kind.to_owned()),
        actor_id: Set(actor_id),
        action: Set("provisioning_token.created".to_owned()),
        resource_id: Set(Some(id)),
        details: Set(json!({
            "token_prefix": prefix,
            "scopes": scopes,
            "expires_at": expires_at.to_rfc3339(),
        })),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;

    Ok((
        StatusCode::CREATED,
        Json(CreatedProvisioningToken {
            id,
            tenant_id,
            name: name.to_owned(),
            token: plaintext,
            token_prefix: prefix,
            scopes,
            expires_at: expires_at.to_rfc3339(),
            created_at: now.to_rfc3339(),
        }),
    ))
}

async fn list_tokens_inner(
    s: &AppState,
    tenant_id: Uuid,
) -> Result<Json<Vec<ProvisioningTokenSummary>>, ApiError> {
    let rows = tenant_provisioning_tokens::Entity::find()
        .filter(tenant_provisioning_tokens::COLUMN.tenant_id.eq(tenant_id))
        .order_by_desc(tenant_provisioning_tokens::Column::CreatedAt)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| ProvisioningTokenSummary {
                id: r.id,
                tenant_id: r.tenant_id,
                name: r.name,
                token_prefix: r.token_prefix,
                scopes: r.scopes,
                created_by_user_id: r.created_by_user_id,
                expires_at: r.expires_at.to_rfc3339(),
                revoked_at: r.revoked_at.map(|t| t.to_rfc3339()),
                last_used_at: r.last_used_at.map(|t| t.to_rfc3339()),
                created_at: r.created_at.to_rfc3339(),
            })
            .collect(),
    ))
}

async fn revoke_token_inner(
    s: &AppState,
    tenant_id: Uuid,
    token_id: Uuid,
    actor_user_id: Option<Uuid>,
) -> Result<StatusCode, ApiError> {
    let now = Utc::now().fixed_offset();
    let updated = tenant_provisioning_tokens::Entity::update_many()
        .col_expr(
            tenant_provisioning_tokens::Column::RevokedAt,
            Expr::value(now),
        )
        .filter(tenant_provisioning_tokens::COLUMN.id.eq(token_id))
        .filter(tenant_provisioning_tokens::COLUMN.tenant_id.eq(tenant_id))
        .filter(tenant_provisioning_tokens::COLUMN.revoked_at.is_null())
        .exec(&s.pool)
        .await
        .map_err(db_error)?;
    if updated.rows_affected == 0 {
        return Err((StatusCode::NOT_FOUND, "provisioning token not found".into()));
    }
    let (actor_kind, actor_id) = match actor_user_id {
        Some(uid) => ("user", Some(uid)),
        None => ("operator", None),
    };
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant_id),
        actor_kind: Set(actor_kind.to_owned()),
        actor_id: Set(actor_id),
        action: Set("provisioning_token.revoked".to_owned()),
        resource_id: Set(Some(token_id)),
        details: Set(json!({})),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Operator / Tenant-Token `/v1/tenants/{tenant_id}/provisioning-tokens` handlers ---

pub(crate) async fn v1_create(
    Path(tenant_id): Path<Uuid>,
    State(s): State<Shared>,
    Json(req): Json<CreateProvisioningTokenRequest>,
) -> Result<(StatusCode, Json<CreatedProvisioningToken>), ApiError> {
    create_token_inner(&s, tenant_id, None, req).await
}

pub(crate) async fn v1_list(
    Path(tenant_id): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Vec<ProvisioningTokenSummary>>, ApiError> {
    list_tokens_inner(&s, tenant_id).await
}

pub(crate) async fn v1_revoke(
    Path((tenant_id, token_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<StatusCode, ApiError> {
    revoke_token_inner(&s, tenant_id, token_id, None).await
}

// --- Self-service Buyer API `/realms/{realm_id}/buyer-api/provisioning-tokens` handlers ---

pub(crate) async fn buyer_create(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<CreateProvisioningTokenRequest>,
) -> Result<(StatusCode, Json<CreatedProvisioningToken>), ApiError> {
    let c = buyer::owner(
        &s,
        &headers,
        &Method::POST,
        realm_id,
        "admin:applications:manage",
    )
    .await?;
    create_token_inner(&s, c.tenant, Some(c.user), req).await
}

pub(crate) async fn buyer_list(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProvisioningTokenSummary>>, ApiError> {
    let c = buyer::owner(
        &s,
        &headers,
        &Method::GET,
        realm_id,
        "admin:applications:manage",
    )
    .await?;
    list_tokens_inner(&s, c.tenant).await
}

pub(crate) async fn buyer_revoke(
    Path((realm_id, token_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(
        &s,
        &headers,
        &Method::DELETE,
        realm_id,
        "admin:applications:manage",
    )
    .await?;
    revoke_token_inner(&s, c.tenant, token_id, Some(c.user)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_classification_enforces_deny_by_default() {
        let tid = Uuid::new_v4();
        let rid = Uuid::new_v4();

        assert_eq!(classify_route("/v1/tenants"), RoutePolicy::PlatformOnly);
        assert_eq!(classify_route("/v1/ops/metrics"), RoutePolicy::PlatformOnly);
        assert_eq!(
            classify_route("/v1/ops/audit/keys/rotate"),
            RoutePolicy::PlatformOnly
        );
        assert_eq!(
            classify_route(&format!("/v1/tenants/{tid}/provisioning-tokens")),
            RoutePolicy::TenantTokenAdmin { tenant_id: tid }
        );
        assert_eq!(
            classify_route(&format!("/v1/realms/{rid}/clients/abc")),
            RoutePolicy::RealmScoped {
                realm_id: rid,
                required_scope: "clients:write"
            }
        );
        assert_eq!(
            classify_route(&format!("/realms/{rid}/scim/v2/Users")),
            RoutePolicy::RealmScoped {
                realm_id: rid,
                required_scope: "scim:write"
            }
        );
        assert_eq!(
            classify_route(&format!("/v1/ops/audit/tenants/{tid}/verify")),
            RoutePolicy::TenantScoped {
                tenant_id: tid,
                required_scope: "audit:read"
            }
        );
        // Body-scoped legacy routes must not be open to tenant tokens.
        assert_eq!(classify_route("/v1/clients"), RoutePolicy::OperatorLegacy);
        assert_eq!(classify_route("/v1/users"), RoutePolicy::OperatorLegacy);
        assert_eq!(
            classify_route(&format!("/v1/realms/{rid}/unknown-feature")),
            RoutePolicy::OperatorLegacy
        );
    }

    #[test]
    fn tenant_token_cannot_escape_tenant_or_scope_or_hit_platform_routes() {
        let t1 = Uuid::new_v4();
        let t2 = Uuid::new_v4();
        let r1 = Uuid::new_v4();
        let wildcard = CallerAuth::TenantToken {
            token_id: Uuid::new_v4(),
            tenant_id: t1,
            scopes: vec!["*".into()],
        };
        let scoped = CallerAuth::TenantToken {
            token_id: Uuid::new_v4(),
            tenant_id: t1,
            scopes: vec!["clients:write".into()],
        };

        // Even wildcard tenant token is rejected on platform-only and legacy routes.
        assert_eq!(
            check_policy(&wildcard, &RoutePolicy::PlatformOnly, None, false),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            check_policy(&wildcard, &RoutePolicy::OperatorLegacy, None, false),
            Err(StatusCode::FORBIDDEN)
        );

        // Same-tenant realm with matching scope succeeds.
        let clients_policy = RoutePolicy::RealmScoped {
            realm_id: r1,
            required_scope: "clients:write",
        };
        assert_eq!(
            check_policy(&scoped, &clients_policy, Some(t1), false),
            Ok(())
        );

        // Cross-tenant realm is rejected even with wildcard scope.
        assert_eq!(
            check_policy(&wildcard, &clients_policy, Some(t2), false),
            Err(StatusCode::FORBIDDEN)
        );

        // Missing scope on same tenant is rejected.
        let scim_policy = RoutePolicy::RealmScoped {
            realm_id: r1,
            required_scope: "scim:write",
        };
        assert_eq!(
            check_policy(&scoped, &scim_policy, Some(t1), false),
            Err(StatusCode::FORBIDDEN)
        );

        // Non-existent realm returns 404.
        assert_eq!(
            check_policy(&wildcard, &clients_policy, None, false),
            Err(StatusCode::NOT_FOUND)
        );
    }

    #[test]
    fn operator_restriction_flag_blocks_tenant_routes_but_allows_platform_and_token_minting() {
        let tid = Uuid::new_v4();
        let rid = Uuid::new_v4();
        let op = CallerAuth::PlatformOperator;

        assert_eq!(
            check_policy(&op, &RoutePolicy::PlatformOnly, None, true),
            Ok(())
        );
        assert_eq!(
            check_policy(
                &op,
                &RoutePolicy::TenantTokenAdmin { tenant_id: tid },
                None,
                true
            ),
            Ok(())
        );
        assert_eq!(
            check_policy(
                &op,
                &RoutePolicy::RealmScoped {
                    realm_id: rid,
                    required_scope: "clients:write"
                },
                Some(tid),
                true
            ),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            check_policy(&op, &RoutePolicy::OperatorLegacy, None, true),
            Err(StatusCode::FORBIDDEN)
        );
    }

    #[test]
    fn scope_validation_and_token_generation_enforce_bounds() {
        assert!(validate_scopes(&[]).is_err());
        assert!(validate_scopes(&["unknown:scope".into()]).is_err());
        assert!(validate_scopes(&["clients:write".into(), "clients:write".into()]).is_err());
        assert_eq!(
            validate_scopes(&[" clients:write ".into(), "scim:write".into()]).unwrap(),
            vec!["clients:write", "scim:write"]
        );

        let (tok, prefix, hash) = generate_token();
        assert!(tok.starts_with(TOKEN_PREFIX));
        assert_eq!(tok.len(), TOKEN_PREFIX.len() + 64);
        assert_eq!(prefix, &tok[..17]);
        assert_eq!(hash, <[u8; 32]>::from(Sha256::digest(tok.as_bytes())));
    }
}
