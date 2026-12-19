//! Keycloak-compatible Admin REST API (`/admin/realms/{realm_id}/...`) (`KC-ADMIN-API`).
//!
//! Covers realms, users (CRUD, reset-password, sessions, logout), groups, roles, clients,
//! identity provider instances, and redacted realm events. Every endpoint enforces strict
//! tenant + realm isolation and permission checks (no global-admin shortcut for user callers),
//! supports both OAuth user bearer tokens and browser sessions (with CSRF Origin check), plus
//! operator bearer automation, and audits every mutation without logging credentials or secrets.
use crate::db::{self, DbTx, RowExt};
use crate::*;
use axum::{
    extract::{Path, Query},
    http::{HeaderValue, Method, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use identity_entity::{groups, oauth_clients, role_assignments};
use sea_orm::{ConnectionTrait, QueryOrder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub(crate) struct AdminCaller {
    pub tenant_id: Uuid,
    pub realm_id: Uuid,
    pub actor_user_id: Option<Uuid>,
}

impl AdminCaller {
    async fn audit<C: ConnectionTrait>(
        &self,
        db: &C,
        action: &str,
        resource_id: Uuid,
        details: Value,
    ) -> Result<(), ApiError> {
        let (kind, actor) = match self.actor_user_id {
            Some(uid) => ("user", Some(uid)),
            None => ("operator", None),
        };
        audit_events::Entity::insert(audit_events::ActiveModel {
            tenant_id: Set(self.tenant_id),
            actor_kind: Set(kind.to_owned()),
            actor_id: Set(actor),
            action: Set(action.to_owned()),
            resource_id: Set(Some(resource_id)),
            details: Set(details),
            ..Default::default()
        })
        .exec_without_returning(db)
        .await
        .map_err(db_error)?;
        Ok(())
    }
}

pub(crate) async fn authorize(
    s: &AppState,
    headers: &HeaderMap,
    method: &Method,
    realm_id: Uuid,
    permission: &str,
) -> Result<AdminCaller, ApiError> {
    let caller = admin_caller(s, headers, method, realm_id).await?;
    authorize_on(&s.pool, &caller, permission).await?;
    Ok(caller)
}

async fn authorize_on<C: ConnectionTrait>(
    db: &C,
    caller: &AdminCaller,
    permission: &str,
) -> Result<(), ApiError> {
    if let Some(user) = caller.actor_user_id {
        check_user_permission(db, caller.tenant_id, caller.realm_id, user, permission).await?;
    }
    Ok(())
}

/// Resolves who is calling. The operator token acts without a user. A user's OAuth access token
/// is accepted only when it carries [`ADMIN_SCOPE`] and is not sender-constrained (this API does
/// not verify DPoP proofs), and, like a browser session, never changes anything while the
/// session is an impersonation. Permission checks are left to the caller.
async fn admin_caller(
    s: &AppState,
    headers: &HeaderMap,
    method: &Method,
    realm_id: Uuid,
) -> Result<AdminCaller, ApiError> {
    let tenant_id = realms::Entity::find_by_id(realm_id)
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .map(|r| r.tenant_id)
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    let unauthorized = || (StatusCode::UNAUTHORIZED, "unauthorized".to_string());
    let Some(auth_hdr) = headers.get(AUTHORIZATION) else {
        // Browser session + CSRF Origin (Admin Console v2); impersonation is refused there.
        let caller = console::caller(s, headers, method, realm_id).await?;
        if caller.tenant != tenant_id {
            return Err((StatusCode::FORBIDDEN, "forbidden".into()));
        }
        return Ok(AdminCaller {
            tenant_id,
            realm_id,
            actor_user_id: Some(caller.user),
        });
    };
    if headers.get_all(AUTHORIZATION).iter().count() != 1 {
        return Err(unauthorized());
    }
    let token = auth_hdr
        .to_str()
        .ok()
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| !t.is_empty())
        .ok_or_else(unauthorized)?;
    let token_hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    if bool::from(token_hash.ct_eq(&s.admin_token_hash)) {
        return Ok(AdminCaller {
            tenant_id,
            realm_id,
            actor_user_id: None,
        });
    }
    if token.len() != 96 {
        return Err(unauthorized());
    }
    let row = oidc::active_user_token(&s.pool, realm_id, token)
        .await?
        .ok_or_else(unauthorized)?;
    if row.col::<bool>("is_transient").map_err(db_error)? {
        return Err((
            StatusCode::FORBIDDEN,
            "transient users cannot access admin API".into(),
        ));
    }
    if row.col::<Uuid>("tenant_id").map_err(db_error)? != tenant_id {
        return Err(unauthorized());
    }
    let bound: Option<String> = row.col("dpop_jkt").map_err(db_error)?;
    let scope: String = row.col("scope").map_err(db_error)?;
    if bound.is_some() || !has_admin_scope(&scope) {
        return Err(unauthorized());
    }
    if !matches!(*method, Method::GET | Method::HEAD) {
        let session: Vec<u8> = row
            .col::<Option<Vec<u8>>>("session_hash")
            .map_err(db_error)?
            .ok_or_else(unauthorized)?;
        crate::impersonation::reject_impersonated(s, &session).await?;
    }
    Ok(AdminCaller {
        tenant_id,
        realm_id,
        actor_user_id: Some(row.col("user_id").map_err(db_error)?),
    })
}

/// OAuth scope a client must be granted (as a client scope assignment) before its user tokens
/// reach this API, as Keycloak requires `realm-management` roles in the token.
pub(crate) const ADMIN_SCOPE: &str = "realm-management";
fn has_admin_scope(scope: &str) -> bool {
    scope.split_ascii_whitespace().any(|x| x == ADMIN_SCOPE)
}

async fn check_user_permission<C: ConnectionTrait>(
    db: &C,
    tenant_id: Uuid,
    realm_id: Uuid,
    user_id: Uuid,
    permission: &str,
) -> Result<(), ApiError> {
    if user_has_realm_permission(db, tenant_id, realm_id, user_id, permission).await? {
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        "missing required realm admin permission".into(),
    ))
}

/// This API names no organization, so a permission counts only when it reaches the whole realm:
/// held with subtree reach at every root organization of the realm. An organization-scoped
/// (delegated) administrator uses the admin console, which confines them to their reach.
async fn user_has_realm_permission<C: ConnectionTrait>(
    db: &C,
    tenant_id: Uuid,
    realm_id: Uuid,
    user_id: Uuid,
    permission: &str,
) -> Result<bool, ApiError> {
    db::raw(
        "SELECT
           EXISTS(
             SELECT 1 FROM role_assignments ra
             JOIN roles ro ON ro.tenant_id=ra.tenant_id AND ro.id=ra.role_id
             WHERE ra.tenant_id=$1 AND ra.user_id=$2 AND ro.workspace_operator
           )
           OR (
             EXISTS(
               SELECT 1 FROM organizations o
               WHERE o.tenant_id=$1 AND o.realm_id=$3 AND o.parent_id IS NULL
             )
             AND NOT EXISTS(
               SELECT 1 FROM organizations o
               WHERE o.tenant_id=$1 AND o.realm_id=$3 AND o.parent_id IS NULL
                 AND NOT EXISTS(
                   SELECT 1 FROM effective_permissions($1, $2, o.id) ep
                   WHERE ep.permission=$4 AND ep.subtree
                 )
             )
           )",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(realm_id)
    .bind(permission)
    .fetch_scalar_one(db)
    .await
    .map_err(db_error)
}

async fn evaluate_fgap_policy<C: ConnectionTrait>(
    db: &C,
    tenant_id: Uuid,
    realm_id: Uuid,
    user_id: Uuid,
    resource_type: &str,
    resource_id: &str,
    scope: &str,
) -> Result<(Option<Uuid>, Option<Uuid>), ApiError> {
    let rows = db::raw(
        "SELECT id,effect
         FROM realm_admin_resource_policies
         WHERE tenant_id=$1 AND realm_id=$2 AND enabled
           AND resource_type=$3 AND (resource_id=$4 OR resource_id='*') AND scope=$5
           AND (
             (subject_type='user' AND subject_id=$6)
             OR (subject_type='role' AND user_has_role($1, $6, subject_id))
           )",
    )
    .bind(tenant_id)
    .bind(realm_id)
    .bind(resource_type)
    .bind(resource_id)
    .bind(scope)
    .bind(user_id)
    .fetch_all(db)
    .await
    .map_err(db_error)?;
    let mut deny_id = None;
    let mut allow_id = None;
    for r in rows {
        let id: Uuid = r.col("id").map_err(db_error)?;
        let effect: String = r.col("effect").map_err(db_error)?;
        if effect == "deny" {
            deny_id = Some(id);
        } else if effect == "allow" && allow_id.is_none() {
            allow_id = Some(id);
        }
    }
    Ok((deny_id, allow_id))
}

/// Fine-grained per-resource authorization (`KC-ADMIN-FINE-GRAINED-AUTHZ`):
/// 1. Explicit `deny` policy overrides broad non-operator realm permissions.
/// 2. Explicit `allow` policy grants access to this specific resource without requiring a broad role.
/// 3. Otherwise falls back to the realm-wide `fallback_permission` (deny by default).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authorize_resource(
    s: &AppState,
    headers: &HeaderMap,
    method: &Method,
    realm_id: Uuid,
    fallback_permission: &str,
    resource_type: &str,
    resource_id: &str,
    scope: &str,
) -> Result<AdminCaller, ApiError> {
    let caller = admin_caller(s, headers, method, realm_id).await?;
    authorize_resource_on(
        &s.pool,
        &caller,
        fallback_permission,
        resource_type,
        resource_id,
        scope,
    )
    .await?;
    Ok(caller)
}

async fn authorize_resource_on<C: ConnectionTrait>(
    db: &C,
    caller: &AdminCaller,
    fallback_permission: &str,
    resource_type: &str,
    resource_id: &str,
    scope: &str,
) -> Result<(), ApiError> {
    let (tenant_id, realm_id, Some(actor_user)) =
        (caller.tenant_id, caller.realm_id, caller.actor_user_id)
    else {
        return Ok(());
    };

    let (deny_id, allow_id) = evaluate_fgap_policy(
        db,
        tenant_id,
        realm_id,
        actor_user,
        resource_type,
        resource_id,
        scope,
    )
    .await?;
    if deny_id.is_some() {
        return Err((
            StatusCode::FORBIDDEN,
            "denied by fine-grained admin permission policy".into(),
        ));
    }
    if allow_id.is_some()
        || user_has_realm_permission(db, tenant_id, realm_id, actor_user, fallback_permission)
            .await?
    {
        // Neither a broad permission nor an allow policy lets a user change someone who holds
        // permissions they lack (for example reset a realm owner's password).
        if resource_type == "user" && scope != "view" {
            let target = Uuid::parse_str(resource_id)
                .map_err(|_| (StatusCode::NOT_FOUND, "user not found".to_string()))?;
            if !console_admin::outranks(db, tenant_id, actor_user, target).await? {
                return Err((
                    StatusCode::FORBIDDEN,
                    "this user holds permissions you do not".into(),
                ));
            }
        }
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        "missing fine-grained or realm admin permission".into(),
    ))
}

// ---------------------------------------------------------------- Realms

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RealmRep {
    id: Uuid,
    realm: String,
    enabled: bool,
    environment: String,
    verify_email: bool,
    reset_password_allowed: bool,
    terms_required: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateRealmRep {
    enabled: Option<bool>,
    verify_email: Option<bool>,
    reset_password_allowed: Option<bool>,
    terms_required: Option<bool>,
}

async fn get_realm(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<RealmRep>, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    let r = realms::Entity::find_by_id(c.realm_id)
        .filter(realms::COLUMN.tenant_id.eq(c.tenant_id))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("realm".into())))?;
    let pol = flows::policy(&s.pool, c.realm_id).await?;
    Ok(Json(RealmRep {
        id: r.id,
        realm: r.name,
        enabled: r.enabled,
        environment: r.environment,
        verify_email: pol.verify_email,
        reset_password_allowed: pol.reset_password_allowed,
        terms_required: pol.terms_required,
    }))
}

async fn update_realm(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<UpdateRealmRep>,
) -> Result<StatusCode, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    if let Some(enabled) = req.enabled {
        realms::Entity::update_many()
            .col_expr(realms::Column::Enabled, Expr::value(enabled))
            .filter(realms::COLUMN.id.eq(c.realm_id))
            .filter(realms::COLUMN.tenant_id.eq(c.tenant_id))
            .exec(&s.pool)
            .await
            .map_err(db_error)?;
    }
    if req.verify_email.is_some()
        || req.reset_password_allowed.is_some()
        || req.terms_required.is_some()
    {
        let mut pol = flows::policy(&s.pool, c.realm_id).await?;
        if let Some(v) = req.verify_email {
            pol.verify_email = v;
        }
        if let Some(v) = req.reset_password_allowed {
            pol.reset_password_allowed = v;
        }
        if let Some(v) = req.terms_required {
            pol.terms_required = v;
        }
        db::raw(
            "INSERT INTO realm_authentication_policies(realm_id,otp,otp_roles,verify_email,terms_required,reset_password_allowed,passwordless_email)
             VALUES($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT(realm_id) DO UPDATE
             SET verify_email=EXCLUDED.verify_email,
                 terms_required=EXCLUDED.terms_required,
                 reset_password_allowed=EXCLUDED.reset_password_allowed,
                 updated_at=now()",
        )
        .bind(c.realm_id)
        .bind(&pol.otp)
        .bind(&pol.otp_roles)
        .bind(pol.verify_email)
        .bind(pol.terms_required)
        .bind(pol.reset_password_allowed)
        .bind(pol.passwordless_email)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    }
    c.audit(
        &s.pool,
        "kc_admin.realm_updated",
        c.realm_id,
        json!({"realm_id": c.realm_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- Users

#[derive(Deserialize)]
struct UsersQuery {
    search: Option<String>,
    username: Option<String>,
    email: Option<String>,
    first: Option<i64>,
    max: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserRep {
    id: Uuid,
    username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_name: Option<String>,
    enabled: bool,
    required_actions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_timestamp: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateUserRep {
    username: String,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    enabled: Option<bool>,
    email_verified: Option<bool>,
    required_actions: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateUserRep {
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    enabled: Option<bool>,
    email_verified: Option<bool>,
}

#[derive(Deserialize)]
struct CredentialRep {
    #[serde(rename = "type")]
    kind: String,
    value: String,
    #[serde(default)]
    temporary: bool,
}

async fn list_users(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<UsersQuery>,
) -> Result<Json<Vec<UserRep>>, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:users:read").await?;
    let limit = q.max.unwrap_or(100).clamp(1, 200);
    let offset = q.first.unwrap_or(0).max(0);
    let search = q.search.unwrap_or_default().trim().to_lowercase();
    let exact_user = q
        .username
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let exact_email = q.email.as_deref().map(str::trim).filter(|v| !v.is_empty());

    let rows = db::raw(
        "SELECT u.id,u.username,u.email,u.email_verified,u.first_name,u.last_name,u.enabled,
                (extract(epoch FROM u.created_at) * 1000)::bigint AS created_ms,
                ARRAY(SELECT a.action::text FROM user_required_actions a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.id AND a.completed_at IS NULL ORDER BY a.action) AS actions
         FROM users u
         WHERE u.tenant_id=$1 AND u.realm_id=$2
           AND ($3='' OR strpos(lower(u.username),$3)>0 OR strpos(lower(coalesce(u.email,'')),$3)>0)
           AND ($4::text IS NULL OR lower(u.username)=lower($4))
           AND ($5::text IS NULL OR lower(coalesce(u.email,''))=lower($5))
         ORDER BY u.username
         LIMIT $6 OFFSET $7",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .bind(&search)
    .bind(exact_user)
    .bind(exact_email)
    .bind(limit)
    .bind(offset)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(UserRep {
            id: r.col("id").map_err(db_error)?,
            username: r.col("username").map_err(db_error)?,
            email: r.col("email").map_err(db_error)?,
            email_verified: r.col("email_verified").map_err(db_error)?,
            first_name: r.col("first_name").map_err(db_error)?,
            last_name: r.col("last_name").map_err(db_error)?,
            enabled: r.col("enabled").map_err(db_error)?,
            required_actions: r.col("actions").map_err(db_error)?,
            created_timestamp: r.col("created_ms").map_err(db_error)?,
        });
    }
    Ok(Json(out))
}

async fn create_user(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateUserRep>,
) -> Result<Response, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:users:manage").await?;
    let username = req.username.trim();
    if username.is_empty()
        || username.chars().count() > 200
        || username.chars().any(char::is_control)
    {
        return Err(invalid("invalid username"));
    }
    let email = req
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_ascii_lowercase);
    if let Some(e) = &email
        && !flows::valid_email(e)
    {
        return Err(invalid("invalid email"));
    }
    let email_verified = req.email_verified.unwrap_or(false);
    if email_verified && email.is_none() {
        return Err(invalid("emailVerified requires an email address"));
    }
    let first = flows::clean_name(req.first_name.as_deref())?;
    let last = flows::clean_name(req.last_name.as_deref())?;
    let actions = req.required_actions.unwrap_or_default();
    for act in &actions {
        if !required_actions::supported(act) {
            return Err(invalid("unsupported required action"));
        }
    }

    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    users::Entity::insert(users::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant_id),
        realm_id: Set(c.realm_id),
        username: Set(username.to_owned()),
        email: Set(email),
        email_verified: Set(email_verified),
        first_name: Set(first),
        last_name: Set(last),
        enabled: Set(req.enabled.unwrap_or(true)),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    for act in &actions {
        db::raw(
            "INSERT INTO user_required_actions(tenant_id,user_id,action,completed_at)
             VALUES($1,$2,$3,NULL) ON CONFLICT DO NOTHING",
        )
        .bind(c.tenant_id)
        .bind(id)
        .bind(act)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    c.audit(
        &s.pool,
        "kc_admin.user_created",
        id,
        json!({"realm_id": c.realm_id, "user_id": id}),
    )
    .await?;

    let mut resp = (StatusCode::CREATED, Json(json!({ "id": id }))).into_response();
    if let Ok(loc) = HeaderValue::from_str(&format!("/admin/realms/{}/users/{id}", c.realm_id)) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    Ok(resp)
}

async fn get_user(
    Path((realm_id, user_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<UserRep>, ApiError> {
    let uid_str = user_id.to_string();
    let c = authorize_resource(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:users:read",
        "user",
        &uid_str,
        "view",
    )
    .await?;
    let r = db::raw(
        "SELECT u.id,u.username,u.email,u.email_verified,u.first_name,u.last_name,u.enabled,
                (extract(epoch FROM u.created_at) * 1000)::bigint AS created_ms,
                ARRAY(SELECT a.action::text FROM user_required_actions a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.id AND a.completed_at IS NULL ORDER BY a.action) AS actions
         FROM users u
         WHERE u.tenant_id=$1 AND u.realm_id=$2 AND u.id=$3",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .bind(user_id)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;
    Ok(Json(UserRep {
        id: r.col("id").map_err(db_error)?,
        username: r.col("username").map_err(db_error)?,
        email: r.col("email").map_err(db_error)?,
        email_verified: r.col("email_verified").map_err(db_error)?,
        first_name: r.col("first_name").map_err(db_error)?,
        last_name: r.col("last_name").map_err(db_error)?,
        enabled: r.col("enabled").map_err(db_error)?,
        required_actions: r.col("actions").map_err(db_error)?,
        created_timestamp: r.col("created_ms").map_err(db_error)?,
    }))
}

async fn update_user(
    Path((realm_id, user_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<UpdateUserRep>,
) -> Result<StatusCode, ApiError> {
    let uid_str = user_id.to_string();
    let c = admin_caller(&s, &headers, &method, realm_id).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant_id).await?;
    authorize_resource_on(&tx, &c, "admin:users:manage", "user", &uid_str, "manage").await?;
    let existing = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(c.tenant_id))
        .filter(users::COLUMN.realm_id.eq(c.realm_id))
        .filter(users::COLUMN.id.eq(user_id))
        .one(&tx)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;

    let cur_email = existing.email;
    let cur_verified = existing.email_verified;
    let cur_first = existing.first_name;
    let cur_last = existing.last_name;
    let cur_enabled = existing.enabled;

    let next_email = match req.email {
        Some(ref e) => {
            let trimmed = e.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                None
            } else if flows::valid_email(&trimmed) {
                Some(trimmed)
            } else {
                return Err(invalid("invalid email"));
            }
        }
        None => cur_email.clone(),
    };
    let next_verified = match req.email_verified {
        Some(v) => v,
        None => cur_verified && next_email == cur_email,
    };
    if next_verified && next_email.is_none() {
        return Err(invalid("emailVerified requires an email address"));
    }
    let next_first = match req.first_name {
        Some(ref f) => flows::clean_name(Some(f))?,
        None => cur_first,
    };
    let next_last = match req.last_name {
        Some(ref l) => flows::clean_name(Some(l))?,
        None => cur_last,
    };
    let next_enabled = req.enabled.unwrap_or(cur_enabled);

    users::Entity::update_many()
        .col_expr(users::Column::Email, Expr::value(next_email))
        .col_expr(users::Column::EmailVerified, Expr::value(next_verified))
        .col_expr(users::Column::FirstName, Expr::value(next_first))
        .col_expr(users::Column::LastName, Expr::value(next_last))
        .col_expr(users::Column::Enabled, Expr::value(next_enabled))
        .filter(users::COLUMN.tenant_id.eq(c.tenant_id))
        .filter(users::COLUMN.realm_id.eq(c.realm_id))
        .filter(users::COLUMN.id.eq(user_id))
        .exec(&tx)
        .await
        .map_err(db_error)?;

    if !next_enabled {
        revoke_user_sessions_tx(&tx, c.tenant_id, c.realm_id, user_id).await?;
    }
    c.audit(
        &tx,
        "kc_admin.user_updated",
        user_id,
        json!({"realm_id": c.realm_id, "enabled": next_enabled}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_user(
    Path((realm_id, user_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<StatusCode, ApiError> {
    let uid_str = user_id.to_string();
    let c = admin_caller(&s, &headers, &method, realm_id).await?;
    if c.actor_user_id == Some(user_id) {
        return Err((
            StatusCode::FORBIDDEN,
            "cannot delete your own account".into(),
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant_id).await?;
    authorize_resource_on(&tx, &c, "admin:users:manage", "user", &uid_str, "manage").await?;
    let exists = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(c.tenant_id))
        .filter(users::COLUMN.realm_id.eq(c.realm_id))
        .filter(users::COLUMN.id.eq(user_id))
        .one(&tx)
        .await
        .map_err(db_error)?
        .is_some();
    if !exists {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    revoke_user_sessions_tx(&tx, c.tenant_id, c.realm_id, user_id).await?;
    role_assignments::Entity::delete_many()
        .filter(role_assignments::COLUMN.tenant_id.eq(c.tenant_id))
        .filter(role_assignments::COLUMN.user_id.eq(user_id))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    memberships::Entity::delete_many()
        .filter(memberships::COLUMN.tenant_id.eq(c.tenant_id))
        .filter(memberships::COLUMN.user_id.eq(user_id))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    users::Entity::delete_many()
        .filter(users::COLUMN.tenant_id.eq(c.tenant_id))
        .filter(users::COLUMN.id.eq(user_id))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    c.audit(
        &tx,
        "kc_admin.user_deleted",
        user_id,
        json!({"realm_id": c.realm_id}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reset_password(
    Path((realm_id, user_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CredentialRep>,
) -> Result<StatusCode, ApiError> {
    let uid_str = user_id.to_string();
    let c = authorize_resource(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:users:manage",
        "user",
        &uid_str,
        "manage",
    )
    .await?;
    if req.kind != "password" {
        return Err(invalid("only credential type 'password' is supported"));
    }
    let exists: bool =
        db::raw("SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND realm_id=$2 AND id=$3)")
            .bind(c.tenant_id)
            .bind(c.realm_id)
            .bind(user_id)
            .fetch_scalar_one(&s.pool)
            .await
            .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    security_policy::check_password(
        &s.pool,
        c.tenant_id,
        Some(user_id),
        security_policy::PasswordSource::AdminCreated,
        &req.value,
    )
    .await?;
    let hash = flows::hash_password(&req.value)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant_id).await?;
    authorize_resource_on(&tx, &c, "admin:users:manage", "user", &uid_str, "manage").await?;
    let still_exists: bool =
        db::raw("SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND realm_id=$2 AND id=$3)")
            .bind(c.tenant_id)
            .bind(c.realm_id)
            .bind(user_id)
            .fetch_scalar_one(&tx)
            .await
            .map_err(db_error)?;
    if !still_exists {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    db::raw(
        "INSERT INTO user_credentials(tenant_id,user_id,password_hash)
         VALUES($1,$2,$3)
         ON CONFLICT(tenant_id,user_id) DO UPDATE SET password_hash=EXCLUDED.password_hash",
    )
    .bind(c.tenant_id)
    .bind(user_id)
    .bind(&hash)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    if req.temporary {
        db::raw(
            "INSERT INTO user_required_actions(tenant_id,user_id,action,completed_at)
             VALUES($1,$2,'UPDATE_PASSWORD',NULL)
             ON CONFLICT(tenant_id,user_id,action) DO UPDATE SET completed_at=NULL,user_requested=false",
        )
        .bind(c.tenant_id)
        .bind(user_id)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    }
    c.audit(
        &tx,
        "kc_admin.user_password_reset",
        user_id,
        json!({"realm_id": c.realm_id, "temporary": req.temporary}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn user_sessions(
    Path((realm_id, user_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<Vec<Value>>, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:sessions:manage").await?;
    let exists: bool =
        db::raw("SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND realm_id=$2 AND id=$3)")
            .bind(c.tenant_id)
            .bind(c.realm_id)
            .bind(user_id)
            .fetch_scalar_one(&s.pool)
            .await
            .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    let rows = db::raw(
        "SELECT id,(extract(epoch FROM created_at)*1000)::bigint AS start_ms,
                (extract(epoch FROM expires_at)*1000)::bigint AS exp_ms,acr
         FROM user_sessions
         WHERE tenant_id=$1 AND realm_id=$2 AND user_id=$3 AND expires_at>now()
         ORDER BY created_at DESC",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .bind(user_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(json!({
            "id": r.col::<Uuid>("id").map_err(db_error)?,
            "userId": user_id,
            "start": r.col::<i64>("start_ms").map_err(db_error)?,
            "expires": r.col::<i64>("exp_ms").map_err(db_error)?,
            "acr": r.col::<String>("acr").map_err(db_error)?,
        }));
    }
    Ok(Json(out))
}

async fn logout_user(
    Path((realm_id, user_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<StatusCode, ApiError> {
    let c = admin_caller(&s, &headers, &method, realm_id).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant_id).await?;
    authorize_on(&tx, &c, "admin:sessions:manage").await?;
    let exists: bool =
        db::raw("SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND realm_id=$2 AND id=$3)")
            .bind(c.tenant_id)
            .bind(c.realm_id)
            .bind(user_id)
            .fetch_scalar_one(&tx)
            .await
            .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    revoke_user_sessions_tx(&tx, c.tenant_id, c.realm_id, user_id).await?;
    c.audit(
        &tx,
        "kc_admin.user_logout",
        user_id,
        json!({"realm_id": c.realm_id}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_user_sessions_tx(
    tx: &DbTx,
    tenant_id: Uuid,
    realm_id: Uuid,
    user_id: Uuid,
) -> Result<(), ApiError> {
    mfa_pending::Entity::delete_many()
        .filter(mfa_pending::COLUMN.tenant_id.eq(tenant_id))
        .filter(mfa_pending::COLUMN.user_id.eq(user_id))
        .exec(tx)
        .await
        .map_err(db_error)?;
    identity_entity::user_sessions::Entity::delete_many()
        .filter(
            identity_entity::user_sessions::COLUMN
                .tenant_id
                .eq(tenant_id),
        )
        .filter(identity_entity::user_sessions::COLUMN.realm_id.eq(realm_id))
        .filter(identity_entity::user_sessions::COLUMN.user_id.eq(user_id))
        .exec(tx)
        .await
        .map_err(db_error)?;
    db::raw(
        "UPDATE oauth_tokens SET revoked_at=now()
         WHERE tenant_id=$1 AND realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(realm_id)
    .bind(user_id)
    .execute(tx)
    .await
    .map_err(db_error)?;
    Ok(())
}

// ---------------------------------------------------------------- Groups

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupRep {
    id: Uuid,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_id: Option<Uuid>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGroupRep {
    name: String,
    parent_id: Option<Uuid>,
}

async fn list_groups(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<Vec<GroupRep>>, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:users:read").await?;
    let rows = groups::Entity::find()
        .filter(groups::COLUMN.tenant_id.eq(c.tenant_id))
        .filter(groups::COLUMN.realm_id.eq(c.realm_id))
        .order_by_asc(groups::COLUMN.name)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    let out = rows
        .into_iter()
        .map(|r| GroupRep {
            id: r.id,
            name: r.name,
            parent_id: r.parent_id,
        })
        .collect();
    Ok(Json(out))
}

async fn create_group(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateGroupRep>,
) -> Result<Response, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:organizations:manage",
    )
    .await?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
        return Err(invalid("invalid group name"));
    }
    let id = Uuid::new_v4();
    groups::Entity::insert(groups::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant_id),
        realm_id: Set(c.realm_id),
        parent_id: Set(req.parent_id),
        name: Set(name.to_owned()),
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    c.audit(
        &s.pool,
        "kc_admin.group_created",
        id,
        json!({"realm_id": c.realm_id, "name": name}),
    )
    .await?;
    let mut resp = (StatusCode::CREATED, Json(json!({ "id": id }))).into_response();
    if let Ok(loc) = HeaderValue::from_str(&format!("/admin/realms/{}/groups/{id}", c.realm_id)) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    Ok(resp)
}

async fn delete_group(
    Path((realm_id, group_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<StatusCode, ApiError> {
    let gid_str = group_id.to_string();
    let c = authorize_resource(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:organizations:manage",
        "group",
        &gid_str,
        "manage",
    )
    .await?;
    let done = groups::Entity::delete_many()
        .filter(groups::COLUMN.tenant_id.eq(c.tenant_id))
        .filter(groups::COLUMN.realm_id.eq(c.realm_id))
        .filter(groups::COLUMN.id.eq(group_id))
        .exec(&s.pool)
        .await
        .map_err(db_error)?
        .rows_affected;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "group not found".into()));
    }
    c.audit(
        &s.pool,
        "kc_admin.group_deleted",
        group_id,
        json!({"realm_id": c.realm_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- Roles

#[derive(Serialize)]
struct RoleRep {
    id: Uuid,
    name: String,
    permissions: Vec<String>,
}

#[derive(Deserialize)]
struct CreateRoleRep {
    name: String,
    #[serde(default)]
    permissions: Vec<String>,
}

async fn list_roles(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<Vec<RoleRep>>, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:users:read").await?;
    let rows = db::raw(
        "SELECT r.id,r.name,
                ARRAY(SELECT rp.permission FROM role_permissions rp WHERE rp.tenant_id=r.tenant_id AND rp.role_id=r.id ORDER BY rp.permission) AS perms
         FROM roles r
         WHERE r.tenant_id=$1 AND r.realm_id=$2
         ORDER BY r.name",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(RoleRep {
            id: r.col("id").map_err(db_error)?,
            name: r.col("name").map_err(db_error)?,
            permissions: r.col("perms").map_err(db_error)?,
        });
    }
    Ok(Json(out))
}

async fn create_role(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateRoleRep>,
) -> Result<Response, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:roles:manage").await?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
        return Err(invalid("invalid role name"));
    }
    if req.permissions.len() > 200
        || req
            .permissions
            .iter()
            .any(|p| p.is_empty() || p.len() > 200 || p.chars().any(char::is_control))
    {
        return Err(invalid("invalid role permissions"));
    }
    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("INSERT INTO roles(id,tenant_id,realm_id,name) VALUES($1,$2,$3,$4)")
        .bind(id)
        .bind(c.tenant_id)
        .bind(c.realm_id)
        .bind(name)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    for p in &req.permissions {
        db::raw(
            "INSERT INTO role_permissions(tenant_id,role_id,permission)
             VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
        )
        .bind(c.tenant_id)
        .bind(id)
        .bind(p)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    c.audit(
        &s.pool,
        "kc_admin.role_created",
        id,
        json!({"realm_id": c.realm_id, "name": name}),
    )
    .await?;
    let mut resp = (StatusCode::CREATED, Json(json!({ "id": id, "name": name }))).into_response();
    if let Ok(loc) = HeaderValue::from_str(&format!(
        "/admin/realms/{}/roles/{}",
        c.realm_id,
        urlencoding::encode(name)
    )) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    Ok(resp)
}

async fn delete_role(
    Path((realm_id, role_name)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<StatusCode, ApiError> {
    let c = admin_caller(&s, &headers, &method, realm_id).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant_id).await?;
    authorize_resource_on(&tx, &c, "admin:roles:manage", "role", &role_name, "manage").await?;
    let row = db::raw(
        "SELECT id,workspace_operator FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND name=$3",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .bind(&role_name)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "role not found".into()))?;
    let role_id: Uuid = row.col("id").map_err(db_error)?;
    let ws_op: bool = row.col("workspace_operator").map_err(db_error)?;
    if ws_op {
        return Err((
            StatusCode::FORBIDDEN,
            "workspace operator role cannot be deleted".into(),
        ));
    }
    for stmt in [
        "DELETE FROM role_permissions WHERE tenant_id=$1 AND role_id=$2",
        "DELETE FROM role_assignments WHERE tenant_id=$1 AND role_id=$2",
        "DELETE FROM roles WHERE tenant_id=$1 AND id=$2",
    ] {
        db::raw(stmt)
            .bind(c.tenant_id)
            .bind(role_id)
            .execute(&tx)
            .await
            .map_err(db_error)?;
    }
    c.audit(
        &tx,
        "kc_admin.role_deleted",
        role_id,
        json!({"realm_id": c.realm_id, "name": role_name}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- Clients

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientRep {
    id: Uuid,
    client_id: String,
    enabled: bool,
    public_client: bool,
    redirect_uris: Value,
    standard_flow_enabled: bool,
    service_accounts_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_type_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateClientRep {
    client_id: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    public_client: bool,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default = "default_true")]
    standard_flow_enabled: bool,
    #[serde(default)]
    service_accounts_enabled: bool,
}

fn default_true() -> bool {
    true
}

fn valid_redirect_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > 2048 || uri.contains('#') || uri.contains('*') {
        return false;
    }
    let Ok(parsed) = url::Url::parse(uri) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => parsed.host_str().is_some(),
        "http" => matches!(parsed.host_str(), Some("localhost" | "127.0.0.1")),
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateClientRep {
    enabled: Option<bool>,
    redirect_uris: Option<Vec<String>>,
    standard_flow_enabled: Option<bool>,
    service_accounts_enabled: Option<bool>,
}

async fn list_clients(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<Vec<ClientRep>>, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    let rows = oauth_clients::Entity::find()
        .filter(oauth_clients::COLUMN.realm_id.eq(c.realm_id))
        .filter(oauth_clients::COLUMN.buyer_deleted_at.is_null())
        .order_by_asc(oauth_clients::COLUMN.client_id)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    let out = rows
        .into_iter()
        .map(|r| ClientRep {
            id: r.id,
            client_id: r.client_id,
            enabled: r.enabled,
            public_client: r.client_type == "public",
            redirect_uris: r.redirect_uris,
            standard_flow_enabled: r.standard_flow_enabled,
            service_accounts_enabled: r.client_credentials_enabled,
            client_type_name: r.client_type_name,
        })
        .collect();
    Ok(Json(out))
}

async fn create_client(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateClientRep>,
) -> Result<Response, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    let cid = req.client_id.trim();
    if cid.is_empty()
        || cid.len() > 128
        || !cid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(invalid("invalid clientId"));
    }
    if req.public_client && req.service_accounts_enabled {
        return Err(invalid("public clients cannot enable service accounts"));
    }
    if req.standard_flow_enabled && req.redirect_uris.is_empty() {
        return Err(invalid(
            "redirectUris required when standardFlowEnabled is true",
        ));
    }
    for u in &req.redirect_uris {
        if !valid_redirect_uri(u) {
            return Err(invalid("invalid redirectUri"));
        }
    }
    let id = Uuid::new_v4();
    let (client_type, secret_plain, secret_hash) = if req.public_client {
        ("public", None, None)
    } else {
        let plain = oauth::opaque();
        let hash = flows::hash_password(&plain)?;
        ("confidential", Some(plain), Some(hash))
    };

    oauth_clients::Entity::insert(oauth_clients::ActiveModel {
        id: Set(id),
        realm_id: Set(c.realm_id),
        client_id: Set(cid.to_owned()),
        client_type: Set(client_type.to_owned()),
        secret_hash: Set(secret_hash),
        redirect_uris: Set(json!(req.redirect_uris)),
        enabled: Set(req.enabled),
        standard_flow_enabled: Set(req.standard_flow_enabled),
        client_credentials_enabled: Set(req.service_accounts_enabled),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;

    c.audit(
        &s.pool,
        "kc_admin.client_created",
        id,
        json!({"realm_id": c.realm_id, "client_id": cid}),
    )
    .await?;

    let mut body = json!({ "id": id, "clientId": cid });
    if let Some(sec) = secret_plain {
        body["secret"] = json!(sec);
    }
    let mut resp = (StatusCode::CREATED, Json(body)).into_response();
    if let Ok(loc) = HeaderValue::from_str(&format!("/admin/realms/{}/clients/{id}", c.realm_id)) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    Ok(resp)
}

async fn update_client(
    Path((realm_id, client_pk)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<UpdateClientRep>,
) -> Result<StatusCode, ApiError> {
    let cid_str = client_pk.to_string();
    let c = authorize_resource(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
        "client",
        &cid_str,
        "manage",
    )
    .await?;
    let row = db::raw(
        "SELECT enabled,redirect_uris,standard_flow_enabled,client_credentials_enabled,client_type
         FROM oauth_clients WHERE realm_id=$1 AND id=$2 AND buyer_deleted_at IS NULL",
    )
    .bind(c.realm_id)
    .bind(client_pk)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "client not found".into()))?;
    let kind: String = row.col("client_type").map_err(db_error)?;
    let next_enabled = req.enabled.unwrap_or(row.col("enabled").map_err(db_error)?);
    let next_std = req
        .standard_flow_enabled
        .unwrap_or(row.col("standard_flow_enabled").map_err(db_error)?);
    let next_cc = req
        .service_accounts_enabled
        .unwrap_or(row.col("client_credentials_enabled").map_err(db_error)?);
    if kind == "public" && next_cc {
        return Err(invalid("public clients cannot enable service accounts"));
    }
    let next_uris = match req.redirect_uris {
        Some(uris) => {
            for u in &uris {
                if !valid_redirect_uri(u) {
                    return Err(invalid("invalid redirectUri"));
                }
            }
            json!(uris)
        }
        None => row.col("redirect_uris").map_err(db_error)?,
    };
    db::raw(
        "UPDATE oauth_clients SET enabled=$3,redirect_uris=$4,standard_flow_enabled=$5,client_credentials_enabled=$6
         WHERE realm_id=$1 AND id=$2",
    )
    .bind(c.realm_id)
    .bind(client_pk)
    .bind(next_enabled)
    .bind(next_uris)
    .bind(next_std)
    .bind(next_cc)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    c.audit(
        &s.pool,
        "kc_admin.client_updated",
        client_pk,
        json!({"realm_id": c.realm_id, "enabled": next_enabled}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_client(
    Path((realm_id, client_pk)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<StatusCode, ApiError> {
    let cid_str = client_pk.to_string();
    let c = authorize_resource(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
        "client",
        &cid_str,
        "manage",
    )
    .await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw(
        "UPDATE oauth_tokens SET revoked_at=now() WHERE realm_id=$1 AND client_pk=$2 AND revoked_at IS NULL",
    )
    .bind(c.realm_id)
    .bind(client_pk)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    let done = db::raw("DELETE FROM oauth_clients WHERE realm_id=$1 AND id=$2")
        .bind(c.realm_id)
        .bind(client_pk)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "client not found".into()));
    }
    tx.commit().await.map_err(db_error)?;
    c.audit(
        &s.pool,
        "kc_admin.client_deleted",
        client_pk,
        json!({"realm_id": c.realm_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- Identity Providers & Events

async fn list_idps(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<Vec<Value>>, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    let rows = db::raw(
        "SELECT id,alias,protocol,enabled,configuration
         FROM external_identity_providers
         WHERE realm_id=$1
         ORDER BY alias",
    )
    .bind(c.realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let raw_cfg: Value = r.col("configuration").map_err(db_error)?;
        out.push(json!({
            "internalId": r.col::<Uuid>("id").map_err(db_error)?,
            "alias": r.col::<String>("alias").map_err(db_error)?,
            "providerId": r.col::<String>("protocol").map_err(db_error)?,
            "enabled": r.col::<bool>("enabled").map_err(db_error)?,
            "config": streams::redact(&raw_cfg),
        }));
    }
    Ok(Json(out))
}

async fn delete_idp(
    Path((realm_id, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<StatusCode, ApiError> {
    let c = authorize_resource(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
        "idp",
        &alias,
        "manage",
    )
    .await?;
    let deleted: Option<Uuid> = db::raw(
        "DELETE FROM external_identity_providers WHERE realm_id=$1 AND alias=$2 RETURNING id",
    )
    .bind(c.realm_id)
    .bind(&alias)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?;
    let Some(id) = deleted else {
        return Err((StatusCode::NOT_FOUND, "identity provider not found".into()));
    };
    c.audit(
        &s.pool,
        "kc_admin.idp_deleted",
        id,
        json!({"realm_id": c.realm_id, "alias": alias}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct EventsQuery {
    max: Option<i64>,
    #[serde(rename = "type")]
    event_type: Option<String>,
}

async fn list_events(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:audit:read").await?;
    let limit = q.max.unwrap_or(50).clamp(1, 200);
    let rows = db::raw(
        "SELECT id,action,actor_kind,actor_id,resource_id,details,
                (extract(epoch FROM recorded_at)*1000)::bigint AS time_ms
         FROM audit_events
         WHERE tenant_id=$1
           AND (details->>'realm_id' = $2::text OR resource_id = $2)
           AND ($3::text IS NULL OR action=$3)
         ORDER BY recorded_at DESC, id DESC
         LIMIT $4",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .bind(q.event_type.as_deref())
    .bind(limit)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let details: Value = r.col("details").map_err(db_error)?;
        out.push(json!({
            "id": r.col::<Uuid>("id").map_err(db_error)?,
            "time": r.col::<i64>("time_ms").map_err(db_error)?,
            "type": r.col::<String>("action").map_err(db_error)?,
            "realmId": c.realm_id,
            "actorKind": r.col::<String>("actor_kind").map_err(db_error)?,
            "userId": r.col::<Option<Uuid>>("actor_id").map_err(db_error)?,
            "resourceId": r.col::<Uuid>("resource_id").map_err(db_error)?,
            "details": streams::redact(&details),
        }));
    }
    Ok(Json(out))
}

// ---------------------------------------------------------------- Fine-Grained Admin Permissions (v1)

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FgapPolicyRep {
    id: Uuid,
    resource_type: String,
    resource_id: String,
    scope: String,
    effect: String,
    subject_type: String,
    subject_id: Uuid,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateFgapPolicyRep {
    resource_type: String,
    resource_id: String,
    scope: String,
    #[serde(default = "default_allow")]
    effect: String,
    subject_type: String,
    subject_id: Uuid,
}

fn default_allow() -> String {
    "allow".into()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EvaluateFgapRep {
    user_id: Uuid,
    resource_type: String,
    resource_id: String,
    scope: String,
}

async fn list_fgap_policies(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<Vec<FgapPolicyRep>>, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:roles:manage").await?;
    let rows = db::raw(
        "SELECT id,resource_type,resource_id,scope,effect,subject_type,subject_id,enabled
         FROM realm_admin_resource_policies
         WHERE tenant_id=$1 AND realm_id=$2
         ORDER BY resource_type,resource_id,scope",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(FgapPolicyRep {
            id: r.col("id").map_err(db_error)?,
            resource_type: r.col("resource_type").map_err(db_error)?,
            resource_id: r.col("resource_id").map_err(db_error)?,
            scope: r.col("scope").map_err(db_error)?,
            effect: r.col("effect").map_err(db_error)?,
            subject_type: r.col("subject_type").map_err(db_error)?,
            subject_id: r.col("subject_id").map_err(db_error)?,
            enabled: r.col("enabled").map_err(db_error)?,
        });
    }
    Ok(Json(out))
}

async fn create_fgap_policy(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateFgapPolicyRep>,
) -> Result<(StatusCode, Json<FgapPolicyRep>), ApiError> {
    if !matches!(
        req.resource_type.as_str(),
        "user" | "group" | "role" | "client" | "idp"
    ) || !matches!(
        req.scope.as_str(),
        "view" | "manage" | "manage-membership" | "map-roles" | "token-exchange"
    ) || !matches!(req.effect.as_str(), "allow" | "deny")
        || !matches!(req.subject_type.as_str(), "user" | "role")
        || req.resource_id.trim().is_empty()
        || req.resource_id.len() > 256
    {
        return Err(invalid("invalid fine-grained admin permission policy"));
    }
    let c = admin_caller(&s, &headers, &method, realm_id).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant_id).await?;
    authorize_on(&tx, &c, "admin:roles:manage").await?;
    let subj_exists: bool = if req.subject_type == "user" {
        db::raw("SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND realm_id=$2 AND id=$3)")
            .bind(c.tenant_id)
            .bind(c.realm_id)
            .bind(req.subject_id)
            .fetch_scalar_one(&tx)
            .await
            .map_err(db_error)?
    } else {
        db::raw("SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND id=$3)")
            .bind(c.tenant_id)
            .bind(c.realm_id)
            .bind(req.subject_id)
            .fetch_scalar_one(&tx)
            .await
            .map_err(db_error)?
    };
    if !subj_exists {
        return Err(invalid("subject must belong to this realm"));
    }

    let id = Uuid::new_v4();
    db::raw(
        "INSERT INTO realm_admin_resource_policies(id,realm_id,tenant_id,resource_type,resource_id,scope,effect,subject_type,subject_id)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(id)
    .bind(c.realm_id)
    .bind(c.tenant_id)
    .bind(&req.resource_type)
    .bind(req.resource_id.trim())
    .bind(&req.scope)
    .bind(&req.effect)
    .bind(&req.subject_type)
    .bind(req.subject_id)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    c.audit(
        &tx,
        "kc_admin.fgap_policy_created",
        id,
        json!({
            "realm_id": c.realm_id,
            "resource_type": req.resource_type,
            "resource_id": req.resource_id.trim(),
            "scope": req.scope,
            "effect": req.effect,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(FgapPolicyRep {
            id,
            resource_type: req.resource_type,
            resource_id: req.resource_id.trim().to_owned(),
            scope: req.scope,
            effect: req.effect,
            subject_type: req.subject_type,
            subject_id: req.subject_id,
            enabled: true,
        }),
    ))
}

async fn delete_fgap_policy(
    Path((realm_id, policy_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<StatusCode, ApiError> {
    let c = admin_caller(&s, &headers, &method, realm_id).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant_id).await?;
    authorize_on(&tx, &c, "admin:roles:manage").await?;
    let done = db::raw(
        "DELETE FROM realm_admin_resource_policies WHERE tenant_id=$1 AND realm_id=$2 AND id=$3",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .bind(policy_id)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "policy not found".into()));
    }
    c.audit(
        &tx,
        "kc_admin.fgap_policy_deleted",
        policy_id,
        json!({"realm_id": c.realm_id}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn evaluate_fgap(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<EvaluateFgapRep>,
) -> Result<Json<Value>, ApiError> {
    let c = authorize(&s, &headers, &method, realm_id, "admin:roles:manage").await?;
    let (deny_id, allow_id) = evaluate_fgap_policy(
        &s.pool,
        c.tenant_id,
        c.realm_id,
        req.user_id,
        &req.resource_type,
        &req.resource_id,
        &req.scope,
    )
    .await?;
    let (allowed, decision, matched) = if let Some(d) = deny_id {
        (false, "deny", Some(d))
    } else if let Some(a) = allow_id {
        (true, "allow", Some(a))
    } else {
        (false, "deny", None)
    };
    Ok(Json(json!({
        "allowed": allowed,
        "decision": decision,
        "matchedPolicyId": matched,
    })))
}

// ---------------------------------------------------------------- Declarative UI Schemas

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeclarativeField {
    name: String,
    label: String,
    kind: String,
    #[serde(default)]
    required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    placeholder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    options: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_value: Option<Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeclarativeSchemaRep {
    id: Uuid,
    provider_type: String,
    name: String,
    title: String,
    description: String,
    fields: Vec<DeclarativeField>,
    values: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateDeclarativeSchemaRep {
    provider_type: String,
    name: String,
    title: String,
    #[serde(default)]
    description: String,
    fields: Vec<DeclarativeField>,
}

fn contains_unsafe_markup(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("<script")
        || lower.contains("javascript:")
        || lower.contains("onerror=")
        || lower.contains("onload=")
        || s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
}

fn validate_declarative_fields(fields: &[DeclarativeField]) -> Result<(), ApiError> {
    if fields.is_empty() || fields.len() > 40 {
        return Err(invalid("fields must contain between 1 and 40 entries"));
    }
    let mut seen = std::collections::HashSet::new();
    for f in fields {
        let name = f.name.trim();
        let valid_name = !name.is_empty()
            && name.len() <= 64
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !valid_name || !seen.insert(name.to_owned()) {
            return Err(invalid("invalid or duplicate declarative field name"));
        }
        if f.label.trim().is_empty() || f.label.len() > 120 || contains_unsafe_markup(&f.label) {
            return Err(invalid("invalid declarative field label"));
        }
        if let Some(ph) = &f.placeholder
            && (ph.len() > 200 || contains_unsafe_markup(ph))
        {
            return Err(invalid("invalid declarative field placeholder"));
        }
        if !matches!(
            f.kind.as_str(),
            "text" | "password" | "url" | "number" | "boolean" | "select" | "multiline"
        ) {
            return Err(invalid("unsupported declarative field kind"));
        }
        if f.kind == "select" {
            let opts = f
                .options
                .as_ref()
                .filter(|o| !o.is_empty() && o.len() <= 50)
                .ok_or_else(|| invalid("select field requires 1..=50 options"))?;
            if opts
                .iter()
                .any(|o| o.trim().is_empty() || o.len() > 120 || contains_unsafe_markup(o))
            {
                return Err(invalid("invalid select option"));
            }
        }
    }
    Ok(())
}

fn mask_password_values(fields: &[DeclarativeField], values: &Value) -> Value {
    let mut map = values.as_object().cloned().unwrap_or_default();
    for f in fields {
        if f.kind == "password"
            && let Some(v) = map.get_mut(&f.name)
            && !v.is_null()
            && v.as_str().is_some_and(|s| !s.is_empty())
        {
            *v = json!("********");
        }
    }
    Value::Object(map)
}

async fn list_ui_schemas(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<Json<Vec<DeclarativeSchemaRep>>, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    let rows = db::raw(
        "SELECT id,provider_type,name,title,description,fields,values_json
         FROM declarative_ui_schemas
         WHERE tenant_id=$1 AND realm_id=$2
         ORDER BY provider_type,name",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let fields_val: Value = r.col("fields").map_err(db_error)?;
        let fields: Vec<DeclarativeField> =
            serde_json::from_value(fields_val).map_err(|_| invalid("corrupt schema fields"))?;
        let raw_vals: Value = r.col("values_json").map_err(db_error)?;
        out.push(DeclarativeSchemaRep {
            id: r.col("id").map_err(db_error)?,
            provider_type: r.col("provider_type").map_err(db_error)?,
            name: r.col("name").map_err(db_error)?,
            title: r.col("title").map_err(db_error)?,
            description: r.col("description").map_err(db_error)?,
            values: mask_password_values(&fields, &raw_vals),
            fields,
        });
    }
    Ok(Json(out))
}

async fn create_ui_schema(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(req): Json<CreateDeclarativeSchemaRep>,
) -> Result<(StatusCode, Json<DeclarativeSchemaRep>), ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    if !matches!(
        req.provider_type.as_str(),
        "identity-provider"
            | "authenticator"
            | "protocol-mapper"
            | "user-storage"
            | "workflow-step"
    ) {
        return Err(invalid("unsupported providerType"));
    }
    let name = req.name.trim();
    let title = req.title.trim();
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(invalid("invalid schema name"));
    }
    if title.is_empty() || title.len() > 200 || contains_unsafe_markup(title) {
        return Err(invalid("invalid schema title"));
    }
    if req.description.len() > 1000 || contains_unsafe_markup(&req.description) {
        return Err(invalid("invalid schema description"));
    }
    validate_declarative_fields(&req.fields)?;

    let id = Uuid::new_v4();
    let fields_json = serde_json::to_value(&req.fields).map_err(|_| invalid("invalid fields"))?;
    db::raw(
        "INSERT INTO declarative_ui_schemas(id,realm_id,tenant_id,provider_type,name,title,description,fields)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(id)
    .bind(c.realm_id)
    .bind(c.tenant_id)
    .bind(&req.provider_type)
    .bind(name)
    .bind(title)
    .bind(&req.description)
    .bind(&fields_json)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    c.audit(
        &s.pool,
        "kc_admin.ui_schema_created",
        id,
        json!({"realm_id": c.realm_id, "provider_type": req.provider_type, "name": name}),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(DeclarativeSchemaRep {
            id,
            provider_type: req.provider_type,
            name: name.to_owned(),
            title: title.to_owned(),
            description: req.description,
            fields: req.fields,
            values: json!({}),
        }),
    ))
}

async fn update_ui_schema_values(
    Path((realm_id, schema_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Json(incoming): Json<serde_json::Map<String, Value>>,
) -> Result<Json<Value>, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    let row = db::raw(
        "SELECT fields,values_json FROM declarative_ui_schemas
         WHERE tenant_id=$1 AND realm_id=$2 AND id=$3",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .bind(schema_id)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "ui schema not found".into()))?;
    let fields: Vec<DeclarativeField> =
        serde_json::from_value(row.col("fields").map_err(db_error)?)
            .map_err(|_| invalid("corrupt schema fields"))?;
    let existing_vals: serde_json::Map<String, Value> = row
        .col::<Value>("values_json")
        .map_err(db_error)?
        .as_object()
        .cloned()
        .unwrap_or_default();

    let allowed_names: std::collections::HashSet<&str> =
        fields.iter().map(|f| f.name.as_str()).collect();
    for k in incoming.keys() {
        if !allowed_names.contains(k.as_str()) {
            return Err(invalid("unknown field in declarative form values"));
        }
    }

    let mut clean = serde_json::Map::new();
    for f in &fields {
        let val = incoming.get(&f.name);
        match val {
            None | Some(Value::Null) => {
                if f.required {
                    return Err(invalid("missing required declarative field"));
                }
            }
            Some(v) => match f.kind.as_str() {
                "boolean" => {
                    if !v.is_boolean() {
                        return Err(invalid("boolean field requires true/false"));
                    }
                    clean.insert(f.name.clone(), v.clone());
                }
                "number" => {
                    if !v.is_number() {
                        return Err(invalid("number field requires numeric value"));
                    }
                    clean.insert(f.name.clone(), v.clone());
                }
                "url" => {
                    let s_val = v
                        .as_str()
                        .ok_or_else(|| invalid("url field requires string"))?;
                    if s_val.is_empty() && !f.required {
                        continue;
                    }
                    if !valid_redirect_uri(s_val) {
                        return Err(invalid(
                            "url field must be valid https or localhost http URL",
                        ));
                    }
                    clean.insert(f.name.clone(), json!(s_val));
                }
                "select" => {
                    let s_val = v
                        .as_str()
                        .ok_or_else(|| invalid("select field requires string"))?;
                    if !f
                        .options
                        .as_ref()
                        .is_some_and(|opts| opts.iter().any(|o| o == s_val))
                    {
                        return Err(invalid("select value not in allowed options"));
                    }
                    clean.insert(f.name.clone(), json!(s_val));
                }
                "password" => {
                    let s_val = v
                        .as_str()
                        .ok_or_else(|| invalid("password field requires string"))?;
                    if s_val == "********" {
                        if let Some(prev) = existing_vals.get(&f.name) {
                            clean.insert(f.name.clone(), prev.clone());
                        }
                    } else if s_val.is_empty() {
                        if f.required {
                            return Err(invalid("missing required password field"));
                        }
                    } else {
                        clean.insert(f.name.clone(), json!(s_val));
                    }
                }
                _ => {
                    let s_val = v
                        .as_str()
                        .ok_or_else(|| invalid("text field requires string"))?;
                    if s_val.trim().is_empty() && f.required {
                        return Err(invalid("missing required text field"));
                    }
                    if s_val.len() > 4000 || contains_unsafe_markup(s_val) {
                        return Err(invalid("invalid text field value"));
                    }
                    clean.insert(f.name.clone(), json!(s_val));
                }
            },
        }
    }

    let next_val = Value::Object(clean);
    db::raw(
        "UPDATE declarative_ui_schemas SET values_json=$4, updated_at=now()
         WHERE tenant_id=$1 AND realm_id=$2 AND id=$3",
    )
    .bind(c.tenant_id)
    .bind(c.realm_id)
    .bind(schema_id)
    .bind(&next_val)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    c.audit(
        &s.pool,
        "kc_admin.ui_schema_values_updated",
        schema_id,
        json!({"realm_id": c.realm_id}),
    )
    .await?;
    Ok(Json(mask_password_values(&fields, &next_val)))
}

async fn delete_ui_schema(
    Path((realm_id, schema_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
) -> Result<StatusCode, ApiError> {
    let c = authorize(
        &s,
        &headers,
        &method,
        realm_id,
        "admin:authentication:manage",
    )
    .await?;
    let done =
        db::raw("DELETE FROM declarative_ui_schemas WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
            .bind(c.tenant_id)
            .bind(c.realm_id)
            .bind(schema_id)
            .execute(&s.pool)
            .await
            .map_err(db_error)?;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "ui schema not found".into()));
    }
    c.audit(
        &s.pool,
        "kc_admin.ui_schema_deleted",
        schema_id,
        json!({"realm_id": c.realm_id}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn router() -> Router<Shared> {
    Router::new()
        .route("/admin/realms/{realm_id}", get(get_realm).put(update_realm))
        .route(
            "/admin/realms/{realm_id}/ui-schemas",
            get(list_ui_schemas).post(create_ui_schema),
        )
        .route(
            "/admin/realms/{realm_id}/ui-schemas/{schema_id}",
            delete(delete_ui_schema),
        )
        .route(
            "/admin/realms/{realm_id}/ui-schemas/{schema_id}/values",
            put(update_ui_schema_values),
        )
        .route(
            "/admin/realms/{realm_id}/admin-permissions",
            get(list_fgap_policies).post(create_fgap_policy),
        )
        .route(
            "/admin/realms/{realm_id}/admin-permissions/{policy_id}",
            delete(delete_fgap_policy),
        )
        .route(
            "/admin/realms/{realm_id}/admin-permissions/evaluate",
            post(evaluate_fgap),
        )
        .route(
            "/admin/realms/{realm_id}/users",
            get(list_users).post(create_user),
        )
        .route(
            "/admin/realms/{realm_id}/users/{user_id}",
            get(get_user).put(update_user).delete(delete_user),
        )
        .route(
            "/admin/realms/{realm_id}/users/{user_id}/reset-password",
            put(reset_password),
        )
        .route(
            "/admin/realms/{realm_id}/users/{user_id}/sessions",
            get(user_sessions),
        )
        .route(
            "/admin/realms/{realm_id}/users/{user_id}/logout",
            post(logout_user),
        )
        .route(
            "/admin/realms/{realm_id}/groups",
            get(list_groups).post(create_group),
        )
        .route(
            "/admin/realms/{realm_id}/groups/{group_id}",
            delete(delete_group),
        )
        .route(
            "/admin/realms/{realm_id}/roles",
            get(list_roles).post(create_role),
        )
        .route(
            "/admin/realms/{realm_id}/roles/{role_name}",
            delete(delete_role),
        )
        .route(
            "/admin/realms/{realm_id}/clients",
            get(list_clients).post(create_client),
        )
        .route(
            "/admin/realms/{realm_id}/clients/{client_id}",
            put(update_client).delete(delete_client),
        )
        .route(
            "/admin/realms/{realm_id}/identity-provider/instances",
            get(list_idps),
        )
        .route(
            "/admin/realms/{realm_id}/identity-provider/instances/{alias}",
            delete(delete_idp),
        )
        .route("/admin/realms/{realm_id}/events", get(list_events))
}
