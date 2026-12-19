//! Tenant-scoped administration behind the admin console. There is no global-admin path: the
//! caller is a signed-in user of the realm's tenant and every request names the organization
//! whose `admin:*` permission it relies on. Reach is that organization plus, for a subtree
//! grant, all of its descendants. A delegated administrator may only manage users who are
//! entirely inside their reach and who hold no permission the administrator lacks.
use crate::console::{Caller, audit_by, caller};
use crate::db::{self, DbRow, DbTx, RowExt};
use crate::*;
use axum::{extract::Query, http::Method};
use identity_entity::{role_assignments, user_credentials, user_required_actions};
use sea_orm::ConnectionTrait;

const USERS_READ: &str = "admin:users:read";
const USERS_MANAGE: &str = "admin:users:manage";
const SESSIONS_MANAGE: &str = "admin:sessions:manage";

fn forbidden() -> ApiError {
    (
        StatusCode::FORBIDDEN,
        "you do not have this permission for the organization".into(),
    )
}
/// A console request acts on one environment: the organization it names must belong to the
/// route realm. This also holds for a workspace operator, whose grants span environments.
async fn in_realm<C: ConnectionTrait>(db: &C, c: &Caller, org: Uuid) -> Result<(), ApiError> {
    let found = identity_entity::organizations::Entity::find()
        .filter(
            identity_entity::organizations::COLUMN
                .tenant_id
                .eq(c.tenant),
        )
        .filter(identity_entity::organizations::COLUMN.realm_id.eq(c.realm))
        .filter(identity_entity::organizations::COLUMN.id.eq(org))
        .one(db)
        .await
        .map_err(db_error)?
        .is_some();
    if found { Ok(()) } else { Err(forbidden()) }
}
/// Subtree reach if any of `permissions` is held at `org`; `Err` when none is.
async fn reach<C: ConnectionTrait>(
    db: &C,
    c: &Caller,
    org: Uuid,
    permissions: &[&str],
) -> Result<bool, ApiError> {
    in_realm(db, c, org).await?;
    authz::effective(db, c.tenant, c.user, org)
        .await?
        .iter()
        .filter(|p| permissions.contains(&p.permission.as_str()))
        .map(|p| p.subtree)
        .reduce(|a, b| a || b)
        .ok_or_else(forbidden)
}

#[derive(Serialize)]
pub(crate) struct Scope {
    organization_id: Uuid,
    name: String,
    permissions: Vec<ScopePermission>,
}
#[derive(Serialize)]
pub(crate) struct ScopePermission {
    permission: String,
    subtree: bool,
}
/// Organizations where the caller was granted an administrative permission.
pub(crate) async fn scopes(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<Scope>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let rows = db::raw("SELECT o.id,o.name,ep.permission,ep.subtree FROM organizations o CROSS JOIN LATERAL effective_permissions($1,$2,o.id) ep WHERE o.tenant_id=$1 AND o.realm_id=$3 AND o.id IN (SELECT organization_id FROM user_grant_organizations($1,$2)) AND ep.permission LIKE 'admin:%' ORDER BY o.name,o.id,ep.permission")
        .bind(c.tenant).bind(c.user).bind(c.realm).fetch_all(&s.pool).await.map_err(db_error)?;
    let mut out: Vec<Scope> = Vec::new();
    for r in rows {
        let id: Uuid = r.col("id").map_err(db_error)?;
        let permission = ScopePermission {
            permission: r.col("permission").map_err(db_error)?,
            subtree: r.col("subtree").map_err(db_error)?,
        };
        match out.last_mut() {
            Some(last) if last.organization_id == id => last.permissions.push(permission),
            _ => out.push(Scope {
                organization_id: id,
                name: r.col("name").map_err(db_error)?,
                permissions: vec![permission],
            }),
        }
    }
    Ok(Json(out))
}

#[derive(Serialize)]
pub(crate) struct OrgNode {
    id: Uuid,
    parent_id: Option<Uuid>,
    name: String,
    depth: i32,
}
pub(crate) async fn organizations(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<OrgNode>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let subtree = reach(&s.pool, &c, org, &[USERS_READ, USERS_MANAGE]).await?;
    let rows = db::raw("SELECT o.id,o.parent_id,o.name,r.depth FROM organization_reach($1,$2,$3) r JOIN organizations o ON o.tenant_id=$1 AND o.id=r.id ORDER BY r.depth,o.name LIMIT 500")
        .bind(c.tenant).bind(org).bind(subtree).fetch_all(&s.pool).await.map_err(db_error)?;
    let nodes = rows
        .into_iter()
        .map(|r| {
            Ok(OrgNode {
                id: r.col("id").map_err(db_error)?,
                parent_id: if r.col::<Uuid>("id").map_err(db_error)? == org {
                    None
                } else {
                    r.col("parent_id").map_err(db_error)?
                },
                name: r.col("name").map_err(db_error)?,
                depth: r.col("depth").map_err(db_error)?,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Json(nodes))
}

#[derive(Deserialize)]
pub(crate) struct UserSearch {
    q: Option<String>,
}
#[derive(Serialize)]
pub(crate) struct UserRow {
    id: Uuid,
    username: String,
    email: Option<String>,
    enabled: bool,
    email_verified: bool,
    organizations: Vec<String>,
    /// Invited and not yet accepted (an unexpired invitation link exists).
    invitation_pending: bool,
    /// Unix seconds of the most recent sign-in still in the audit log.
    last_sign_in: Option<i64>,
    /// Derived, never stored: enabled, not awaiting an invitation, and no sign-in (or, without
    /// one, no account creation) in the last `INACTIVE_AFTER_DAYS` days.
    inactive: bool,
}
/// An enabled account with no sign-in for this long is listed as inactive.
const INACTIVE_AFTER_DAYS: i32 = 90;
const LAST_SIGN_IN: &str = "(SELECT max(a.recorded_at) FROM audit_events a WHERE a.tenant_id=u.tenant_id AND a.actor_id=u.id AND a.action='session.started')";
pub(crate) async fn users(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org)): Path<(Uuid, Uuid)>,
    Query(q): Query<UserSearch>,
) -> Result<Json<Vec<UserRow>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let subtree = reach(&s.pool, &c, org, &[USERS_READ, USERS_MANAGE]).await?;
    let term = q.q.unwrap_or_default().trim().to_lowercase();
    if term.chars().count() > 200 {
        return Err(invalid("search term too long"));
    }
    let rows = db::raw(&format!("SELECT u.id,u.username,u.email,u.enabled,u.email_verified,extract(epoch FROM {LAST_SIGN_IN})::bigint AS last_sign_in,coalesce(u.enabled AND coalesce({LAST_SIGN_IN},u.created_at)<now()-make_interval(days=>$5),false) AS inactive,coalesce(array_agg(DISTINCT o.name ORDER BY o.name) FILTER (WHERE o.name IS NOT NULL),'{{}}') AS orgs,EXISTS(SELECT 1 FROM action_tokens a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.id AND a.kind='invitation' AND a.expires_at>now()) AS invitation_pending FROM users u LEFT JOIN memberships m ON m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.active LEFT JOIN organizations o ON o.tenant_id=$1 AND o.id=m.organization_id WHERE u.tenant_id=$1 AND u.realm_id=$6 AND (m.organization_id IN (SELECT id FROM organization_reach($1,$2,$3)) OR ($3 AND NOT EXISTS(SELECT 1 FROM memberships m2 WHERE m2.tenant_id=u.tenant_id AND m2.user_id=u.id AND m2.active))) AND ($4='' OR strpos(lower(u.username),$4)>0 OR strpos(lower(coalesce(u.email,'')),$4)>0) GROUP BY u.id ORDER BY u.username LIMIT 200"))
        .bind(c.tenant).bind(org).bind(subtree).bind(&term).bind(INACTIVE_AFTER_DAYS).bind(realm)
        .fetch_all(&s.pool).await.map_err(db_error)?;
    let list = rows
        .into_iter()
        .map(|r| {
            let invitation_pending: bool = r.col("invitation_pending").map_err(db_error)?;
            let inactive: bool = r.col("inactive").map_err(db_error)?;
            Ok(UserRow {
                id: r.col("id").map_err(db_error)?,
                username: r.col("username").map_err(db_error)?,
                email: r.col("email").map_err(db_error)?,
                enabled: r.col("enabled").map_err(db_error)?,
                email_verified: r.col("email_verified").map_err(db_error)?,
                organizations: r.col("orgs").map_err(db_error)?,
                invitation_pending,
                last_sign_in: r.col("last_sign_in").map_err(db_error)?,
                inactive: inactive && !invitation_pending,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Json(list))
}

/// Tenant-local account provisioning from the browser console. The user has an active
/// membership only in the administrator's selected organization, so a delegated admin cannot
/// create an account outside its organizational reach. The verification action is explicit: a
/// realm whose policy does not otherwise require email verification must not accidentally make
/// an invited account usable before its mailbox is proven.
#[derive(Deserialize)]
pub(crate) struct NewUser {
    username: String,
    email: String,
    password: String,
}
pub(crate) async fn create_user(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org)): Path<(Uuid, Uuid)>,
    Json(req): Json<NewUser>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    // Pre-check reach before password hashing/HIBP and email-delivery checks, then re-verify inside
    // the locked transaction so a concurrent role revocation cannot race with user creation.
    reach(&s.pool, &c, org, &[USERS_MANAGE]).await?;
    let username = req.username.trim();
    let email = req.email.trim().to_ascii_lowercase();
    if username.is_empty()
        || username.chars().count() > 200
        || username.chars().any(char::is_control)
        || !flows::valid_email(&email)
    {
        return Err(invalid("invalid user details"));
    }
    security_policy::check_password(
        &s.pool,
        c.tenant,
        None,
        security_policy::PasswordSource::AdminCreated,
        &req.password,
    )
    .await?;
    let password_hash = flows::hash_password(&req.password)?;
    // Fail before making an account visible when email delivery is unavailable.
    crate::email::require_tenant_delivery(&s, c.tenant).await?;
    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    reach(&tx, &c, org, &[USERS_MANAGE]).await?;
    identity_entity::users::Entity::insert(identity_entity::users::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant),
        realm_id: Set(realm),
        username: Set(username.to_owned()),
        email: Set(Some(email.clone())),
        email_verified: Set(false),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    user_credentials::Entity::insert(user_credentials::ActiveModel {
        tenant_id: Set(c.tenant),
        user_id: Set(id),
        password_hash: Set(password_hash),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    memberships::Entity::insert(memberships::ActiveModel {
        tenant_id: Set(c.tenant),
        organization_id: Set(org),
        user_id: Set(id),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    user_required_actions::Entity::insert(user_required_actions::ActiveModel {
        tenant_id: Set(c.tenant),
        user_id: Set(id),
        action: Set("VERIFY_EMAIL".to_owned()),
        completed_at: Set(None),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    let return_to = format!("/realms/{realm}/console/account");
    if let Err(error) =
        recovery::send_onboarding_verification(&s, (c.tenant, id, realm), &email, &return_to).await
    {
        // Do not leave a credentialed but unreachable account when synchronous delivery fails.
        withdraw_account(&s.pool, c.tenant, id).await?;
        return Err(error);
    }
    audit_by(
        &s.pool,
        &c,
        "user.invited",
        id,
        serde_json::json!({"organization_id": org}),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(Created { id })))
}

/// Removes an account created moments ago whose welcome email could not be delivered.
/// Memberships and role assignments do not cascade from users, so they go first.
async fn withdraw_account(pool: &DbPool, tenant: Uuid, user: Uuid) -> Result<(), ApiError> {
    let tx = pool.begin().await.map_err(db_error)?;
    role_assignments::Entity::delete_many()
        .filter(role_assignments::COLUMN.tenant_id.eq(tenant))
        .filter(role_assignments::COLUMN.user_id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    memberships::Entity::delete_many()
        .filter(memberships::COLUMN.tenant_id.eq(tenant))
        .filter(memberships::COLUMN.user_id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    identity_entity::users::Entity::delete_many()
        .filter(identity_entity::users::COLUMN.tenant_id.eq(tenant))
        .filter(identity_entity::users::COLUMN.id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Invitation {
    email: String,
    /// Defaults to the email address.
    #[serde(default)]
    username: Option<String>,
    role_id: Uuid,
    /// `local` (this organization) or `subtree` (it and its sub-organizations).
    #[serde(default = "local_scope")]
    scope: String,
}
fn local_scope() -> String {
    "local".into()
}

/// Invites a person into `org` with a role. The account has no password: the emailed link lets
/// them choose one, which also verifies the address. The inviter must manage users in `org` and
/// be able to delegate the role there (`admin:roles:assign` plus every permission it carries).
pub(crate) async fn invite_user(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org)): Path<(Uuid, Uuid)>,
    Json(req): Json<Invitation>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let email = req.email.trim().to_ascii_lowercase();
    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .unwrap_or(&email)
        .to_owned();
    if username.chars().count() > 200
        || username.chars().any(char::is_control)
        || !flows::valid_email(&email)
    {
        return Err(invalid("invalid user details"));
    }
    if !authz::valid_scope(&req.scope) {
        return Err(invalid("scope must be local or subtree"));
    }
    reach(&s.pool, &c, org, &[USERS_MANAGE]).await?;
    crate::email::require_tenant_delivery(&s, c.tenant).await?;
    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    reach(&tx, &c, org, &[USERS_MANAGE]).await?;
    if !authz::may_delegate(
        &tx,
        c.tenant,
        c.user,
        req.role_id,
        org,
        req.scope == "subtree",
    )
    .await?
    {
        return Err((
            StatusCode::FORBIDDEN,
            "you cannot grant this role in this organization".into(),
        ));
    }
    let organization = identity_entity::organizations::Entity::find()
        .filter(
            identity_entity::organizations::COLUMN
                .tenant_id
                .eq(c.tenant),
        )
        .filter(identity_entity::organizations::COLUMN.id.eq(org))
        .one(&tx)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("organization".into())))?
        .name;
    identity_entity::users::Entity::insert(identity_entity::users::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant),
        realm_id: Set(realm),
        username: Set(username),
        email: Set(Some(email.clone())),
        email_verified: Set(false),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(|e| match db_error(e) {
        (StatusCode::CONFLICT, _) => (
            StatusCode::CONFLICT,
            "a user with this email address or username already exists".into(),
        ),
        other => other,
    })?;
    memberships::Entity::insert(memberships::ActiveModel {
        tenant_id: Set(c.tenant),
        organization_id: Set(org),
        user_id: Set(id),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    let assignment = Uuid::new_v4();
    role_assignments::Entity::insert(role_assignments::ActiveModel {
        id: Set(assignment),
        tenant_id: Set(c.tenant),
        role_id: Set(req.role_id),
        user_id: Set(id),
        organization_id: Set(org),
        scope: Set(req.scope.clone()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let return_to = format!("/realms/{realm}/console/account");
    if let Err(error) =
        recovery::send_invitation(&s, (c.tenant, id, realm), &email, &organization, &return_to)
            .await
    {
        // An invitation that never arrived must not leave an account behind.
        withdraw_account(&s.pool, c.tenant, id).await?;
        return Err(error);
    }
    audit_by(
        &s.pool,
        &c,
        "user.invited",
        id,
        serde_json::json!({"organization_id": org, "role_id": req.role_id, "scope": req.scope,
          "assignment_id": assignment, "method": "invitation"}),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(Created { id })))
}

/// (member of an organization in reach, every membership and grant is in reach)
async fn placement<C: ConnectionTrait>(
    db: &C,
    c: &Caller,
    org: Uuid,
    subtree: bool,
    target: Uuid,
) -> Result<(bool, bool), ApiError> {
    let r = db::raw("WITH reach AS (SELECT id FROM organization_reach($1,$2,$3)), placed AS (SELECT organization_id FROM memberships WHERE tenant_id=$1 AND user_id=$4 AND active UNION SELECT organization_id FROM user_grant_organizations($1,$4)) SELECT (EXISTS(SELECT 1 FROM users u WHERE u.tenant_id=$1 AND u.realm_id=$5 AND u.id=$4) AND (EXISTS(SELECT 1 FROM memberships m WHERE m.tenant_id=$1 AND m.user_id=$4 AND m.active AND m.organization_id IN (SELECT id FROM reach)) OR ($3 AND NOT EXISTS(SELECT 1 FROM memberships m WHERE m.tenant_id=$1 AND m.user_id=$4 AND m.active)))) AS inside, NOT EXISTS(SELECT 1 FROM placed WHERE organization_id NOT IN (SELECT id FROM reach)) AS contained")
        .bind(c.tenant).bind(org).bind(subtree).bind(target).bind(c.realm)
        .fetch_one(db).await.map_err(db_error)?;
    Ok((
        r.col("inside").map_err(db_error)?,
        r.col("contained").map_err(db_error)?,
    ))
}
/// Guard for every action that changes another user.
pub(crate) async fn manageable<C: ConnectionTrait>(
    db: &C,
    c: &Caller,
    org: Uuid,
    target: Uuid,
    permission: &str,
) -> Result<(), ApiError> {
    let subtree = reach(db, c, org, &[permission]).await?;
    if target == c.user {
        return Err((
            StatusCode::FORBIDDEN,
            "manage your own account from the account console".into(),
        ));
    }
    let (inside, contained) = placement(db, c, org, subtree, target).await?;
    if !inside {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    if !contained {
        return Err((
            StatusCode::FORBIDDEN,
            "this user belongs to or holds roles in organizations outside your reach".into(),
        ));
    }
    if !outranks(db, c.tenant, c.user, target).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "this user holds permissions you do not".into(),
        ));
    }
    Ok(())
}

/// True when `actor` holds, at every organization where `target` has grants, each permission
/// `target` holds there, with at least the same reach. An administrator never manages a user
/// who could do something they cannot.
pub(crate) async fn outranks<C: ConnectionTrait>(
    db: &C,
    tenant: Uuid,
    actor: Uuid,
    target: Uuid,
) -> Result<bool, ApiError> {
    let grant_orgs =
        db::raw("SELECT DISTINCT organization_id FROM user_grant_organizations($1,$2)")
            .bind(tenant)
            .bind(target)
            .fetch_all(db)
            .await
            .map_err(db_error)?;
    for g in grant_orgs {
        let g: Uuid = g.col("organization_id").map_err(db_error)?;
        let mine = authz::effective(db, tenant, actor, g).await?;
        let theirs = db::raw("SELECT permission,subtree FROM held_permissions($1,$2,$3)")
            .bind(tenant)
            .bind(target)
            .bind(g)
            .fetch_all(db)
            .await
            .map_err(db_error)?;
        for t in theirs {
            let permission: String = t.col("permission").map_err(db_error)?;
            let wide: bool = t.col("subtree").map_err(db_error)?;
            if !mine
                .iter()
                .any(|m| m.permission == permission && (m.subtree || !wide))
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

#[derive(Serialize)]
pub(crate) struct Assignment {
    id: Uuid,
    role_id: Uuid,
    role: String,
    organization_id: Uuid,
    organization: String,
    scope: String,
}
#[derive(Serialize)]
pub(crate) struct Membership {
    organization_id: Uuid,
    name: String,
}
#[derive(Serialize)]
pub(crate) struct UserDetail {
    id: Uuid,
    username: String,
    email: Option<String>,
    email_verified: bool,
    first_name: Option<String>,
    last_name: Option<String>,
    enabled: bool,
    totp: bool,
    active_sessions: i64,
    required_actions: Vec<String>,
    memberships: Vec<Membership>,
    assignments: Vec<Assignment>,
    linked_providers: Vec<String>,
    user_metadata: serde_json::Value,
    app_metadata: serde_json::Value,
}
pub(crate) async fn user(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<UserDetail>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let subtree = reach(&s.pool, &c, org, &[USERS_READ, USERS_MANAGE]).await?;
    if !placement(&s.pool, &c, org, subtree, target).await?.0 {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    let u = db::raw("SELECT u.username,u.email,u.email_verified,u.first_name,u.last_name,u.enabled,EXISTS(SELECT 1 FROM user_totp t WHERE t.tenant_id=u.tenant_id AND t.user_id=u.id AND t.enabled) AS totp,(SELECT count(*) FROM user_sessions ss WHERE ss.tenant_id=u.tenant_id AND ss.user_id=u.id AND ss.expires_at>now()) AS sessions,ARRAY(SELECT a.action::text FROM user_required_actions a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.id AND a.completed_at IS NULL ORDER BY a.action) AS actions,ARRAY(SELECT p.alias::text FROM external_identity_links l JOIN external_identity_providers p ON p.id=l.provider_id WHERE l.tenant_id=u.tenant_id AND l.user_id=u.id AND l.realm_id=$3 ORDER BY p.alias) AS linked,u.user_metadata,u.app_metadata FROM users u WHERE u.tenant_id=$1 AND u.id=$2")
        .bind(c.tenant).bind(target).bind(c.realm).fetch_one(&s.pool).await.map_err(db_error)?;
    let memberships = db::raw("SELECT o.id,o.name FROM memberships m JOIN organization_reach($1,$2,$3) r ON r.id=m.organization_id JOIN organizations o ON o.tenant_id=$1 AND o.id=m.organization_id WHERE m.tenant_id=$1 AND m.user_id=$4 AND m.active ORDER BY r.depth,o.name")
        .bind(c.tenant).bind(org).bind(subtree).bind(target)
        .fetch_all(&s.pool).await.map_err(db_error)?
        .into_iter()
        .map(|r| Ok(Membership { organization_id: r.col("id").map_err(db_error)?, name: r.col("name").map_err(db_error)? }))
        .collect::<Result<_, ApiError>>()?;
    let assignments = db::raw("SELECT ra.id,ra.role_id,r.name AS role,ra.organization_id,o.name AS organization,ra.scope FROM role_assignments ra JOIN organization_reach($1,$2,$3) x ON x.id=ra.organization_id JOIN roles r ON r.tenant_id=ra.tenant_id AND r.id=ra.role_id JOIN organizations o ON o.tenant_id=ra.tenant_id AND o.id=ra.organization_id WHERE ra.tenant_id=$1 AND ra.user_id=$4 ORDER BY x.depth,o.name,r.name")
        .bind(c.tenant).bind(org).bind(subtree).bind(target)
        .fetch_all(&s.pool).await.map_err(db_error)?
        .into_iter()
        .map(|r| Ok(Assignment {
            id: r.col("id").map_err(db_error)?,
            role_id: r.col("role_id").map_err(db_error)?,
            role: r.col("role").map_err(db_error)?,
            organization_id: r.col("organization_id").map_err(db_error)?,
            organization: r.col("organization").map_err(db_error)?,
            scope: r.col("scope").map_err(db_error)?,
        }))
        .collect::<Result<_, ApiError>>()?;
    Ok(Json(UserDetail {
        id: target,
        username: u.col("username").map_err(db_error)?,
        email: u.col("email").map_err(db_error)?,
        email_verified: u.col("email_verified").map_err(db_error)?,
        first_name: u.col("first_name").map_err(db_error)?,
        last_name: u.col("last_name").map_err(db_error)?,
        enabled: u.col("enabled").map_err(db_error)?,
        totp: u.col("totp").map_err(db_error)?,
        active_sessions: u.col("sessions").map_err(db_error)?,
        required_actions: u.col("actions").map_err(db_error)?,
        memberships,
        assignments,
        linked_providers: u.col("linked").map_err(db_error)?,
        user_metadata: u.col("user_metadata").map_err(db_error)?,
        app_metadata: u.col("app_metadata").map_err(db_error)?,
    }))
}

pub(crate) async fn set_metadata(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
    Json(req): Json<crate::user_metadata::AdminUpdate>,
) -> Result<Json<crate::user_metadata::Metadata>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    manageable(&tx, &c, org, target, USERS_MANAGE).await?;
    crate::user_metadata::admin_store(&tx, &c, target, &req).await?;
    tx.commit().await.map_err(db_error)?;
    crate::user_metadata::read(&s.pool, c.tenant, target)
        .await
        .map(Json)
}

async fn end_all_sessions(tx: &DbTx, tenant: Uuid, user: Uuid) -> Result<(), ApiError> {
    mfa_pending::Entity::delete_many()
        .filter(mfa_pending::COLUMN.tenant_id.eq(tenant))
        .filter(mfa_pending::COLUMN.user_id.eq(user))
        .exec(tx)
        .await
        .map_err(db_error)?;
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.tenant_id.eq(tenant))
        .filter(user_sessions::COLUMN.user_id.eq(user))
        .exec(tx)
        .await
        .map_err(db_error)?;
    db::raw("UPDATE oauth_tokens SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL")
        .bind(tenant).bind(user).execute(tx).await.map_err(db_error)?;
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct Enabled {
    enabled: bool,
}
pub(crate) async fn set_enabled(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
    Json(req): Json<Enabled>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    manageable(&tx, &c, org, target, USERS_MANAGE).await?;
    identity_entity::users::Entity::update_many()
        .col_expr(
            identity_entity::users::Column::Enabled,
            Expr::value(req.enabled),
        )
        .filter(identity_entity::users::COLUMN.tenant_id.eq(c.tenant))
        .filter(identity_entity::users::COLUMN.id.eq(target))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    if !req.enabled {
        end_all_sessions(&tx, c.tenant, target).await?;
    }
    let action = if req.enabled {
        "user.enabled"
    } else {
        "user.disabled"
    };
    audit_by(
        &tx,
        &c,
        action,
        target,
        serde_json::json!({"organization_id": org}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(crate) struct NewAction {
    action: String,
}
pub(crate) async fn require_action(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
    Json(req): Json<NewAction>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    if !required_actions::supported(&req.action) {
        return Err(invalid("unsupported required action"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    manageable(&tx, &c, org, target, USERS_MANAGE).await?;
    db::raw("INSERT INTO user_required_actions(tenant_id,user_id,action,completed_at) VALUES($1,$2,$3,NULL) ON CONFLICT(tenant_id,user_id,action) DO UPDATE SET completed_at=NULL,user_requested=false")
        .bind(c.tenant).bind(target).bind(&req.action).execute(&tx).await.map_err(db_error)?;
    audit_by(
        &tx,
        &c,
        "required_action.assigned",
        target,
        serde_json::json!({"action": req.action, "organization_id": org}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Replace any outstanding email-verification link for an invited user. This is deliberately an
/// administrator action rather than an unauthenticated address lookup: the caller must be able
/// to manage the target in the selected organization, and the response reveals no token.
pub(crate) async fn resend_verification(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    crate::email::require_tenant_delivery(&s, c.tenant).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    manageable(&tx, &c, org, target, USERS_MANAGE).await?;
    let row = identity_entity::users::Entity::find()
        .filter(identity_entity::users::COLUMN.tenant_id.eq(c.tenant))
        .filter(identity_entity::users::COLUMN.id.eq(target))
        .one(&tx)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;
    let email = row
        .email
        .ok_or_else(|| invalid("this user has no email address"))?;
    if row.email_verified {
        return Err(invalid("this email address is already verified"));
    }
    action_tokens::Entity::delete_many()
        .filter(action_tokens::COLUMN.tenant_id.eq(c.tenant))
        .filter(action_tokens::COLUMN.user_id.eq(target))
        .filter(action_tokens::COLUMN.kind.eq("verify_email"))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let return_to = format!("/realms/{realm}/console/account");
    recovery::send_onboarding_verification(&s, (c.tenant, target, realm), &email, &return_to)
        .await?;
    audit_by(
        &s.pool,
        &c,
        "user.verification_resent",
        target,
        serde_json::json!({"organization_id": org}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn end_sessions(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    manageable(&tx, &c, org, target, SESSIONS_MANAGE).await?;
    end_all_sessions(&tx, c.tenant, target).await?;
    audit_by(
        &tx,
        &c,
        "user.sessions_ended",
        target,
        serde_json::json!({"organization_id": org}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub(crate) struct AssignableRole {
    id: Uuid,
    name: String,
    permissions: Vec<String>,
    subtree_allowed: bool,
}
/// Roles the caller could grant at `org`: every permission they carry is held there.
pub(crate) async fn roles(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<AssignableRole>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    in_realm(&s.pool, &c, org).await?;
    let held = authz::effective(&s.pool, c.tenant, c.user, org).await?;
    let find = |p: &str| held.iter().find(|h| h.permission == p);
    let Some(delegate) = find(authz::DELEGATE_PERMISSION) else {
        return Err(forbidden());
    };
    let rows = db::raw("SELECT r.id,r.name,ARRAY(SELECT permission FROM role_permissions_expanded($1,r.id) ORDER BY permission) AS permissions FROM roles r WHERE r.tenant_id=$1 AND r.realm_id=$2 AND r.name<>'Workspace owner' ORDER BY r.name LIMIT 200")
        .bind(c.tenant).bind(c.realm).fetch_all(&s.pool).await.map_err(db_error)?;
    let mut out = Vec::new();
    for r in rows {
        let permissions: Vec<String> = r.col("permissions").map_err(db_error)?;
        if permissions.iter().any(|p| find(p).is_none()) {
            continue;
        }
        let subtree_allowed = delegate.subtree
            && permissions
                .iter()
                .all(|p| find(p).is_some_and(|h| h.subtree));
        out.push(AssignableRole {
            id: r.col("id").map_err(db_error)?,
            name: r.col("name").map_err(db_error)?,
            permissions,
            subtree_allowed,
        });
    }
    Ok(Json(out))
}

#[derive(Serialize)]
pub(crate) struct Created {
    id: Uuid,
}
pub(crate) async fn grant(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<authz::DelegatedAssignment>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    in_realm(&tx, &c, req.organization_id).await?;
    let id = authz::delegate_tx(&tx, c.tenant, c.user, &req).await?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(Created { id })))
}
pub(crate) async fn revoke(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, assignment)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    let here = role_assignments::Entity::find()
        .filter(role_assignments::COLUMN.tenant_id.eq(c.tenant))
        .filter(role_assignments::COLUMN.realm_id.eq(c.realm))
        .filter(role_assignments::COLUMN.id.eq(assignment))
        .one(&tx)
        .await
        .map_err(db_error)?
        .is_some();
    if !here {
        return Err((StatusCode::NOT_FOUND, "assignment not found".into()));
    }
    authz::delegated_revoke_tx(&tx, c.tenant, c.user, assignment).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum OrganizationChange {
    Create { name: String },
    Rename { name: String },
    Move { parent_id: Uuid },
    Delete { confirm_name: String },
}

pub(crate) async fn organization_lifecycle(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org)): Path<(Uuid, Uuid)>,
    Json(change): Json<OrganizationChange>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    // Match the hierarchy trigger's lock order before taking any organization row locks.
    db::raw("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text,173))")
        .bind(c.tenant)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let destination = match &change {
        OrganizationChange::Move { parent_id } => *parent_id,
        _ => org,
    };
    in_realm(&tx, &c, org).await?;
    in_realm(&tx, &c, destination).await?;
    let authorized: bool = db::raw(
        "SELECT NOT EXISTS(SELECT 1 FROM unnest(ARRAY[$3::uuid,$4::uuid]) AS targets(id)
         WHERE NOT EXISTS(SELECT 1 FROM effective_permissions($1,$2,targets.id)
                          WHERE permission='admin:organizations:manage' AND subtree))",
    )
    .bind(c.tenant)
    .bind(c.user)
    .bind(org)
    .bind(destination)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;
    if !authorized {
        return Err(forbidden());
    }
    let normalize_name = |name: String| {
        let name = name.trim();
        if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
            Err(invalid("invalid organization name"))
        } else {
            Ok(name.to_owned())
        }
    };
    let unavailable = || {
        (
            StatusCode::CONFLICT,
            "organization cannot be changed in its current state".into(),
        )
    };
    let (id, action, details, status) = match change {
        OrganizationChange::Create { name } => {
            let name = normalize_name(name)?;
            let id = db::raw(
                "INSERT INTO organizations(tenant_id,parent_id,name) VALUES($1,$2,$3) RETURNING id",
            )
            .bind(c.tenant)
            .bind(org)
            .bind(&name)
            .fetch_scalar_one(&tx)
            .await
            .map_err(db_error)?;
            (
                id,
                "organization.created",
                serde_json::json!({"parent_id": org}),
                StatusCode::CREATED,
            )
        }
        OrganizationChange::Rename { name } => {
            let name = normalize_name(name)?;
            let changed = db::raw("UPDATE organizations SET name=$3 WHERE tenant_id=$1 AND id=$2")
                .bind(c.tenant)
                .bind(org)
                .bind(name)
                .execute(&tx)
                .await
                .map_err(db_error)?;
            if changed != 1 {
                return Err(unavailable());
            }
            (
                org,
                "organization.renamed",
                serde_json::json!({}),
                StatusCode::OK,
            )
        }
        OrganizationChange::Move { parent_id } => {
            let changed = db::raw("UPDATE organizations SET parent_id=$3 WHERE tenant_id=$1 AND id=$2 AND parent_id IS NOT NULL AND parent_id<>$3")
                .bind(c.tenant).bind(org).bind(parent_id).execute(&tx).await.map_err(db_error)?;
            if changed != 1 {
                return Err(unavailable());
            }
            (
                org,
                "organization.moved",
                serde_json::json!({"parent_id": parent_id}),
                StatusCode::OK,
            )
        }
        OrganizationChange::Delete { confirm_name } => {
            let changed = db::raw(
                "DELETE FROM organizations o WHERE o.tenant_id=$1 AND o.id=$2 AND o.name=$3 AND o.parent_id IS NOT NULL
                 AND NOT EXISTS(SELECT 1 FROM organizations child WHERE child.tenant_id=$1 AND child.parent_id=o.id)
                 AND NOT EXISTS(SELECT 1 FROM memberships m WHERE m.tenant_id=$1 AND m.organization_id=o.id)
                 AND NOT EXISTS(SELECT 1 FROM role_assignments a WHERE a.tenant_id=$1 AND a.organization_id=o.id)
                 AND NOT EXISTS(SELECT 1 FROM group_role_assignments a WHERE a.tenant_id=$1 AND a.organization_id=o.id)",
            ).bind(c.tenant).bind(org).bind(confirm_name).execute(&tx).await.map_err(db_error)?;
            if changed != 1 {
                return Err(unavailable());
            }
            (
                org,
                "organization.deleted",
                serde_json::json!({}),
                StatusCode::OK,
            )
        }
    };
    audit_user(&tx, c.tenant, c.user, action, id, details).await?;
    tx.commit().await.map_err(db_error)?;
    Ok((status, Json(Created { id })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MembershipTransfer {
    destination_organization_id: Uuid,
    expected_source_organization_id: Uuid,
}

pub(crate) async fn transfer_membership(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, source, target)): Path<(Uuid, Uuid, Uuid)>,
    Json(req): Json<MembershipTransfer>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    db::raw("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text,173))")
        .bind(c.tenant)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let source = if req.expected_source_organization_id == source {
        source
    } else {
        reach(
            &tx,
            &c,
            req.expected_source_organization_id,
            &[USERS_MANAGE],
        )
        .await?;
        req.expected_source_organization_id
    };
    if req.destination_organization_id == source || target == c.user {
        return Err(invalid("invalid membership transfer"));
    }
    manageable(&tx, &c, source, target, USERS_MANAGE).await?;
    reach(&tx, &c, req.destination_organization_id, &[USERS_MANAGE]).await?;

    let moved = db::raw(
        "INSERT INTO memberships(tenant_id,realm_id,organization_id,user_id)
         SELECT $1,u.realm_id,o.id,u.id FROM users u
         JOIN organizations o ON o.tenant_id=u.tenant_id AND o.realm_id=u.realm_id AND o.id=$2
         WHERE u.tenant_id=$1 AND u.id=$3 AND u.enabled
         ON CONFLICT (tenant_id,realm_id,organization_id,user_id) DO UPDATE SET active=true",
    )
    .bind(c.tenant)
    .bind(req.destination_organization_id)
    .bind(target)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    if moved != 1 {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }

    db::raw(
        "INSERT INTO role_assignments(id, tenant_id, realm_id, role_id, user_id, organization_id, scope)
         SELECT gen_random_uuid(), ra.tenant_id, ra.realm_id, ra.role_id, ra.user_id, $1, ra.scope
         FROM role_assignments ra
         WHERE ra.tenant_id = $2 AND ra.organization_id = $3 AND ra.user_id = $4
         ON CONFLICT (tenant_id, realm_id, role_id, user_id, organization_id, scope) DO NOTHING",
    )
    .bind(req.destination_organization_id)
    .bind(c.tenant)
    .bind(source)
    .bind(target)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    let result = db::raw(
        "DELETE FROM memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND active",
    )
    .bind(c.tenant)
    .bind(source)
    .bind(target)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    if result != 1 {
        return Err((
            StatusCode::CONFLICT,
            "membership changed; refresh before retrying".into(),
        ));
    }

    db::raw(
        "DELETE FROM role_assignments WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3",
    )
    .bind(c.tenant)
    .bind(source)
    .bind(target)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    audit_user(
        &tx,
        c.tenant,
        c.user,
        "membership.transferred",
        target,
        serde_json::json!({
            "from_organization_id": source,
            "to_organization_id": req.destination_organization_id
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddMembership {
    pub organization_id: Option<Uuid>,
}

pub(crate) async fn add_membership(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
    Json(req): Json<AddMembership>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let target_org = req.organization_id.unwrap_or(org);
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    db::raw("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text,173))")
        .bind(c.tenant)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    reach(&tx, &c, target_org, &[USERS_MANAGE]).await?;
    manageable(&tx, &c, org, target, USERS_MANAGE).await?;

    let done = db::raw(
        "INSERT INTO memberships(tenant_id,realm_id,organization_id,user_id,active)
         SELECT $1,u.realm_id,o.id,u.id,true FROM users u
         JOIN organizations o ON o.tenant_id=u.tenant_id AND o.realm_id=u.realm_id AND o.id=$2
         WHERE u.tenant_id=$1 AND u.id=$3 AND u.enabled
         ON CONFLICT (tenant_id,realm_id,organization_id,user_id) DO UPDATE SET active=true",
    )
    .bind(c.tenant)
    .bind(target_org)
    .bind(target)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    if done == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            "user or organization not found".into(),
        ));
    }

    audit_user(
        &tx,
        c.tenant,
        c.user,
        "membership.created",
        target,
        serde_json::json!({ "organization_id": target_org }),
    )
    .await?;

    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::CREATED)
}

pub(crate) async fn remove_membership(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    remove_membership_internal(&s, &headers, &method, realm, org, org, target).await
}

pub(crate) async fn remove_target_membership(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target, target_org)): Path<(Uuid, Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    remove_membership_internal(&s, &headers, &method, realm, org, target_org, target).await
}

async fn remove_membership_internal(
    s: &AppState,
    headers: &HeaderMap,
    method: &Method,
    realm: Uuid,
    route_org: Uuid,
    target_org: Uuid,
    target: Uuid,
) -> Result<StatusCode, ApiError> {
    let c = caller(s, headers, method, realm).await?;
    if target == c.user {
        return Err((
            StatusCode::FORBIDDEN,
            "cannot remove yourself from organization".into(),
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    db::raw("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text,173))")
        .bind(c.tenant)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    reach(&tx, &c, target_org, &[USERS_MANAGE]).await?;
    manageable(&tx, &c, route_org, target, USERS_MANAGE).await?;

    let is_owner: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM role_assignments ra JOIN roles r ON r.tenant_id=ra.tenant_id AND r.id=ra.role_id WHERE ra.tenant_id=$1 AND ra.user_id=$2 AND r.name='Workspace owner')",
    )
    .bind(c.tenant)
    .bind(target)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;

    let is_root_org: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM organizations WHERE tenant_id=$1 AND realm_id=$2 AND id=$3 AND parent_id IS NULL)",
    )
    .bind(c.tenant)
    .bind(realm)
    .bind(target_org)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;

    if is_owner && is_root_org {
        return Err((
            StatusCode::FORBIDDEN,
            "cannot remove workspace owner from root organization".into(),
        ));
    }

    let result = db::raw(
        "DELETE FROM memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND active",
    )
    .bind(c.tenant)
    .bind(target_org)
    .bind(target)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    if result == 0 {
        return Err((StatusCode::NOT_FOUND, "membership not found".into()));
    }

    db::raw(
        "DELETE FROM role_assignments WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3",
    )
    .bind(c.tenant)
    .bind(target_org)
    .bind(target)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    audit_user(
        &tx,
        c.tenant,
        c.user,
        "membership.removed",
        target,
        serde_json::json!({ "organization_id": target_org }),
    )
    .await?;

    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn delete_user(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, user_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    if user_id == c.user {
        return Err((
            StatusCode::FORBIDDEN,
            "cannot delete your own account".into(),
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    manageable(&tx, &c, org, user_id, USERS_MANAGE).await?;

    let is_owner: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM role_assignments ra JOIN roles r ON r.tenant_id=ra.tenant_id AND r.id=ra.role_id WHERE ra.tenant_id=$1 AND ra.user_id=$2 AND r.name='Workspace owner')",
    )
    .bind(c.tenant)
    .bind(user_id)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;

    if is_owner {
        return Err((
            StatusCode::FORBIDDEN,
            "cannot delete workspace owner".into(),
        ));
    }

    for statement in [
        "DELETE FROM role_assignments WHERE tenant_id=$1 AND user_id=$2",
        "DELETE FROM group_members WHERE tenant_id=$1 AND user_id=$2",
        "DELETE FROM memberships WHERE tenant_id=$1 AND user_id=$2",
        "DELETE FROM users WHERE tenant_id=$1 AND id=$2",
    ] {
        db::raw(statement)
            .bind(c.tenant)
            .bind(user_id)
            .execute(&tx)
            .await
            .map_err(db_error)?;
    }

    audit_by(
        &tx,
        &c,
        "user.deleted",
        user_id,
        serde_json::json!({ "organization_id": org }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub(crate) struct PermissionCatalogItem {
    pub permission: String,
    pub category: String,
    pub description: String,
}

pub(crate) async fn permissions_catalog(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<PermissionCatalogItem>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let standard = [
        (
            "admin:users:read",
            "Users",
            "Read users and their organization memberships",
        ),
        (
            "admin:users:manage",
            "Users",
            "Create, edit, enable/disable and manage users",
        ),
        (
            "admin:roles:assign",
            "Roles",
            "Assign and delegate roles to users in organization reach",
        ),
        (
            "admin:sessions:manage",
            "Sessions",
            "Inspect and terminate active sign-in sessions",
        ),
        (
            "admin:organizations:manage",
            "Organizations",
            "Create, rename, move and manage organizations",
        ),
        (
            "admin:realms:manage",
            "Realms",
            "Manage environment realm settings and life cycle",
        ),
        (
            "admin:authentication:manage",
            "Authentication",
            "Configure authentication flows, policies and MFA",
        ),
        (
            "admin:applications:manage",
            "Applications",
            "Register and manage applications and client credentials",
        ),
        (
            "admin:environments:promote",
            "Environments",
            "Promote configurations across workspace environments",
        ),
        (
            "admin:audit:read",
            "Audit",
            "View security events and administrative audit logs",
        ),
        (
            "admin:branding:manage",
            "Branding",
            "Configure custom login branding and visual appearance",
        ),
        (
            "admin:subscription:read",
            "Subscription",
            "View billing, subscription tiers and usage metrics",
        ),
        (
            "admin:subscription:request",
            "Subscription",
            "Request plan changes and manage billing preferences",
        ),
    ];

    let mut map: std::collections::BTreeMap<String, PermissionCatalogItem> =
        std::collections::BTreeMap::new();
    for (p, cat, desc) in standard {
        map.insert(
            p.to_string(),
            PermissionCatalogItem {
                permission: p.to_string(),
                category: cat.to_string(),
                description: desc.to_string(),
            },
        );
    }

    let defined = db::raw(
        "SELECT name,description FROM app_permissions WHERE tenant_id=$1 AND realm_id=$2 AND enabled",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    for r in defined {
        let name: String = r.col("name").map_err(db_error)?;
        map.insert(
            name.clone(),
            PermissionCatalogItem {
                permission: name,
                category: "Application".to_string(),
                description: r.col("description").map_err(db_error)?,
            },
        );
    }

    let rows: Vec<String> = db::raw(
        "SELECT DISTINCT permission FROM role_permissions WHERE tenant_id=$1 AND realm_id=$2 ORDER BY permission",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .fetch_scalar_all(&s.pool)
    .await
    .map_err(db_error)?;

    for perm in rows {
        if !map.contains_key(&perm) {
            let cat = if let Some(prefix) = perm.split(':').next() {
                prefix.to_string()
            } else {
                "Custom".to_string()
            };
            map.insert(
                perm.clone(),
                PermissionCatalogItem {
                    permission: perm,
                    category: cat,
                    description: "Custom role permission".to_string(),
                },
            );
        }
    }

    Ok(Json(map.into_values().collect()))
}

async fn may_manage_roles<C: ConnectionTrait>(db: &C, c: &Caller) -> Result<(), ApiError> {
    let ok: bool = db::raw(
        "SELECT EXISTS(
           SELECT 1 FROM organizations o
           CROSS JOIN LATERAL effective_permissions($1,$2,o.id) p
           WHERE o.tenant_id=$1 AND o.realm_id=$3
             AND p.permission IN ('admin:roles:assign', 'admin:realms:manage')
         ) OR EXISTS (
           SELECT 1 FROM role_assignments ra
           JOIN roles r ON r.tenant_id=ra.tenant_id AND r.id=ra.role_id
           WHERE ra.tenant_id=$1 AND ra.user_id=$2 AND (r.name='Workspace owner' OR r.workspace_operator)
         )",
    )
    .bind(c.tenant)
    .bind(c.user)
    .bind(c.realm)
    .fetch_scalar_one(db)
    .await
    .map_err(db_error)?;

    if ok { Ok(()) } else { Err(forbidden()) }
}

pub(crate) fn validate_role_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
        return Err(invalid("invalid role name"));
    }
    if name == "Workspace owner" {
        return Err(invalid("reserved role name"));
    }
    Ok(name.to_string())
}

pub(crate) fn validate_permission_name(perm: &str) -> Result<String, ApiError> {
    let p = perm.trim();
    if p.is_empty() || p.len() > 200 || p.chars().any(char::is_control) {
        return Err(invalid("invalid permission"));
    }
    Ok(p.to_string())
}

#[derive(Serialize)]
pub(crate) struct RoleSummary {
    pub id: Uuid,
    pub name: String,
    pub is_system: bool,
    pub permissions: Vec<String>,
    pub assigned_users_count: i64,
}

pub(crate) async fn all_roles(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<RoleSummary>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let rows = db::raw(
        "SELECT r.id, r.name,
                (r.name = 'Workspace owner' OR r.workspace_operator) AS is_system,
                ARRAY(SELECT permission FROM role_permissions_expanded($1, r.id) ORDER BY permission) AS permissions,
                COALESCE((SELECT count(DISTINCT ra.user_id) FROM role_assignments ra WHERE ra.tenant_id=$1 AND ra.realm_id=$2 AND ra.role_id=r.id), 0)::bigint AS assigned_users_count
         FROM roles r
         WHERE r.tenant_id=$1 AND r.realm_id=$2
         ORDER BY (r.name = 'Workspace owner' OR r.workspace_operator) DESC, r.name ASC LIMIT 500",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(RoleSummary {
            id: r.col("id").map_err(db_error)?,
            name: r.col("name").map_err(db_error)?,
            is_system: r.col("is_system").map_err(db_error)?,
            permissions: r.col("permissions").map_err(db_error)?,
            assigned_users_count: r.col("assigned_users_count").map_err(db_error)?,
        });
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub(crate) struct CreateRolePayload {
    pub name: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

pub(crate) async fn create_role(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateRolePayload>,
) -> Result<(StatusCode, Json<RoleSummary>), ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let name = validate_role_name(&req.name)?;
    for p in &req.permissions {
        validate_permission_name(p)?;
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;
    refuse_disabled(&tx, &c, &req.permissions).await?;

    let exists: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND lower(name)=lower($3))",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(&name)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;

    if exists {
        return Err((
            StatusCode::CONFLICT,
            "a role with this name already exists".into(),
        ));
    }

    let id = Uuid::new_v4();

    db::raw(
        "INSERT INTO roles(id, tenant_id, realm_id, name, workspace_operator) VALUES($1, $2, $3, $4, false)",
    )
    .bind(id)
    .bind(c.tenant)
    .bind(c.realm)
    .bind(&name)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    let mut assigned_perms = Vec::new();
    for p in req.permissions {
        let p_trimmed = p.trim().to_string();
        if !assigned_perms.contains(&p_trimmed) {
            db::raw(
                "INSERT INTO role_permissions(tenant_id, realm_id, role_id, permission) VALUES($1, $2, $3, $4)",
            )
            .bind(c.tenant)
            .bind(c.realm)
            .bind(id)
            .bind(&p_trimmed)
            .execute(&tx)
            .await
            .map_err(db_error)?;
            assigned_perms.push(p_trimmed);
        }
    }

    audit_by(
        &tx,
        &c,
        "role.created",
        id,
        serde_json::json!({ "name": name, "permissions": assigned_perms }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;

    Ok((
        StatusCode::CREATED,
        Json(RoleSummary {
            id,
            name,
            is_system: false,
            permissions: assigned_perms,
            assigned_users_count: 0,
        }),
    ))
}

#[derive(Serialize)]
pub(crate) struct RoleUserAssignment {
    pub id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub email: Option<String>,
    pub organization_id: Uuid,
    pub organization_name: String,
    pub scope: String,
}

#[derive(Serialize)]
pub(crate) struct RoleDetail {
    pub id: Uuid,
    pub name: String,
    pub is_system: bool,
    pub permissions: Vec<String>,
    pub assignments: Vec<RoleUserAssignment>,
}

pub(crate) async fn role_detail(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, role_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RoleDetail>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let role_row = db::raw(
        "SELECT id, name, (name='Workspace owner' OR workspace_operator) AS is_system,
                ARRAY(SELECT permission FROM role_permissions_expanded($1, id) ORDER BY permission) AS permissions
         FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND id=$3",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(role_id)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?;

    let Some(r) = role_row else {
        return Err((StatusCode::NOT_FOUND, "role not found".into()));
    };

    let assign_rows = db::raw(
        "SELECT ra.id, ra.user_id, u.username, u.email, ra.organization_id, o.name AS organization_name, ra.scope
         FROM role_assignments ra
         JOIN users u ON u.tenant_id=ra.tenant_id AND u.realm_id=ra.realm_id AND u.id=ra.user_id
         JOIN organizations o ON o.tenant_id=ra.tenant_id AND o.realm_id=ra.realm_id AND o.id=ra.organization_id
         WHERE ra.tenant_id=$1 AND ra.realm_id=$2 AND ra.role_id=$3
         ORDER BY u.username ASC LIMIT 200",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(role_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;

    let mut assignments = Vec::with_capacity(assign_rows.len());
    for row in assign_rows {
        assignments.push(RoleUserAssignment {
            id: row.col("id").map_err(db_error)?,
            user_id: row.col("user_id").map_err(db_error)?,
            username: row.col("username").map_err(db_error)?,
            email: row.col("email").map_err(db_error)?,
            organization_id: row.col("organization_id").map_err(db_error)?,
            organization_name: row.col("organization_name").map_err(db_error)?,
            scope: row.col("scope").map_err(db_error)?,
        });
    }

    Ok(Json(RoleDetail {
        id: r.col("id").map_err(db_error)?,
        name: r.col("name").map_err(db_error)?,
        is_system: r.col("is_system").map_err(db_error)?,
        permissions: r.col("permissions").map_err(db_error)?,
        assignments,
    }))
}

#[derive(Deserialize)]
pub(crate) struct SetPermissionsPayload {
    pub permissions: Vec<String>,
}

pub(crate) async fn update_role_permissions(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, role_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<SetPermissionsPayload>,
) -> Result<Json<RoleSummary>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    for p in &req.permissions {
        validate_permission_name(p)?;
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;

    let role = db::raw("SELECT id, name, (name='Workspace owner' OR workspace_operator) AS is_system FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
        .bind(c.tenant).bind(c.realm).bind(role_id)
        .fetch_optional(&tx).await.map_err(db_error)?;

    let Some(r) = role else {
        return Err((StatusCode::NOT_FOUND, "role not found".into()));
    };
    let is_system: bool = r.col("is_system").map_err(db_error)?;
    let role_name: String = r.col("name").map_err(db_error)?;
    if is_system {
        return Err((
            StatusCode::FORBIDDEN,
            "cannot modify system role permissions".into(),
        ));
    }

    refuse_disabled(&tx, &c, &req.permissions).await?;

    db::raw("DELETE FROM role_permissions WHERE tenant_id=$1 AND realm_id=$2 AND role_id=$3")
        .bind(c.tenant)
        .bind(c.realm)
        .bind(role_id)
        .execute(&tx)
        .await
        .map_err(db_error)?;

    let mut assigned = Vec::new();
    for p in req.permissions {
        let p_trimmed = p.trim().to_string();
        if !assigned.contains(&p_trimmed) {
            db::raw(
                "INSERT INTO role_permissions(tenant_id, realm_id, role_id, permission) VALUES($1, $2, $3, $4)",
            )
            .bind(c.tenant)
            .bind(c.realm)
            .bind(role_id)
            .bind(&p_trimmed)
            .execute(&tx)
            .await
            .map_err(db_error)?;
            assigned.push(p_trimmed);
        }
    }

    audit_by(
        &tx,
        &c,
        "role.permissions_updated",
        role_id,
        serde_json::json!({ "role": role_name, "permissions": assigned }),
    )
    .await?;

    let count: i64 = db::raw(
        "SELECT count(DISTINCT user_id) FROM role_assignments WHERE tenant_id=$1 AND realm_id=$2 AND role_id=$3",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(role_id)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(RoleSummary {
        id: role_id,
        name: role_name,
        is_system: false,
        permissions: assigned,
        assigned_users_count: count,
    }))
}

#[derive(Deserialize)]
pub(crate) struct AddPermissionPayload {
    pub permission: String,
}

pub(crate) async fn add_role_permission(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, role_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<AddPermissionPayload>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let p_trimmed = validate_permission_name(&req.permission)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;
    refuse_disabled(&tx, &c, std::slice::from_ref(&p_trimmed)).await?;
    let is_system: bool = db::raw(
        "SELECT (name='Workspace owner' OR workspace_operator) FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND id=$3",
    )
    .bind(c.tenant).bind(c.realm).bind(role_id)
    .fetch_scalar_optional(&tx).await.map_err(db_error)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "role not found".into()))?;

    if is_system {
        return Err((
            StatusCode::FORBIDDEN,
            "cannot modify system role permissions".into(),
        ));
    }

    db::raw(
        "INSERT INTO role_permissions(tenant_id, realm_id, role_id, permission) VALUES($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(role_id)
    .bind(&p_trimmed)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    audit_by(
        &tx,
        &c,
        "role.permission_added",
        role_id,
        serde_json::json!({ "permission": p_trimmed }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;

    Ok(StatusCode::OK)
}

pub(crate) async fn remove_role_permission(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, role_id, permission)): Path<(Uuid, Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;

    let is_system: bool = db::raw(
        "SELECT (name='Workspace owner' OR workspace_operator) FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND id=$3",
    )
    .bind(c.tenant).bind(c.realm).bind(role_id)
    .fetch_scalar_optional(&tx).await.map_err(db_error)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "role not found".into()))?;

    if is_system {
        return Err((
            StatusCode::FORBIDDEN,
            "cannot modify system role permissions".into(),
        ));
    }

    db::raw(
        "DELETE FROM role_permissions WHERE tenant_id=$1 AND realm_id=$2 AND role_id=$3 AND permission=$4",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(role_id)
    .bind(&permission)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    audit_by(
        &tx,
        &c,
        "role.permission_removed",
        role_id,
        serde_json::json!({ "permission": permission }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;

    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn delete_role(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, role_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;

    let role = db::raw("SELECT name, (name='Workspace owner' OR workspace_operator) AS is_system FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
        .bind(c.tenant).bind(c.realm).bind(role_id)
        .fetch_optional(&tx).await.map_err(db_error)?;

    let Some(r) = role else {
        return Err((StatusCode::NOT_FOUND, "role not found".into()));
    };
    let is_system: bool = r.col("is_system").map_err(db_error)?;
    let role_name: String = r.col("name").map_err(db_error)?;
    if is_system {
        return Err((StatusCode::FORBIDDEN, "cannot delete system role".into()));
    }

    db::raw("DELETE FROM role_assignments WHERE tenant_id=$1 AND realm_id=$2 AND role_id=$3")
        .bind(c.tenant)
        .bind(c.realm)
        .bind(role_id)
        .execute(&tx)
        .await
        .map_err(db_error)?;

    db::raw("DELETE FROM group_role_assignments WHERE tenant_id=$1 AND realm_id=$2 AND role_id=$3")
        .bind(c.tenant)
        .bind(c.realm)
        .bind(role_id)
        .execute(&tx)
        .await
        .map_err(db_error)?;

    db::raw(
        "DELETE FROM role_composites WHERE tenant_id=$1 AND (parent_role_id=$2 OR child_role_id=$2)",
    )
    .bind(c.tenant)
    .bind(role_id)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    db::raw("DELETE FROM role_permissions WHERE tenant_id=$1 AND realm_id=$2 AND role_id=$3")
        .bind(c.tenant)
        .bind(c.realm)
        .bind(role_id)
        .execute(&tx)
        .await
        .map_err(db_error)?;

    db::raw("DELETE FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
        .bind(c.tenant)
        .bind(c.realm)
        .bind(role_id)
        .execute(&tx)
        .await
        .map_err(db_error)?;

    audit_by(
        &tx,
        &c,
        "role.deleted",
        role_id,
        serde_json::json!({ "name": role_name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;

    Ok(StatusCode::NO_CONTENT)
}

/// Editable account fields. An omitted field is left as it is; an empty name clears it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserUpdate {
    username: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
}
/// Edits another user's sign-in name, address and display name. A changed address is no longer
/// verified, and links already mailed to the old one stop working.
pub(crate) async fn update_user(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
    Json(req): Json<UserUpdate>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    manageable(&tx, &c, org, target, USERS_MANAGE).await?;
    let now = db::raw(
        "SELECT username,email,first_name,last_name FROM users WHERE tenant_id=$1 AND id=$2",
    )
    .bind(c.tenant)
    .bind(target)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".into()))?;
    let old_username: String = now.col("username").map_err(db_error)?;
    let old_email: Option<String> = now.col("email").map_err(db_error)?;
    let old_first: Option<String> = now.col("first_name").map_err(db_error)?;
    let old_last: Option<String> = now.col("last_name").map_err(db_error)?;

    let username = match req.username.as_deref().map(str::trim) {
        None => old_username.clone(),
        Some(u) if u.is_empty() || u.chars().count() > 200 || u.chars().any(char::is_control) => {
            return Err(invalid("invalid username"));
        }
        Some(u) => u.to_owned(),
    };
    let email = match req.email.as_deref().map(str::trim) {
        None => old_email.clone(),
        Some("") => None,
        Some(e) => {
            let e = e.to_ascii_lowercase();
            if !flows::valid_email(&e) {
                return Err(invalid("invalid email address"));
            }
            Some(e)
        }
    };
    let first = match req.first_name.as_deref() {
        None => old_first.clone(),
        some => flows::clean_name(some)?,
    };
    let last = match req.last_name.as_deref() {
        None => old_last.clone(),
        some => flows::clean_name(some)?,
    };
    let email_changed =
        email.as_deref().map(str::to_lowercase) != old_email.as_deref().map(str::to_lowercase);
    let mut fields = Vec::new();
    if username != old_username {
        fields.push("username");
    }
    if email_changed {
        fields.push("email");
    }
    if first != old_first {
        fields.push("first_name");
    }
    if last != old_last {
        fields.push("last_name");
    }
    if fields.is_empty() {
        return Ok(StatusCode::NO_CONTENT);
    }

    db::raw("UPDATE users SET username=$3,email=$4,email_verified=(email_verified AND NOT $5),first_name=$6,last_name=$7 WHERE tenant_id=$1 AND id=$2")
        .bind(c.tenant).bind(target).bind(&username).bind(&email).bind(email_changed).bind(&first).bind(&last)
        .execute(&tx).await.map_err(|e| match db_error(e) {
            (StatusCode::CONFLICT, _) => (
                StatusCode::CONFLICT,
                "username or email address already in use".into(),
            ),
            other => other,
        })?;
    if email_changed {
        // A reset, verification or invitation link mailed to the old address must not act on
        // the account once the address is someone else's.
        db::raw("DELETE FROM action_tokens WHERE tenant_id=$1 AND user_id=$2")
            .bind(c.tenant)
            .bind(target)
            .execute(&tx)
            .await
            .map_err(db_error)?;
    }
    // Field names only: the values are personal data.
    audit_by(
        &tx,
        &c,
        "user.updated",
        target,
        serde_json::json!({"organization_id": org, "fields": fields}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verified {
    verified: bool,
}
/// An administrator vouches for (or withdraws) a user's email address without the emailed
/// link. Recorded in the audit log with the acting administrator.
pub(crate) async fn set_email_verified(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
    Json(req): Json<Verified>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    manageable(&tx, &c, org, target, USERS_MANAGE).await?;
    let has_email: bool =
        db::raw("SELECT email IS NOT NULL FROM users WHERE tenant_id=$1 AND id=$2")
            .bind(c.tenant)
            .bind(target)
            .fetch_scalar_optional(&tx)
            .await
            .map_err(db_error)?
            .ok_or_else(|| (StatusCode::NOT_FOUND, "user not found".into()))?;
    if req.verified && !has_email {
        return Err(invalid("this user has no email address to verify"));
    }
    db::raw("UPDATE users SET email_verified=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(c.tenant)
        .bind(target)
        .bind(req.verified)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    if req.verified {
        db::raw("UPDATE user_required_actions SET completed_at=now() WHERE tenant_id=$1 AND user_id=$2 AND action='VERIFY_EMAIL' AND completed_at IS NULL")
            .bind(c.tenant).bind(target).execute(&tx).await.map_err(db_error)?;
    }
    let action = if req.verified {
        "user.email_verified_by_admin"
    } else {
        "user.email_unverified_by_admin"
    };
    audit_by(
        &tx,
        &c,
        action,
        target,
        serde_json::json!({"organization_id": org}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoleUpdate {
    name: String,
}
pub(crate) async fn update_role(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, role_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<RoleUpdate>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let name = validate_role_name(&req.name)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;
    let role = db::raw("SELECT name, (name='Workspace owner' OR workspace_operator) AS is_system FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
        .bind(c.tenant).bind(c.realm).bind(role_id)
        .fetch_optional(&tx).await.map_err(db_error)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "role not found".into()))?;
    if role.col::<bool>("is_system").map_err(db_error)? {
        return Err((StatusCode::FORBIDDEN, "cannot rename system role".into()));
    }
    let previous: String = role.col("name").map_err(db_error)?;
    let taken: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND realm_id=$2 AND lower(name)=lower($3) AND id<>$4)",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(&name)
    .bind(role_id)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;
    if taken {
        return Err((
            StatusCode::CONFLICT,
            "a role with this name already exists".into(),
        ));
    }
    db::raw("UPDATE roles SET name=$4 WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
        .bind(c.tenant)
        .bind(c.realm)
        .bind(role_id)
        .bind(&name)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_by(
        &tx,
        &c,
        "role.renamed",
        role_id,
        serde_json::json!({ "from": previous, "to": name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Application permission names are lower-case identifiers such as `orders:read`. The `admin`
/// namespace belongs to the built-in console permissions and cannot be defined by a tenant.
pub(crate) fn validate_app_permission_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    let allowed = |ch: char| ch.is_ascii_lowercase() || ch.is_ascii_digit();
    let ok = !name.is_empty()
        && name.len() <= 100
        && name.chars().next().is_some_and(allowed)
        && name
            .chars()
            .all(|ch| allowed(ch) || matches!(ch, '.' | '_' | ':' | '-'));
    if !ok {
        return Err(invalid(
            "permission names use lower-case letters, digits and . _ : - (at most 100 characters)",
        ));
    }
    if name == "admin" || name.starts_with("admin:") {
        return Err(invalid("the admin: namespace is reserved"));
    }
    Ok(name.to_owned())
}
fn clean_description(v: &str) -> Result<String, ApiError> {
    let v = v.trim();
    if v.chars().count() > 500 || v.chars().any(char::is_control) {
        return Err(invalid("invalid description"));
    }
    Ok(v.to_owned())
}
/// Refuses to put a disabled application permission on a role.
async fn refuse_disabled<C: ConnectionTrait>(
    db: &C,
    c: &Caller,
    names: &[String],
) -> Result<(), ApiError> {
    let names: Vec<String> = names.iter().map(|n| n.trim().to_owned()).collect();
    let disabled: bool = db::raw(
        "SELECT EXISTS(SELECT 1 FROM app_permissions WHERE tenant_id=$1 AND realm_id=$2 AND NOT enabled AND name=ANY($3))",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(&names)
    .fetch_scalar_one(db)
    .await
    .map_err(db_error)?;
    if disabled {
        return Err(invalid("a disabled permission cannot be assigned"));
    }
    Ok(())
}

#[derive(Serialize)]
pub(crate) struct AppPermission {
    id: Uuid,
    name: String,
    description: String,
    enabled: bool,
    /// Roles in this environment that list the permission.
    roles: i64,
}
const APP_PERMISSION: &str = "SELECT p.id,p.name,p.description,p.enabled,(SELECT count(*) FROM role_permissions rp WHERE rp.tenant_id=p.tenant_id AND rp.realm_id=p.realm_id AND rp.permission=p.name) AS roles FROM app_permissions p WHERE p.tenant_id=$1 AND p.realm_id=$2";
fn app_permission(r: DbRow) -> Result<AppPermission, ApiError> {
    Ok(AppPermission {
        id: r.col("id").map_err(db_error)?,
        name: r.col("name").map_err(db_error)?,
        description: r.col("description").map_err(db_error)?,
        enabled: r.col("enabled").map_err(db_error)?,
        roles: r.col("roles").map_err(db_error)?,
    })
}
async fn app_permission_by_id<C: ConnectionTrait>(
    db: &C,
    c: &Caller,
    id: Uuid,
) -> Result<AppPermission, ApiError> {
    db::raw(&format!("{APP_PERMISSION} AND p.id=$3"))
        .bind(c.tenant)
        .bind(c.realm)
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(db_error)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "permission not found".into()))
        .and_then(app_permission)
}

pub(crate) async fn app_permissions(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<AppPermission>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    may_manage_roles(&s.pool, &c).await?;
    db::raw(&format!("{APP_PERMISSION} ORDER BY p.name LIMIT 1000"))
        .bind(c.tenant)
        .bind(c.realm)
        .fetch_all(&s.pool)
        .await
        .map_err(db_error)?
        .into_iter()
        .map(app_permission)
        .collect::<Result<_, _>>()
        .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewAppPermission {
    name: String,
    #[serde(default)]
    description: String,
}
pub(crate) async fn create_app_permission(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<NewAppPermission>,
) -> Result<(StatusCode, Json<AppPermission>), ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let name = validate_app_permission_name(&req.name)?;
    let description = clean_description(&req.description)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;
    let id: Uuid = db::raw(
        "INSERT INTO app_permissions(tenant_id,realm_id,name,description) VALUES($1,$2,$3,$4) RETURNING id",
    )
    .bind(c.tenant)
    .bind(c.realm)
    .bind(&name)
    .bind(&description)
    .fetch_scalar_one(&tx)
    .await
    .map_err(|e| match db_error(e) {
        (StatusCode::CONFLICT, _) => (
            StatusCode::CONFLICT,
            "a permission with this name already exists".into(),
        ),
        other => other,
    })?;
    audit_by(
        &tx,
        &c,
        "permission.created",
        id,
        serde_json::json!({ "name": name }),
    )
    .await?;
    let created = app_permission_by_id(&tx, &c, id).await?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// The name is the identifier applications check, so it cannot change after creation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AppPermissionUpdate {
    description: Option<String>,
    enabled: Option<bool>,
}
pub(crate) async fn update_app_permission(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
    Json(req): Json<AppPermissionUpdate>,
) -> Result<Json<AppPermission>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;
    let before = app_permission_by_id(&tx, &c, id).await?;
    let description = match req.description.as_deref() {
        Some(d) => clean_description(d)?,
        None => before.description.clone(),
    };
    let enabled = req.enabled.unwrap_or(before.enabled);
    db::raw("UPDATE app_permissions SET description=$4,enabled=$5,updated_at=now() WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
        .bind(c.tenant).bind(c.realm).bind(id).bind(&description).bind(enabled)
        .execute(&tx).await.map_err(db_error)?;
    if enabled != before.enabled {
        let action = if enabled {
            "permission.enabled"
        } else {
            "permission.disabled"
        };
        audit_by(
            &tx,
            &c,
            action,
            id,
            serde_json::json!({ "name": before.name }),
        )
        .await?;
    }
    if description != before.description {
        audit_by(
            &tx,
            &c,
            "permission.updated",
            id,
            serde_json::json!({ "name": before.name }),
        )
        .await?;
    }
    let updated = app_permission_by_id(&tx, &c, id).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(updated))
}

/// Deleting a permission also takes it off every role that lists it.
pub(crate) async fn delete_app_permission(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    may_manage_roles(&tx, &c).await?;
    let before = app_permission_by_id(&tx, &c, id).await?;
    db::raw("DELETE FROM role_permissions WHERE tenant_id=$1 AND realm_id=$2 AND permission=$3")
        .bind(c.tenant)
        .bind(c.realm)
        .bind(&before.name)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    db::raw("DELETE FROM app_permissions WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
        .bind(c.tenant)
        .bind(c.realm)
        .bind(id)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_by(
        &tx,
        &c,
        "permission.deleted",
        id,
        serde_json::json!({ "name": before.name, "roles": before.roles }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_role_name() {
        assert_eq!(
            validate_role_name("  Security Auditor  ").unwrap(),
            "Security Auditor"
        );
        assert!(validate_role_name("").is_err());
        assert!(validate_role_name("   ").is_err());
        assert!(validate_role_name("Workspace owner").is_err());
        assert!(validate_role_name(&"a".repeat(201)).is_err());
        assert!(validate_role_name("Role\x00Bad").is_err());
        assert!(validate_role_name("Role\nNewline").is_err());
    }

    #[test]
    fn validates_app_permission_name() {
        assert_eq!(
            validate_app_permission_name(" orders:read ").unwrap(),
            "orders:read"
        );
        assert!(validate_app_permission_name("reports.export_v2-beta").is_ok());
        for bad in [
            "",
            "admin",
            "admin:users:manage",
            "Orders:read",
            ":orders",
            "orders read",
            "orders/read",
        ] {
            assert!(validate_app_permission_name(bad).is_err(), "{bad}");
        }
        assert!(validate_app_permission_name(&"p".repeat(101)).is_err());
    }

    #[test]
    fn validates_permission_name() {
        assert_eq!(
            validate_permission_name(" admin:users:read ").unwrap(),
            "admin:users:read"
        );
        assert_eq!(
            validate_permission_name("custom:reports:export").unwrap(),
            "custom:reports:export"
        );
        assert!(validate_permission_name("").is_err());
        assert!(validate_permission_name("   ").is_err());
        assert!(validate_permission_name(&"p".repeat(201)).is_err());
        assert!(validate_permission_name("admin:\x00read").is_err());
        assert!(validate_permission_name("admin:\nread").is_err());
    }

    #[test]
    fn role_payload_serde() {
        let json =
            r#"{"name":"Support Tier 1","permissions":["admin:users:read","admin:audit:read"]}"#;
        let payload: CreateRolePayload = serde_json::from_str(json).unwrap();
        assert_eq!(payload.name, "Support Tier 1");
        assert_eq!(payload.permissions.len(), 2);
    }

    #[test]
    fn role_summary_and_detail_serialization() {
        let id = Uuid::new_v4();
        let summary = RoleSummary {
            id,
            name: "Custom Role".into(),
            is_system: false,
            permissions: vec!["admin:users:read".into()],
            assigned_users_count: 5,
        };
        let val = serde_json::to_value(&summary).unwrap();
        assert_eq!(val["name"], "Custom Role");
        assert_eq!(val["is_system"], false);
        assert_eq!(val["assigned_users_count"], 5);

        let detail = RoleDetail {
            id,
            name: "Custom Role".into(),
            is_system: false,
            permissions: vec!["admin:users:read".into()],
            assignments: vec![RoleUserAssignment {
                id: Uuid::new_v4(),
                user_id: Uuid::new_v4(),
                username: "alice".into(),
                email: Some("alice@example.com".into()),
                organization_id: Uuid::new_v4(),
                organization_name: "Acme Corp".into(),
                scope: "local".into(),
            }],
        };
        let dval = serde_json::to_value(&detail).unwrap();
        assert_eq!(dval["assignments"][0]["username"], "alice");
        assert_eq!(dval["assignments"][0]["scope"], "local");

        let catalog_item = PermissionCatalogItem {
            permission: "admin:users:manage".into(),
            category: "Users".into(),
            description: "Manage users".into(),
        };
        let cval = serde_json::to_value(&catalog_item).unwrap();
        assert_eq!(cval["category"], "Users");
    }

    #[test]
    fn membership_transfer_and_add_serde() {
        let source = Uuid::new_v4();
        let dest = Uuid::new_v4();
        let json = format!(
            r#"{{"expected_source_organization_id":"{}","destination_organization_id":"{}"}}"#,
            source, dest
        );
        let transfer: MembershipTransfer = serde_json::from_str(&json).unwrap();
        assert_eq!(transfer.expected_source_organization_id, source);
        assert_eq!(transfer.destination_organization_id, dest);

        let add_json = format!(r#"{{"organization_id":"{}"}}"#, dest);
        let add: AddMembership = serde_json::from_str(&add_json).unwrap();
        assert_eq!(add.organization_id, Some(dest));

        let add_empty: AddMembership = serde_json::from_str("{}").unwrap();
        assert_eq!(add_empty.organization_id, None);
    }
}
