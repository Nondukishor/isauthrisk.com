//! Groups, composite roles, effective access and delegated role administration.
//! Every decision is computed by the `effective_permissions` SQL function (migration 0019).
use super::*;
use crate::db::{self, DbPool, RowExt};
use axum::extract::Query;
use identity_entity::{
    audit_events, group_members, group_role_assignments, groups, realms, role_assignments,
    role_composites, user_required_actions, user_sessions,
};
use sea_orm::sea_query::Expr;
use sea_orm::{ActiveValue::NotSet, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set};

/// Serializes tenant-level authorization checks and mutations (`176`) ahead of any
/// organization (`173`), group (`174`), composite (`175`), or audit (`4109114`) locks.
pub(crate) async fn lock_tenant_authz(tx: &DbTx, tenant: Uuid) -> Result<(), ApiError> {
    db::raw("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 176))")
        .bind(tenant)
        .execute(tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

pub(super) fn valid_scope(scope: &str) -> bool {
    scope == "local" || scope == "subtree"
}
fn denied() -> ApiError {
    (StatusCode::FORBIDDEN, "assignment not permitted".into())
}

#[derive(Deserialize)]
pub(super) struct CreateGroup {
    tenant_id: Uuid,
    /// Environment to create this in; defaults to the tenant's first Development realm.
    realm_id: Option<Uuid>,
    parent_id: Option<Uuid>,
    name: String,
}
#[derive(Serialize)]
pub(super) struct Group {
    id: Uuid,
    tenant_id: Uuid,
    parent_id: Option<Uuid>,
    name: String,
}
pub(super) async fn create_group(
    State(s): State<Shared>,
    Json(req): Json<CreateGroup>,
) -> Result<(StatusCode, Json<Group>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(invalid("invalid group name"));
    }
    let id = Uuid::new_v4();
    groups::Entity::insert(groups::ActiveModel {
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
    audit(&s.pool, req.tenant_id, "group.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(Group {
            id,
            tenant_id: req.tenant_id,
            parent_id: req.parent_id,
            name: name.into(),
        }),
    ))
}

#[derive(Deserialize)]
pub(super) struct MoveGroup {
    tenant_id: Uuid,
    parent_id: Option<Uuid>,
}
pub(super) async fn move_group(
    Path(id): Path<Uuid>,
    State(s): State<Shared>,
    Json(req): Json<MoveGroup>,
) -> Result<StatusCode, ApiError> {
    // The group hierarchy trigger rejects cycles and cross-tenant parents.
    let done = groups::Entity::update_many()
        .col_expr(groups::Column::ParentId, Expr::value(req.parent_id))
        .filter(groups::COLUMN.id.eq(id))
        .filter(groups::COLUMN.tenant_id.eq(req.tenant_id))
        .exec(&s.pool)
        .await
        .map_err(db_error)?;
    if done.rows_affected == 0 {
        return Err((StatusCode::NOT_FOUND, "group not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct GroupMember {
    tenant_id: Uuid,
    group_id: Uuid,
    user_id: Uuid,
}
pub(super) async fn add_group_member(
    State(s): State<Shared>,
    Json(req): Json<GroupMember>,
) -> Result<StatusCode, ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    lock_tenant_authz(&tx, req.tenant_id).await?;
    group_members::Entity::insert(group_members::ActiveModel {
        tenant_id: Set(req.tenant_id),
        group_id: Set(req.group_id),
        user_id: Set(req.user_id),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::CREATED)
}
pub(super) async fn remove_group_member(
    State(s): State<Shared>,
    Json(req): Json<GroupMember>,
) -> Result<StatusCode, ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    lock_tenant_authz(&tx, req.tenant_id).await?;
    group_members::Entity::delete_many()
        .filter(group_members::COLUMN.tenant_id.eq(req.tenant_id))
        .filter(group_members::COLUMN.group_id.eq(req.group_id))
        .filter(group_members::COLUMN.user_id.eq(req.user_id))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct GroupRoleAssignment {
    tenant_id: Uuid,
    group_id: Uuid,
    role_id: Uuid,
    organization_id: Uuid,
    scope: String,
}
pub(super) async fn assign_group_role(
    State(s): State<Shared>,
    Json(req): Json<GroupRoleAssignment>,
) -> Result<StatusCode, ApiError> {
    if !valid_scope(&req.scope) {
        return Err(invalid("invalid scope"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    lock_tenant_authz(&tx, req.tenant_id).await?;
    // Composite tenant foreign keys reject a group, role or organization from another tenant.
    group_role_assignments::Entity::insert(group_role_assignments::ActiveModel {
        tenant_id: Set(req.tenant_id),
        group_id: Set(req.group_id),
        role_id: Set(req.role_id),
        organization_id: Set(req.organization_id),
        scope: Set(req.scope),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
pub(super) struct RoleComposite {
    tenant_id: Uuid,
    role_id: Uuid,
    child_role_id: Uuid,
}
pub(super) async fn add_role_composite(
    State(s): State<Shared>,
    Json(req): Json<RoleComposite>,
) -> Result<StatusCode, ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    lock_tenant_authz(&tx, req.tenant_id).await?;
    // The composite trigger rejects self-reference and any edge that would create a cycle.
    role_composites::Entity::insert(role_composites::ActiveModel {
        tenant_id: Set(req.tenant_id),
        role_id: Set(req.role_id),
        child_role_id: Set(req.child_role_id),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::CREATED)
}

#[derive(Serialize)]
pub(super) struct EffectivePermission {
    pub(super) permission: String,
    pub(super) subtree: bool,
}
pub(super) async fn effective<C: ConnectionTrait>(
    db: &C,
    tenant: Uuid,
    user: Uuid,
    org: Uuid,
) -> Result<Vec<EffectivePermission>, ApiError> {
    let rows = db::raw(
        "SELECT permission,subtree FROM effective_permissions($1,$2,$3) ORDER BY permission",
    )
    .bind(tenant)
    .bind(user)
    .bind(org)
    .fetch_all(db)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            Ok(EffectivePermission {
                permission: r.col("permission").map_err(db_error)?,
                subtree: r.col("subtree").map_err(db_error)?,
            })
        })
        .collect()
}

#[derive(Deserialize)]
pub(super) struct EffectiveQuery {
    organization_id: Uuid,
}
#[derive(Serialize)]
pub(super) struct EffectiveAccess {
    permissions: Vec<EffectivePermission>,
}
pub(super) async fn effective_access(
    Path((tenant, user)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Query(q): Query<EffectiveQuery>,
) -> Result<Json<EffectiveAccess>, ApiError> {
    Ok(Json(EffectiveAccess {
        permissions: effective(&s.pool, tenant, user, q.organization_id).await?,
    }))
}

pub(super) async fn allowed<C: ConnectionTrait>(
    db: &C,
    tenant: Uuid,
    user: Uuid,
    org: Uuid,
    permission: &str,
) -> Result<bool, ApiError> {
    let row = db::raw(
        "SELECT EXISTS(SELECT 1 FROM effective_permissions($1,$2,$3) WHERE permission=$4) AS allowed",
    )
    .bind(tenant)
    .bind(user)
    .bind(org)
    .bind(permission)
    .fetch_one(db)
    .await
    .map_err(db_error)?;
    row.col("allowed").map_err(db_error)
}

/// Permission a user needs to delegate role assignments within their organizational reach.
pub(super) const DELEGATE_PERMISSION: &str = "admin:roles:assign";

#[derive(Deserialize)]
pub(super) struct DelegatedAssignment {
    pub(super) user_id: Uuid,
    pub(super) role_id: Uuid,
    pub(super) organization_id: Uuid,
    pub(super) scope: String,
}
/// Whether `caller` may grant or revoke `role` at `org` with the given scope: they must hold
/// `admin:roles:assign` there, every permission the role carries (composites expanded), and
/// subtree reach for a subtree-scoped assignment.
pub(super) async fn may_delegate<C: ConnectionTrait>(
    db: &C,
    tenant: Uuid,
    caller: Uuid,
    role: Uuid,
    org: Uuid,
    subtree: bool,
) -> Result<bool, ApiError> {
    let held = effective(db, tenant, caller, org).await?;
    let holds = |permission: &str| {
        held.iter()
            .any(|p| p.permission == permission && (!subtree || p.subtree))
    };
    if !holds(DELEGATE_PERMISSION) {
        return Ok(false);
    }
    let role_exists =
        db::raw("SELECT 1 FROM roles r JOIN organizations o ON o.tenant_id=r.tenant_id AND o.realm_id=r.realm_id WHERE r.tenant_id=$1 AND r.id=$2 AND o.id=$3 AND r.name<>'Workspace owner' AND NOT r.workspace_operator")
            .bind(tenant)
            .bind(role)
            .bind(org)
            .fetch_optional(db)
            .await
            .map_err(db_error)?
            .is_some();
    if !role_exists {
        return Ok(false);
    }
    let granted = db::raw("SELECT permission FROM role_permissions_expanded($1,$2)")
        .bind(tenant)
        .bind(role)
        .fetch_all(db)
        .await
        .map_err(db_error)?;
    for row in &granted {
        let permission: String = row.col("permission").map_err(db_error)?;
        if !holds(&permission) {
            return Ok(false);
        }
    }
    Ok(true)
}
/// Runs inside an already-locked tenant authorization transaction.
pub(super) async fn delegate_tx(
    tx: &DbTx,
    tenant: Uuid,
    caller: Uuid,
    req: &DelegatedAssignment,
) -> Result<Uuid, ApiError> {
    if !valid_scope(&req.scope) {
        return Err(invalid("invalid scope"));
    }
    let subtree = req.scope == "subtree";
    if !may_delegate(
        tx,
        tenant,
        caller,
        req.role_id,
        req.organization_id,
        subtree,
    )
    .await?
    {
        return Err(denied());
    }
    // Same requirements as administrative assignment: tenant match, enabled user, active membership.
    let id = Uuid::new_v4();
    let done=db::raw("INSERT INTO role_assignments(id,tenant_id,role_id,user_id,organization_id,scope) SELECT $1,$2,r.id,u.id,m.organization_id,$6 FROM roles r JOIN users u ON u.tenant_id=r.tenant_id AND u.realm_id=r.realm_id JOIN memberships m ON m.tenant_id=u.tenant_id AND m.realm_id=u.realm_id AND m.user_id=u.id WHERE r.id=$3 AND u.id=$4 AND m.organization_id=$5 AND r.tenant_id=$2 AND m.active AND u.enabled")
        .bind(id).bind(tenant).bind(req.role_id).bind(req.user_id).bind(req.organization_id).bind(&req.scope)
        .execute(tx).await.map_err(db_error)?;
    if done == 0 {
        return Err(denied());
    }
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("user".into()),
        actor_id: Set(Some(caller)),
        action: Set("role.delegated_assignment".into()),
        resource_id: Set(Some(req.user_id)),
        details: Set(serde_json::json!({"assignment_id": id, "role_id": req.role_id, "organization_id": req.organization_id, "scope": req.scope})),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    Ok(id)
}
/// Shared by the bearer API and the admin console.
pub(super) async fn delegate(
    pool: &DbPool,
    tenant: Uuid,
    caller: Uuid,
    req: &DelegatedAssignment,
) -> Result<Uuid, ApiError> {
    if !valid_scope(&req.scope) {
        return Err(invalid("invalid scope"));
    }
    let tx = pool.begin().await.map_err(db_error)?;
    lock_tenant_authz(&tx, tenant).await?;
    let id = delegate_tx(&tx, tenant, caller, req).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(id)
}
/// Revocation runs inside an already-locked tenant authorization transaction.
pub(super) async fn delegated_revoke_tx(
    tx: &DbTx,
    tenant: Uuid,
    caller: Uuid,
    assignment: Uuid,
) -> Result<(), ApiError> {
    let row = role_assignments::Entity::find()
        .filter(role_assignments::COLUMN.tenant_id.eq(tenant))
        .filter(role_assignments::COLUMN.id.eq(assignment))
        .one(tx)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "assignment not found".into()))?;
    if !may_delegate(
        tx,
        tenant,
        caller,
        row.role_id,
        row.organization_id,
        row.scope == "subtree",
    )
    .await?
    {
        return Err(denied());
    }
    let result = role_assignments::Entity::delete_many()
        .filter(role_assignments::COLUMN.tenant_id.eq(tenant))
        .filter(role_assignments::COLUMN.id.eq(assignment))
        .exec(tx)
        .await
        .map_err(db_error)?;
    if result.rows_affected != 1 {
        return Err((StatusCode::NOT_FOUND, "assignment not found".into()));
    }
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("user".into()),
        actor_id: Set(Some(caller)),
        action: Set("role.delegated_revocation".into()),
        resource_id: Set(Some(row.user_id)),
        details: Set(serde_json::json!({"assignment_id": assignment})),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    Ok(())
}
/// A signed-in user assigns a role within their own reach.
pub(super) async fn delegated_assign(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<DelegatedAssignment>,
) -> Result<StatusCode, ApiError> {
    let (tenant, caller, session_hash) = session_identity(&s, &headers).await?;
    crate::impersonation::reject_impersonated(&s, &session_hash).await?;
    let session = user_sessions::Entity::find()
        .filter(user_sessions::COLUMN.token_hash.eq(session_hash))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::UNAUTHORIZED, "invalid session".into()))?;
    let acr = session.acr;
    let realms = realms::Entity::find()
        .filter(realms::COLUMN.tenant_id.eq(tenant))
        .filter(realms::COLUMN.enabled.eq(true))
        .order_by_asc(realms::Column::Id)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    if realms.is_empty()
        && user_required_actions::Entity::find()
            .filter(user_required_actions::COLUMN.tenant_id.eq(tenant))
            .filter(user_required_actions::COLUMN.user_id.eq(caller))
            .filter(user_required_actions::COLUMN.completed_at.is_null())
            .one(&s.pool)
            .await
            .map_err(db_error)?
            .is_some()
    {
        return Err((
            StatusCode::FORBIDDEN,
            "authentication flow must be completed before delegated administration".into(),
        ));
    }
    for row in realms {
        if flows::gate(&s.pool, row.id, tenant, caller, &acr).await? != flows::Gate::Open {
            return Err((
                StatusCode::FORBIDDEN,
                "authentication flow must be completed before delegated administration".into(),
            ));
        }
    }
    delegate(&s.pool, tenant, caller, &req).await?;
    Ok(StatusCode::CREATED)
}
