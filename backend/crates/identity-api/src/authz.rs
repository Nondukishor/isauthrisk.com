//! Groups, composite roles, effective access and delegated role administration.
//! Every decision is computed by the `effective_permissions` SQL function (migration 0019).
use super::*;
use crate::db::RowExt;
use axum::extract::Query;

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
    crate::db::raw(
        "INSERT INTO groups(id,tenant_id,parent_id,name,realm_id) VALUES($1,$2,$3,$4,$5)",
    )
    .bind(id)
    .bind(req.tenant_id)
    .bind(req.parent_id)
    .bind(name)
    .bind(req.realm_id)
    .execute(&s.pool)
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
    let done = crate::db::raw("UPDATE groups SET parent_id=$1 WHERE id=$2 AND tenant_id=$3")
        .bind(req.parent_id)
        .bind(id)
        .bind(req.tenant_id)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    if done == 0 {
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
    crate::db::raw("INSERT INTO group_members(tenant_id,group_id,user_id) VALUES($1,$2,$3)")
        .bind(req.tenant_id)
        .bind(req.group_id)
        .bind(req.user_id)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(StatusCode::CREATED)
}
pub(super) async fn remove_group_member(
    State(s): State<Shared>,
    Json(req): Json<GroupMember>,
) -> Result<StatusCode, ApiError> {
    crate::db::raw("DELETE FROM group_members WHERE tenant_id=$1 AND group_id=$2 AND user_id=$3")
        .bind(req.tenant_id)
        .bind(req.group_id)
        .bind(req.user_id)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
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
    // Composite tenant foreign keys reject a group, role or organization from another tenant.
    crate::db::raw("INSERT INTO group_role_assignments(tenant_id,group_id,role_id,organization_id,scope) VALUES($1,$2,$3,$4,$5)")
        .bind(req.tenant_id).bind(req.group_id).bind(req.role_id).bind(req.organization_id).bind(&req.scope)
        .execute(&s.pool).await.map_err(db_error)?;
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
    // The composite trigger rejects self-reference and any edge that would create a cycle.
    crate::db::raw("INSERT INTO role_composites(tenant_id,role_id,child_role_id) VALUES($1,$2,$3)")
        .bind(req.tenant_id)
        .bind(req.role_id)
        .bind(req.child_role_id)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(StatusCode::CREATED)
}

#[derive(Serialize)]
pub(super) struct EffectivePermission {
    pub(super) permission: String,
    pub(super) subtree: bool,
}
pub(super) async fn effective(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    user: Uuid,
    org: Uuid,
) -> Result<Vec<EffectivePermission>, ApiError> {
    let rows = crate::db::raw(
        "SELECT permission,subtree FROM effective_permissions($1,$2,$3) ORDER BY permission",
    )
    .bind(tenant)
    .bind(user)
    .bind(org)
    .fetch_all(pool)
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

pub(super) async fn allowed(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    user: Uuid,
    org: Uuid,
    permission: &str,
) -> Result<bool, ApiError> {
    let row = crate::db::raw(
        "SELECT EXISTS(SELECT 1 FROM effective_permissions($1,$2,$3) WHERE permission=$4) AS allowed",
    )
    .bind(tenant)
    .bind(user)
    .bind(org)
    .bind(permission)
    .fetch_one(pool)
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
pub(super) async fn may_delegate(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    caller: Uuid,
    role: Uuid,
    org: Uuid,
    subtree: bool,
) -> Result<bool, ApiError> {
    let held = effective(pool, tenant, caller, org).await?;
    let holds = |permission: &str| {
        held.iter()
            .any(|p| p.permission == permission && (!subtree || p.subtree))
    };
    if !holds(DELEGATE_PERMISSION) {
        return Ok(false);
    }
    let role_exists =
        crate::db::raw("SELECT 1 FROM roles r JOIN organizations o ON o.tenant_id=r.tenant_id AND o.realm_id=r.realm_id WHERE r.tenant_id=$1 AND r.id=$2 AND o.id=$3 AND r.name<>'Workspace owner' AND NOT r.workspace_operator")
            .bind(tenant)
            .bind(role)
            .bind(org)
            .fetch_optional(pool)
            .await
            .map_err(db_error)?
            .is_some();
    if !role_exists {
        return Ok(false);
    }
    let granted = crate::db::raw("SELECT permission FROM role_permissions_expanded($1,$2)")
        .bind(tenant)
        .bind(role)
        .fetch_all(pool)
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
/// Shared by the bearer API and the admin console.
pub(super) async fn delegate(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    caller: Uuid,
    req: &DelegatedAssignment,
) -> Result<Uuid, ApiError> {
    if !valid_scope(&req.scope) {
        return Err(invalid("invalid scope"));
    }
    let subtree = req.scope == "subtree";
    if !may_delegate(
        pool,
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
    let tx = pool.begin().await.map_err(db_error)?;
    let id = Uuid::new_v4();
    let done=crate::db::raw("INSERT INTO role_assignments(id,tenant_id,role_id,user_id,organization_id,scope) SELECT $1,$2,r.id,u.id,m.organization_id,$6 FROM roles r JOIN users u ON u.tenant_id=r.tenant_id AND u.realm_id=r.realm_id JOIN memberships m ON m.tenant_id=u.tenant_id AND m.realm_id=u.realm_id AND m.user_id=u.id WHERE r.id=$3 AND u.id=$4 AND m.organization_id=$5 AND r.tenant_id=$2 AND m.active AND u.enabled")
        .bind(id).bind(tenant).bind(req.role_id).bind(req.user_id).bind(req.organization_id).bind(&req.scope)
        .execute(&tx).await.map_err(db_error)?;
    if done == 0 {
        return Err(denied());
    }
    crate::db::raw("INSERT INTO audit_events(tenant_id,actor_kind,actor_id,action,resource_id,details) VALUES($1,'user',$2,'role.delegated_assignment',$3,$4)")
        .bind(tenant).bind(caller).bind(req.user_id)
        .bind(serde_json::json!({"assignment_id": id, "role_id": req.role_id, "organization_id": req.organization_id, "scope": req.scope}))
        .execute(&tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(id)
}
/// Revocation mirrors granting: only someone who could create the assignment may remove it.
pub(super) async fn delegated_revoke(
    pool: &crate::db::DbPool,
    tenant: Uuid,
    caller: Uuid,
    assignment: Uuid,
) -> Result<(), ApiError> {
    let row = crate::db::raw("SELECT role_id,user_id,organization_id,scope FROM role_assignments WHERE tenant_id=$1 AND id=$2")
        .bind(tenant).bind(assignment).fetch_optional(pool).await.map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "assignment not found".into()))?;
    let scope: String = row.col("scope").map_err(db_error)?;
    let user: Uuid = row.col("user_id").map_err(db_error)?;
    if !may_delegate(
        pool,
        tenant,
        caller,
        row.col("role_id").map_err(db_error)?,
        row.col("organization_id").map_err(db_error)?,
        scope == "subtree",
    )
    .await?
    {
        return Err(denied());
    }
    let tx = pool.begin().await.map_err(db_error)?;
    let result = crate::db::raw("DELETE FROM role_assignments WHERE tenant_id=$1 AND id=$2")
        .bind(tenant)
        .bind(assignment)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    if result != 1 {
        return Err((StatusCode::NOT_FOUND, "assignment not found".into()));
    }
    crate::db::raw("INSERT INTO audit_events(tenant_id,actor_kind,actor_id,action,resource_id,details) VALUES($1,'user',$2,'role.delegated_revocation',$3,$4)")
        .bind(tenant).bind(caller).bind(user).bind(serde_json::json!({"assignment_id": assignment}))
        .execute(&tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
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
    let row = crate::db::raw("SELECT acr FROM user_sessions WHERE token_hash=$1")
        .bind(&session_hash)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::UNAUTHORIZED, "invalid session".into()))?;
    let acr: String = row.col("acr").map_err(db_error)?;
    let realms = crate::db::raw("SELECT id FROM realms WHERE tenant_id=$1 AND enabled ORDER BY id")
        .bind(tenant)
        .fetch_all(&s.pool)
        .await
        .map_err(db_error)?;
    if realms.is_empty()
        && crate::db::raw(
            "SELECT EXISTS(SELECT 1 FROM user_required_actions WHERE tenant_id=$1 AND user_id=$2 AND completed_at IS NULL)",
        )
        .bind(tenant)
        .bind(caller)
        .fetch_scalar_one::<bool, _>(&s.pool)
        .await
        .map_err(db_error)?
    {
        return Err((
            StatusCode::FORBIDDEN,
            "authentication flow must be completed before delegated administration".into(),
        ));
    }
    for row in realms {
        let realm: Uuid = row.col("id").map_err(db_error)?;
        if flows::gate(&s.pool, realm, tenant, caller, &acr).await? != flows::Gate::Open {
            return Err((
                StatusCode::FORBIDDEN,
                "authentication flow must be completed before delegated administration".into(),
            ));
        }
    }
    delegate(&s.pool, tenant, caller, &req).await?;
    Ok(StatusCode::CREATED)
}
