use crate::audit_user;
use crate::buyer::owner;
use crate::db::{self, RowExt};
use crate::*;
use axum::http::Method;
use identity_entity::{authz_permissions, authz_policies, authz_resources, authz_scopes, users};
use sea_orm::{EntityTrait, QueryFilter, QueryOrder, Set};
use std::collections::HashSet;

#[derive(Serialize)]
pub(crate) struct AuthzResource {
    id: Uuid,
    name: String,
    uri: Option<String>,
    resource_type: Option<String>,
    attributes: serde_json::Value,
}

#[derive(Deserialize)]
pub(crate) struct CreateResource {
    name: String,
    uri: Option<String>,
    resource_type: Option<String>,
    #[serde(default)]
    attributes: serde_json::Value,
}

#[derive(Serialize)]
pub(crate) struct AuthzScope {
    id: Uuid,
    name: String,
    display_name: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct CreateScope {
    name: String,
    display_name: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct AuthzPolicy {
    id: Uuid,
    name: String,
    policy_type: String,
    logic: String,
    config: serde_json::Value,
}

#[derive(Deserialize)]
pub(crate) struct CreatePolicy {
    name: String,
    policy_type: String,
    #[serde(default = "default_logic")]
    logic: String,
    config: serde_json::Value,
}

fn default_logic() -> String {
    "positive".to_owned()
}

#[derive(Serialize)]
pub(crate) struct AuthzPermission {
    id: Uuid,
    name: String,
    resource_id: Option<Uuid>,
    scope_id: Option<Uuid>,
    policy_id: Uuid,
    decision_strategy: String,
}

#[derive(Deserialize)]
pub(crate) struct CreatePermission {
    name: String,
    resource_id: Option<Uuid>,
    scope_id: Option<Uuid>,
    policy_id: Uuid,
    #[serde(default = "default_strategy")]
    decision_strategy: String,
}

fn default_strategy() -> String {
    "unanimous".to_owned()
}

#[derive(Deserialize)]
pub(crate) struct EvaluateRequest {
    user_id: Uuid,
    resource: String,
    scope: Option<String>,
    #[serde(default)]
    context_attributes: serde_json::Map<String, serde_json::Value>,
}

#[derive(Serialize)]
pub(crate) struct EvaluateResponse {
    decision: &'static str,
    matched_permissions: Vec<String>,
}

fn valid_name(v: &str) -> Result<&str, ApiError> {
    let t = v.trim();
    if t.is_empty() || t.len() > 120 {
        return Err(invalid("name must be 1..=120 characters"));
    }
    Ok(t)
}

pub(crate) async fn list_resources(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<AuthzResource>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let rows = authz_resources::Entity::find()
        .filter(authz_resources::COLUMN.tenant_id.eq(c.tenant))
        .filter(authz_resources::COLUMN.realm_id.eq(realm))
        .order_by_asc(authz_resources::Column::Name)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| AuthzResource {
                id: r.id,
                name: r.name,
                uri: r.uri,
                resource_type: r.resource_type,
                attributes: r.attributes,
            })
            .collect(),
    ))
}

pub(crate) async fn create_resource(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateResource>,
) -> Result<(StatusCode, Json<AuthzResource>), ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let name = valid_name(&req.name)?;
    let attrs = if req.attributes.is_null() {
        serde_json::json!({})
    } else if req.attributes.is_object() {
        req.attributes
    } else {
        return Err(invalid("resource attributes must be a JSON object"));
    };
    let tx = s.pool.begin().await.map_err(db_error)?;
    let id = Uuid::new_v4();
    authz_resources::Entity::insert(authz_resources::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant),
        realm_id: Set(realm),
        name: Set(name.to_owned()),
        uri: Set(req
            .uri
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)),
        resource_type: Set(req
            .resource_type
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)),
        attributes: Set(attrs.clone()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "authz.resource_created",
        id,
        serde_json::json!({ "realm_id": realm, "name": name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(AuthzResource {
            id,
            name: name.to_owned(),
            uri: req.uri,
            resource_type: req.resource_type,
            attributes: attrs,
        }),
    ))
}

pub(crate) async fn list_scopes(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<AuthzScope>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let rows = authz_scopes::Entity::find()
        .filter(authz_scopes::COLUMN.tenant_id.eq(c.tenant))
        .filter(authz_scopes::COLUMN.realm_id.eq(realm))
        .order_by_asc(authz_scopes::Column::Name)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| AuthzScope {
                id: r.id,
                name: r.name,
                display_name: r.display_name,
            })
            .collect(),
    ))
}

pub(crate) async fn create_scope(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateScope>,
) -> Result<(StatusCode, Json<AuthzScope>), ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let name = valid_name(&req.name)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let id = Uuid::new_v4();
    authz_scopes::Entity::insert(authz_scopes::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant),
        realm_id: Set(realm),
        name: Set(name.to_owned()),
        display_name: Set(req
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "authz.scope_created",
        id,
        serde_json::json!({ "realm_id": realm, "name": name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(AuthzScope {
            id,
            name: name.to_owned(),
            display_name: req.display_name,
        }),
    ))
}

pub(crate) async fn list_policies(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<AuthzPolicy>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let rows = authz_policies::Entity::find()
        .filter(authz_policies::COLUMN.tenant_id.eq(c.tenant))
        .filter(authz_policies::COLUMN.realm_id.eq(realm))
        .order_by_asc(authz_policies::Column::Name)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| AuthzPolicy {
                id: r.id,
                name: r.name,
                policy_type: r.policy_type,
                logic: r.logic,
                config: r.config,
            })
            .collect(),
    ))
}

pub(crate) async fn create_policy(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreatePolicy>,
) -> Result<(StatusCode, Json<AuthzPolicy>), ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let name = valid_name(&req.name)?;
    if !matches!(req.policy_type.as_str(), "role" | "attribute") {
        return Err(invalid("policy_type must be 'role' or 'attribute'"));
    }
    if !matches!(req.logic.as_str(), "positive" | "negative") {
        return Err(invalid("logic must be 'positive' or 'negative'"));
    }
    if !req.config.is_object() {
        return Err(invalid("policy config must be a JSON object"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let id = Uuid::new_v4();
    authz_policies::Entity::insert(authz_policies::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant),
        realm_id: Set(realm),
        name: Set(name.to_owned()),
        policy_type: Set(req.policy_type.clone()),
        logic: Set(req.logic.clone()),
        config: Set(req.config.clone()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "authz.policy_created",
        id,
        serde_json::json!({ "realm_id": realm, "name": name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(AuthzPolicy {
            id,
            name: name.to_owned(),
            policy_type: req.policy_type,
            logic: req.logic,
            config: req.config,
        }),
    ))
}

pub(crate) async fn list_permissions(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<AuthzPermission>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let rows = authz_permissions::Entity::find()
        .filter(authz_permissions::COLUMN.tenant_id.eq(c.tenant))
        .filter(authz_permissions::COLUMN.realm_id.eq(realm))
        .order_by_asc(authz_permissions::Column::Name)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| AuthzPermission {
                id: r.id,
                name: r.name,
                resource_id: r.resource_id,
                scope_id: r.scope_id,
                policy_id: r.policy_id,
                decision_strategy: r.decision_strategy,
            })
            .collect(),
    ))
}

pub(crate) async fn create_permission(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreatePermission>,
) -> Result<(StatusCode, Json<AuthzPermission>), ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let name = valid_name(&req.name)?;
    if !matches!(
        req.decision_strategy.as_str(),
        "unanimous" | "affirmative" | "consensus"
    ) {
        return Err(invalid(
            "decision_strategy must be unanimous, affirmative, or consensus",
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    if let Some(res_id) = req.resource_id
        && authz_resources::Entity::find()
            .filter(authz_resources::COLUMN.id.eq(res_id))
            .filter(authz_resources::COLUMN.tenant_id.eq(c.tenant))
            .filter(authz_resources::COLUMN.realm_id.eq(realm))
            .one(&tx)
            .await
            .map_err(db_error)?
            .is_none()
    {
        return Err((StatusCode::NOT_FOUND, "resource not found".into()));
    }
    if let Some(scope_id) = req.scope_id
        && authz_scopes::Entity::find()
            .filter(authz_scopes::COLUMN.id.eq(scope_id))
            .filter(authz_scopes::COLUMN.tenant_id.eq(c.tenant))
            .filter(authz_scopes::COLUMN.realm_id.eq(realm))
            .one(&tx)
            .await
            .map_err(db_error)?
            .is_none()
    {
        return Err((StatusCode::NOT_FOUND, "scope not found".into()));
    }
    if authz_policies::Entity::find()
        .filter(authz_policies::COLUMN.id.eq(req.policy_id))
        .filter(authz_policies::COLUMN.tenant_id.eq(c.tenant))
        .filter(authz_policies::COLUMN.realm_id.eq(realm))
        .one(&tx)
        .await
        .map_err(db_error)?
        .is_none()
    {
        return Err((StatusCode::NOT_FOUND, "policy not found".into()));
    }
    let id = Uuid::new_v4();
    authz_permissions::Entity::insert(authz_permissions::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant),
        realm_id: Set(realm),
        name: Set(name.to_owned()),
        resource_id: Set(req.resource_id),
        scope_id: Set(req.scope_id),
        policy_id: Set(req.policy_id),
        decision_strategy: Set(req.decision_strategy.clone()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "authz.permission_created",
        id,
        serde_json::json!({ "realm_id": realm, "name": name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(AuthzPermission {
            id,
            name: name.to_owned(),
            resource_id: req.resource_id,
            scope_id: req.scope_id,
            policy_id: req.policy_id,
            decision_strategy: req.decision_strategy,
        }),
    ))
}

fn eval_attribute_policy(
    config: &serde_json::Value,
    user_meta: &serde_json::Value,
    app_meta: &serde_json::Value,
    resource_attrs: &serde_json::Value,
    ctx: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    let Some(rules) = config.get("rules").and_then(|v| v.as_array()) else {
        return false;
    };
    if rules.is_empty() {
        return false;
    }
    rules.iter().all(|rule| {
        let source = rule
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("context");
        let key = rule.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let op = rule.get("op").and_then(|v| v.as_str()).unwrap_or("eq");
        let expected = rule.get("value");
        let actual = match source {
            "user_metadata" => user_meta.get(key),
            "app_metadata" => app_meta.get(key),
            "resource" => resource_attrs.get(key),
            _ => ctx.get(key),
        };
        match (op, actual, expected) {
            ("eq", Some(a), Some(e)) => a == e,
            ("neq", Some(a), Some(e)) => a != e,
            ("in", Some(a), Some(serde_json::Value::Array(arr))) => arr.contains(a),
            _ => false,
        }
    })
}

pub(crate) async fn evaluate(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<EvaluateRequest>,
) -> Result<Json<EvaluateResponse>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:roles:assign").await?;
    let user_row = users::Entity::find()
        .filter(users::COLUMN.id.eq(req.user_id))
        .filter(users::COLUMN.tenant_id.eq(c.tenant))
        .filter(users::COLUMN.realm_id.eq(realm))
        .filter(users::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;
    let user_meta = user_row.user_metadata;
    let app_meta = user_row.app_metadata;

    let role_names: Vec<String> = db::raw(
        "SELECT DISTINCT r.name
         FROM role_assignments ra
         JOIN roles r ON r.id=ra.role_id AND r.tenant_id=ra.tenant_id AND r.realm_id=ra.realm_id
         WHERE ra.tenant_id=$1 AND ra.realm_id=$2 AND ra.user_id=$3",
    )
    .bind(c.tenant)
    .bind(realm)
    .bind(req.user_id)
    .fetch_scalar_all(&s.pool)
    .await
    .map_err(db_error)?;
    let user_roles: HashSet<String> = role_names.into_iter().collect();

    let resource_row = authz_resources::Entity::find()
        .filter(authz_resources::COLUMN.tenant_id.eq(c.tenant))
        .filter(authz_resources::COLUMN.realm_id.eq(realm))
        .filter(authz_resources::COLUMN.name.eq(req.resource.trim()))
        .one(&s.pool)
        .await
        .map_err(db_error)?;
    let Some(res_row) = resource_row else {
        return Ok(Json(EvaluateResponse {
            decision: "deny",
            matched_permissions: Vec::new(),
        }));
    };
    let resource_id = res_row.id;
    let resource_attrs = res_row.attributes;

    let scope_id: Option<Uuid> = if let Some(scope_name) = req
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        authz_scopes::Entity::find()
            .filter(authz_scopes::COLUMN.tenant_id.eq(c.tenant))
            .filter(authz_scopes::COLUMN.realm_id.eq(realm))
            .filter(authz_scopes::COLUMN.name.eq(scope_name))
            .one(&s.pool)
            .await
            .map_err(db_error)?
            .map(|m| m.id)
    } else {
        None
    };
    // A named scope that does not exist is a deny, not a fall back to resource-wide permissions.
    if scope_id.is_none()
        && req
            .scope
            .as_deref()
            .is_some_and(|name| !name.trim().is_empty())
    {
        return Ok(Json(EvaluateResponse {
            decision: "deny",
            matched_permissions: Vec::new(),
        }));
    }

    let perms = db::raw(
        "SELECT p.name, p.decision_strategy, pol.policy_type, pol.logic, pol.config
         FROM authz_permissions p
         JOIN authz_policies pol ON pol.id=p.policy_id
         WHERE p.tenant_id=$1 AND p.realm_id=$2
           AND (p.resource_id IS NULL OR p.resource_id=$3)
           AND (p.scope_id IS NULL OR p.scope_id=$4)
         ORDER BY p.name",
    )
    .bind(c.tenant)
    .bind(realm)
    .bind(resource_id)
    .bind(scope_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;

    let mut matched = Vec::new();
    let mut any_permit = false;
    let mut any_deny = false;
    for row in perms {
        let perm_name: String = row.col("name").map_err(db_error)?;
        let strategy: String = row.col("decision_strategy").map_err(db_error)?;
        let ptype: String = row.col("policy_type").map_err(db_error)?;
        let logic: String = row.col("logic").map_err(db_error)?;
        let config: serde_json::Value = row.col("config").map_err(db_error)?;

        let raw_match = match ptype.as_str() {
            "role" => config
                .get("roles")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .any(|r| user_roles.contains(r))
                }),
            "attribute" => eval_attribute_policy(
                &config,
                &user_meta,
                &app_meta,
                &resource_attrs,
                &req.context_attributes,
            ),
            _ => false,
        };
        let granted = if logic == "negative" {
            !raw_match
        } else {
            raw_match
        };
        if granted {
            any_permit = true;
            matched.push(perm_name);
        } else if strategy == "unanimous" {
            any_deny = true;
        }
    }
    let decision = if any_permit && !any_deny {
        "permit"
    } else {
        "deny"
    };
    Ok(Json(EvaluateResponse {
        decision,
        matched_permissions: matched,
    }))
}
