use crate::audit_user;
use crate::buyer::owner;
use crate::db::RowExt;
use crate::*;
use axum::http::Method;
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
    let rows = crate::db::raw(
        "SELECT id, name, uri, resource_type, attributes FROM authz_resources WHERE tenant_id=$1 AND realm_id=$2 ORDER BY name",
    )
    .bind(c.tenant)
    .bind(realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                Ok(AuthzResource {
                    id: r.col("id").map_err(db_error)?,
                    name: r.col("name").map_err(db_error)?,
                    uri: r.col("uri").map_err(db_error)?,
                    resource_type: r.col("resource_type").map_err(db_error)?,
                    attributes: r.col("attributes").map_err(db_error)?,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?,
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
    crate::db::raw(
        "INSERT INTO authz_resources(id, tenant_id, realm_id, name, uri, resource_type, attributes) VALUES($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(c.tenant)
    .bind(realm)
    .bind(name)
    .bind(req.uri.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .bind(req.resource_type.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .bind(&attrs)
    .execute(&tx)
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
    let rows = crate::db::raw(
        "SELECT id, name, display_name FROM authz_scopes WHERE tenant_id=$1 AND realm_id=$2 ORDER BY name",
    )
    .bind(c.tenant)
    .bind(realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                Ok(AuthzScope {
                    id: r.col("id").map_err(db_error)?,
                    name: r.col("name").map_err(db_error)?,
                    display_name: r.col("display_name").map_err(db_error)?,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?,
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
    crate::db::raw("INSERT INTO authz_scopes(id, tenant_id, realm_id, name, display_name) VALUES($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(c.tenant)
        .bind(realm)
        .bind(name)
        .bind(req.display_name.as_deref().map(str::trim).filter(|v| !v.is_empty()))
        .execute(&tx)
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
    let rows = crate::db::raw(
        "SELECT id, name, policy_type, logic, config FROM authz_policies WHERE tenant_id=$1 AND realm_id=$2 ORDER BY name",
    )
    .bind(c.tenant)
    .bind(realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                Ok(AuthzPolicy {
                    id: r.col("id").map_err(db_error)?,
                    name: r.col("name").map_err(db_error)?,
                    policy_type: r.col("policy_type").map_err(db_error)?,
                    logic: r.col("logic").map_err(db_error)?,
                    config: r.col("config").map_err(db_error)?,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?,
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
    crate::db::raw(
        "INSERT INTO authz_policies(id, tenant_id, realm_id, name, policy_type, logic, config) VALUES($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(c.tenant)
    .bind(realm)
    .bind(name)
    .bind(&req.policy_type)
    .bind(&req.logic)
    .bind(&req.config)
    .execute(&tx)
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
    let rows = crate::db::raw(
        "SELECT id, name, resource_id, scope_id, policy_id, decision_strategy FROM authz_permissions WHERE tenant_id=$1 AND realm_id=$2 ORDER BY name",
    )
    .bind(c.tenant)
    .bind(realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                Ok(AuthzPermission {
                    id: r.col("id").map_err(db_error)?,
                    name: r.col("name").map_err(db_error)?,
                    resource_id: r.col("resource_id").map_err(db_error)?,
                    scope_id: r.col("scope_id").map_err(db_error)?,
                    policy_id: r.col("policy_id").map_err(db_error)?,
                    decision_strategy: r.col("decision_strategy").map_err(db_error)?,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?,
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
    if let Some(res_id) = req.resource_id {
        let ok: bool = crate::db::raw("SELECT EXISTS(SELECT 1 FROM authz_resources WHERE id=$1 AND tenant_id=$2 AND realm_id=$3)")
            .bind(res_id).bind(c.tenant).bind(realm).fetch_scalar_one(&tx).await.map_err(db_error)?;
        if !ok {
            return Err((StatusCode::NOT_FOUND, "resource not found".into()));
        }
    }
    if let Some(scope_id) = req.scope_id {
        let ok: bool = crate::db::raw("SELECT EXISTS(SELECT 1 FROM authz_scopes WHERE id=$1 AND tenant_id=$2 AND realm_id=$3)")
            .bind(scope_id).bind(c.tenant).bind(realm).fetch_scalar_one(&tx).await.map_err(db_error)?;
        if !ok {
            return Err((StatusCode::NOT_FOUND, "scope not found".into()));
        }
    }
    let policy_ok: bool = crate::db::raw(
        "SELECT EXISTS(SELECT 1 FROM authz_policies WHERE id=$1 AND tenant_id=$2 AND realm_id=$3)",
    )
    .bind(req.policy_id)
    .bind(c.tenant)
    .bind(realm)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;
    if !policy_ok {
        return Err((StatusCode::NOT_FOUND, "policy not found".into()));
    }
    let id = Uuid::new_v4();
    crate::db::raw(
        "INSERT INTO authz_permissions(id, tenant_id, realm_id, name, resource_id, scope_id, policy_id, decision_strategy) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(id)
    .bind(c.tenant)
    .bind(realm)
    .bind(name)
    .bind(req.resource_id)
    .bind(req.scope_id)
    .bind(req.policy_id)
    .bind(&req.decision_strategy)
    .execute(&tx)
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
    let user_row = crate::db::raw(
        "SELECT user_metadata, app_metadata FROM users WHERE id=$1 AND tenant_id=$2 AND realm_id=$3 AND enabled",
    )
    .bind(req.user_id)
    .bind(c.tenant)
    .bind(realm)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;
    let user_meta: serde_json::Value = user_row.col("user_metadata").map_err(db_error)?;
    let app_meta: serde_json::Value = user_row.col("app_metadata").map_err(db_error)?;

    let role_names: Vec<String> = crate::db::raw(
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

    let resource_row = crate::db::raw(
        "SELECT id, attributes FROM authz_resources WHERE tenant_id=$1 AND realm_id=$2 AND name=$3",
    )
    .bind(c.tenant)
    .bind(realm)
    .bind(req.resource.trim())
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?;
    let Some(res_row) = resource_row else {
        return Ok(Json(EvaluateResponse {
            decision: "deny",
            matched_permissions: Vec::new(),
        }));
    };
    let resource_id: Uuid = res_row.col("id").map_err(db_error)?;
    let resource_attrs: serde_json::Value = res_row.col("attributes").map_err(db_error)?;

    let scope_id: Option<Uuid> = if let Some(scope_name) = req
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        crate::db::raw("SELECT id FROM authz_scopes WHERE tenant_id=$1 AND realm_id=$2 AND name=$3")
            .bind(c.tenant)
            .bind(realm)
            .bind(scope_name)
            .fetch_scalar_optional(&s.pool)
            .await
            .map_err(db_error)?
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

    let perms = crate::db::raw(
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
