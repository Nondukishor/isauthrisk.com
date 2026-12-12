use crate::audit_user;
use crate::buyer::owner;
use crate::db::RowExt;
use crate::*;
use axum::http::Method;

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportedMapper {
    name: String,
    mapper_type: String,
    config: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportedScope {
    name: String,
    /// Present only on a dynamic scope (KC-DYNAMIC-SCOPES).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parameter_pattern: Option<String>,
    #[serde(default)]
    mappers: Vec<ExportedMapper>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportedRole {
    name: String,
    #[serde(default)]
    workspace_operator: bool,
    #[serde(default)]
    permissions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportedClient {
    client_id: String,
    display_name: Option<String>,
    client_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_type_name: Option<String>,
    #[serde(default = "default_true")]
    standard_flow_enabled: bool,
    #[serde(default)]
    third_party: bool,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    backchannel_logout_uri: Option<String>,
    #[serde(default = "default_true")]
    backchannel_logout_session_required: bool,
    #[serde(default)]
    device_authorization_enabled: bool,
    #[serde(default)]
    ciba_enabled: bool,
    #[serde(default)]
    client_credentials_enabled: bool,
    access_token_lifetime_seconds: Option<i32>,
    refresh_token_idle_seconds: Option<i32>,
    refresh_token_absolute_seconds: Option<i32>,
    #[serde(default)]
    refresh_token_leeway_seconds: i32,
    id_token_lifetime_seconds: Option<i32>,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize)]
pub(crate) struct RealmExportBundle {
    schema_version: u32,
    realm_name: String,
    environment: String,
    #[serde(default)]
    roles: Vec<ExportedRole>,
    #[serde(default)]
    client_scopes: Vec<ExportedScope>,
    #[serde(default)]
    clients: Vec<ExportedClient>,
}

#[derive(Serialize)]
pub(crate) struct GeneratedClientSecret {
    client_id: String,
    client_secret: String,
}

#[derive(Serialize)]
pub(crate) struct RealmImportResult {
    roles_imported: usize,
    scopes_imported: usize,
    clients_imported: usize,
    generated_client_secrets: Vec<GeneratedClientSecret>,
}

async fn export_realm_bundle(
    pool: &crate::db::DbPool,
    realm: Uuid,
) -> Result<(Uuid, RealmExportBundle), ApiError> {
    let realm_row =
        crate::db::raw("SELECT tenant_id, name, environment FROM realms WHERE id=$1 AND enabled")
            .bind(realm)
            .fetch_optional(pool)
            .await
            .map_err(db_error)?
            .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    let tenant: Uuid = realm_row.col("tenant_id").map_err(db_error)?;
    let realm_name: String = realm_row.col("name").map_err(db_error)?;
    let environment: String = realm_row.col("environment").map_err(db_error)?;

    let role_rows = crate::db::raw(
        "SELECT id, name, workspace_operator FROM roles WHERE tenant_id=$1 AND realm_id=$2 ORDER BY name",
    )
    .bind(tenant)
    .bind(realm)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let mut roles = Vec::with_capacity(role_rows.len());
    for row in role_rows {
        let role_id: Uuid = row.col("id").map_err(db_error)?;
        let permissions: Vec<String> = crate::db::raw(
            "SELECT permission FROM role_permissions WHERE tenant_id=$1 AND realm_id=$2 AND role_id=$3 ORDER BY permission",
        )
        .bind(tenant)
        .bind(realm)
        .bind(role_id)
        .fetch_scalar_all(pool)
        .await
        .map_err(db_error)?;
        roles.push(ExportedRole {
            name: row.col("name").map_err(db_error)?,
            workspace_operator: row.col("workspace_operator").map_err(db_error)?,
            permissions,
        });
    }

    let scope_rows = crate::db::raw(
        "SELECT id, name, parameter_pattern FROM client_scopes WHERE tenant_id=$1 AND realm_id=$2 ORDER BY name",
    )
    .bind(tenant)
    .bind(realm)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let mut client_scopes = Vec::with_capacity(scope_rows.len());
    for row in scope_rows {
        let scope_id: Uuid = row.col("id").map_err(db_error)?;
        let mapper_rows = crate::db::raw(
            "SELECT name, mapper_type, config FROM client_scope_mappers WHERE tenant_id=$1 AND scope_id=$2 ORDER BY name",
        )
        .bind(tenant)
        .bind(scope_id)
        .fetch_all(pool)
        .await
        .map_err(db_error)?;
        let mappers = mapper_rows
            .into_iter()
            .map(|m| {
                Ok(ExportedMapper {
                    name: m.col("name").map_err(db_error)?,
                    mapper_type: m.col("mapper_type").map_err(db_error)?,
                    config: m.col("config").map_err(db_error)?,
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        client_scopes.push(ExportedScope {
            name: row.col("name").map_err(db_error)?,
            parameter_pattern: row.col("parameter_pattern").map_err(db_error)?,
            mappers,
        });
    }

    let client_rows = crate::db::raw(
        "SELECT client_id, display_name, client_type, client_type_name, standard_flow_enabled,
                third_party, redirect_uris,
                post_logout_redirect_uris, backchannel_logout_uri,
                backchannel_logout_session_required, device_authorization_enabled,
                ciba_enabled, client_credentials_enabled,
                access_token_lifetime_seconds, refresh_token_idle_seconds,
                refresh_token_absolute_seconds, refresh_token_leeway_seconds,
                id_token_lifetime_seconds
         FROM oauth_clients
         WHERE realm_id=$1 AND enabled AND buyer_deleted_at IS NULL AND builtin IS NULL
         ORDER BY client_id",
    )
    .bind(realm)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let clients = client_rows
        .into_iter()
        .map(|c| {
            Ok(ExportedClient {
                client_id: c.col("client_id").map_err(db_error)?,
                display_name: c.col("display_name").map_err(db_error)?,
                client_type: c.col("client_type").map_err(db_error)?,
                client_type_name: c.col("client_type_name").map_err(db_error)?,
                standard_flow_enabled: c.col("standard_flow_enabled").map_err(db_error)?,
                third_party: c.col("third_party").map_err(db_error)?,
                redirect_uris: serde_json::from_value(c.col("redirect_uris").map_err(db_error)?)
                    .map_err(|_| invalid("invalid stored redirect URI"))?,
                post_logout_redirect_uris: serde_json::from_value(
                    c.col("post_logout_redirect_uris").map_err(db_error)?,
                )
                .map_err(|_| invalid("invalid stored logout URI"))?,
                backchannel_logout_uri: c.col("backchannel_logout_uri").map_err(db_error)?,
                backchannel_logout_session_required: c
                    .col("backchannel_logout_session_required")
                    .map_err(db_error)?,
                device_authorization_enabled: c
                    .col("device_authorization_enabled")
                    .map_err(db_error)?,
                ciba_enabled: c.col("ciba_enabled").map_err(db_error)?,
                client_credentials_enabled: c
                    .col("client_credentials_enabled")
                    .map_err(db_error)?,
                access_token_lifetime_seconds: c
                    .col("access_token_lifetime_seconds")
                    .map_err(db_error)?,
                refresh_token_idle_seconds: c
                    .col("refresh_token_idle_seconds")
                    .map_err(db_error)?,
                refresh_token_absolute_seconds: c
                    .col("refresh_token_absolute_seconds")
                    .map_err(db_error)?,
                refresh_token_leeway_seconds: c
                    .col("refresh_token_leeway_seconds")
                    .map_err(db_error)?,
                id_token_lifetime_seconds: c.col("id_token_lifetime_seconds").map_err(db_error)?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;

    Ok((
        tenant,
        RealmExportBundle {
            schema_version: 1,
            realm_name,
            environment,
            roles,
            client_scopes,
            clients,
        },
    ))
}

async fn import_realm_bundle(
    pool: &crate::db::DbPool,
    realm: Uuid,
    actor: Option<Uuid>,
    bundle: RealmExportBundle,
) -> Result<RealmImportResult, ApiError> {
    if bundle.schema_version != 1 {
        return Err(invalid("unsupported realm export schema_version"));
    }
    if bundle.roles.len() > 100 || bundle.client_scopes.len() > 100 || bundle.clients.len() > 100 {
        return Err(invalid(
            "realm import exceeds maximum collection size (100)",
        ));
    }
    let tx = pool.begin().await.map_err(db_error)?;
    let tenant: Uuid = crate::db::raw("SELECT tenant_id FROM realms WHERE id=$1 AND enabled")
        .bind(realm)
        .fetch_scalar_optional(&tx)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;

    // Import only creates. Existing roles, scopes and clients with the same name are left
    // unchanged, so an import cannot widen a role someone already holds. Only the operator may
    // import a workspace-operator role, because that role spans every environment.
    let mut roles_imported = 0usize;
    for role in &bundle.roles {
        // The reserved owner role name is only creatable by the operator, as in onboarding.
        let name = match crate::console_admin::validate_role_name(&role.name) {
            Err(_) if actor.is_none() && role.name.trim() == "Workspace owner" => {
                role.name.trim().to_owned()
            }
            other => other?,
        };
        if role.workspace_operator && actor.is_some() {
            return Err((
                StatusCode::FORBIDDEN,
                "only the operator API may import a workspace operator role".into(),
            ));
        }
        let permissions = role
            .permissions
            .iter()
            .map(|p| crate::console_admin::validate_permission_name(p))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(role_id): Option<Uuid> = crate::db::raw(
            "INSERT INTO roles(id, tenant_id, realm_id, name, workspace_operator)
             SELECT $1, $2, $3, $4, $5
             WHERE NOT EXISTS (SELECT 1 FROM roles WHERE tenant_id=$2 AND realm_id=$3 AND lower(name)=lower($4))
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(tenant)
        .bind(realm)
        .bind(&name)
        .bind(role.workspace_operator)
        .fetch_scalar_optional(&tx)
        .await
        .map_err(db_error)?
        else {
            continue;
        };
        for perm in &permissions {
            crate::db::raw(
                "INSERT INTO role_permissions(tenant_id, realm_id, role_id, permission)
                 VALUES($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, realm_id, role_id, permission) DO NOTHING",
            )
            .bind(tenant)
            .bind(realm)
            .bind(role_id)
            .bind(perm)
            .execute(&tx)
            .await
            .map_err(db_error)?;
        }
        roles_imported += 1;
    }

    let mut scopes_imported = 0usize;
    for scope in &bundle.client_scopes {
        let name = scope.name.trim();
        if name.is_empty() || name.len() > 80 {
            return Err(invalid("invalid client_scope name in import"));
        }
        if let Some(pattern) = &scope.parameter_pattern {
            // Same rules as interactive creation: plain name, bounded anchored pattern, no mappers.
            crate::client_scopes::dynamic_scope_ok(name, pattern).map_err(invalid)?;
            if !scope.mappers.is_empty() {
                return Err(invalid(
                    "a dynamic client_scope cannot have mappers in import",
                ));
            }
        }
        let mut mappers = Vec::with_capacity(scope.mappers.len());
        for mapper in &scope.mappers {
            let mapper_name = mapper.name.trim();
            if mapper_name.is_empty() || mapper_name.len() > 80 {
                return Err(invalid("invalid protocol mapper name in import"));
            }
            // The same check as interactive mapper creation: no reserved claims, no extra fields.
            let config =
                crate::client_scopes::canonical_mapper(&mapper.mapper_type, &mapper.config)
                    .map_err(invalid)?;
            mappers.push((mapper_name, mapper.mapper_type.as_str(), config));
        }
        let Some(scope_id): Option<Uuid> = crate::db::raw(
            "INSERT INTO client_scopes(id, realm_id, tenant_id, name, parameter_pattern)
             VALUES($1, $2, $3, $4, $5)
             ON CONFLICT (realm_id, name) DO NOTHING
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(realm)
        .bind(tenant)
        .bind(name)
        .bind(&scope.parameter_pattern)
        .fetch_scalar_optional(&tx)
        .await
        .map_err(db_error)?
        else {
            continue;
        };
        for (mapper_name, mapper_type, config) in &mappers {
            crate::db::raw(
                "INSERT INTO client_scope_mappers(id, scope_id, tenant_id, name, mapper_type, config)
                 VALUES($1, $2, $3, $4, $5, $6)
                 ON CONFLICT DO NOTHING",
            )
            .bind(Uuid::new_v4())
            .bind(scope_id)
            .bind(tenant)
            .bind(mapper_name)
            .bind(mapper_type)
            .bind(config)
            .execute(&tx)
            .await
            .map_err(db_error)?;
        }
        scopes_imported += 1;
    }

    let policy = crate::client_policy::load(pool, realm).await?;
    let mut clients_imported = 0usize;
    let mut generated_client_secrets = Vec::new();
    for client in &bundle.clients {
        let cid = client.client_id.trim();
        if cid.len() < 2 || cid.len() > 160 {
            return Err(invalid("invalid client_id in import"));
        }
        if !matches!(client.client_type.as_str(), "public" | "confidential") {
            return Err(invalid("invalid client_type in import"));
        }
        if client.redirect_uris.len() > 20
            || client.redirect_uris.iter().any(|u| {
                u.len() > 2048 || !u.starts_with("https://") || u.contains('#') || u.contains('*')
            })
            || client.post_logout_redirect_uris.len() > 20
            || client.post_logout_redirect_uris.iter().any(|u| {
                u.len() > 2048 || !u.starts_with("https://") || u.contains('#') || u.contains('*')
            })
            || (client.redirect_uris.is_empty() && !client.client_credentials_enabled)
        {
            return Err(invalid(
                "invalid redirect_uris in import (HTTPS exact URIs required)",
            ));
        }
        if (client.ciba_enabled || client.client_credentials_enabled)
            && client.client_type != "confidential"
        {
            return Err(invalid(
                "CIBA and client_credentials require a confidential client",
            ));
        }
        let bcl_uri =
            backchannel_logout::validate_optional_uri(client.backchannel_logout_uri.as_deref())?;
        if let Some(tname) = &client.client_type_name {
            let resolved_type = crate::client_types::resolve_type(pool, realm, tname).await?;
            resolved_type
                .config
                .check_snapshot(&crate::client_types::ClientSnapshot {
                    confidential: client.client_type == "confidential",
                    token_endpoint_auth_method: if client.client_type == "confidential" {
                        "client_secret"
                    } else {
                        "none"
                    },
                    standard_flow_enabled: client.standard_flow_enabled,
                    redirect_uris: &client.redirect_uris,
                    post_logout_redirect_uris: &client.post_logout_redirect_uris,
                    backchannel_logout_uri: bcl_uri.as_deref(),
                    backchannel_logout_session_required: client.backchannel_logout_session_required,
                    device_authorization_enabled: client.device_authorization_enabled,
                    ciba_enabled: client.ciba_enabled,
                    client_credentials_enabled: client.client_credentials_enabled,
                    third_party: client.third_party,
                    access_token_lifetime_seconds: client.access_token_lifetime_seconds,
                    refresh_token_idle_seconds: client.refresh_token_idle_seconds,
                    refresh_token_absolute_seconds: client.refresh_token_absolute_seconds,
                    refresh_token_leeway_seconds: client.refresh_token_leeway_seconds,
                    id_token_lifetime_seconds: client.id_token_lifetime_seconds,
                })?;
        }
        policy.admits(if client.client_type == "confidential" {
            "client_secret"
        } else {
            "none"
        })?;
        let existing: Option<Uuid> =
            crate::db::raw("SELECT id FROM oauth_clients WHERE realm_id=$1 AND client_id=$2")
                .bind(realm)
                .bind(cid)
                .fetch_scalar_optional(&tx)
                .await
                .map_err(db_error)?;
        if existing.is_none() {
            let (secret, secret_hash) = if client.client_type == "confidential" {
                let s = format!(
                    "{}{}{}",
                    Uuid::new_v4().simple(),
                    Uuid::new_v4().simple(),
                    Uuid::new_v4().simple()
                );
                let h = Argon2::default()
                    .hash_password(s.as_bytes(), &SaltString::generate(&mut OsRng))
                    .map_err(|_| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "secret hashing failed".into(),
                        )
                    })?
                    .to_string();
                (Some(s), Some(h))
            } else {
                (None, None)
            };
            crate::db::raw(
                "INSERT INTO oauth_clients(id, realm_id, client_id, display_name, redirect_uris,
                    post_logout_redirect_uris, backchannel_logout_uri, backchannel_logout_session_required,
                    client_type, secret_hash, third_party, device_authorization_enabled, ciba_enabled,
                    client_credentials_enabled, access_token_lifetime_seconds, refresh_token_idle_seconds,
                    refresh_token_absolute_seconds, refresh_token_leeway_seconds, id_token_lifetime_seconds,
                    client_type_name, standard_flow_enabled)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)",
            )
            .bind(Uuid::new_v4())
            .bind(realm)
            .bind(cid)
            .bind(&client.display_name)
            .bind(serde_json::json!(&client.redirect_uris))
            .bind(serde_json::json!(&client.post_logout_redirect_uris))
            .bind(&bcl_uri)
            .bind(client.backchannel_logout_session_required)
            .bind(&client.client_type)
            .bind(secret_hash)
            .bind(client.third_party)
            .bind(client.device_authorization_enabled)
            .bind(client.ciba_enabled)
            .bind(client.client_credentials_enabled)
            .bind(client.access_token_lifetime_seconds)
            .bind(client.refresh_token_idle_seconds)
            .bind(client.refresh_token_absolute_seconds)
            .bind(client.refresh_token_leeway_seconds)
            .bind(client.id_token_lifetime_seconds)
            .bind(&client.client_type_name)
            .bind(client.standard_flow_enabled)
            .execute(&tx)
            .await
            .map_err(db_error)?;
            if let Some(client_secret) = secret {
                generated_client_secrets.push(GeneratedClientSecret {
                    client_id: cid.to_owned(),
                    client_secret,
                });
            }
            clients_imported += 1;
        }
    }

    if let Some(user_id) = actor {
        audit_user(
            &tx,
            tenant,
            user_id,
            "realm.imported",
            realm,
            serde_json::json!({
                "roles_imported": roles_imported,
                "scopes_imported": scopes_imported,
                "clients_imported": clients_imported,
            }),
        )
        .await?;
    } else {
        crate::db::raw(
            "INSERT INTO audit_events(tenant_id, actor_kind, action, resource_id, details)
             VALUES($1, 'operator', 'realm.imported', $2, $3)",
        )
        .bind(tenant)
        .bind(realm)
        .bind(serde_json::json!({
            "roles_imported": roles_imported,
            "scopes_imported": scopes_imported,
            "clients_imported": clients_imported,
        }))
        .execute(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(RealmImportResult {
        roles_imported,
        scopes_imported,
        clients_imported,
        generated_client_secrets,
    })
}

pub(crate) async fn operator_export(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
) -> Result<Json<RealmExportBundle>, ApiError> {
    let (tenant, bundle) = export_realm_bundle(&s.pool, realm).await?;
    crate::db::raw(
        "INSERT INTO audit_events(tenant_id, actor_kind, action, resource_id) VALUES($1, 'operator', 'realm.exported', $2)",
    )
    .bind(tenant)
    .bind(realm)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(bundle))
}

pub(crate) async fn operator_import(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
    Json(bundle): Json<RealmExportBundle>,
) -> Result<Json<RealmImportResult>, ApiError> {
    Ok(Json(
        import_realm_bundle(&s.pool, realm, None, bundle).await?,
    ))
}

pub(crate) async fn buyer_export(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<RealmExportBundle>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:realms:manage").await?;
    let (_, bundle) = export_realm_bundle(&s.pool, realm).await?;
    crate::db::raw(
        "INSERT INTO audit_events(tenant_id, actor_kind, actor_id, action, resource_id) VALUES($1, 'user', $2, 'realm.exported', $3)",
    )
    .bind(c.tenant)
    .bind(c.user)
    .bind(realm)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(bundle))
}

pub(crate) async fn buyer_import(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(bundle): Json<RealmExportBundle>,
) -> Result<Json<RealmImportResult>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:realms:manage").await?;
    Ok(Json(
        import_realm_bundle(&s.pool, realm, Some(c.user), bundle).await?,
    ))
}
