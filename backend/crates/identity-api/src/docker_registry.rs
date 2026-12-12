//! KC-DOCKER: Docker Registry v2 token authentication protocol (disabled by default per service).
use crate::db::RowExt;
use crate::*;
use axum::extract::RawQuery;
use axum::http::{HeaderValue, header};
use axum::response::IntoResponse;
use base64::Engine as _;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
pub(crate) struct DockerRegistryRep {
    pub id: Uuid,
    pub service: String,
    pub enabled: bool,
    pub allowed_repositories: Vec<String>,
    pub allowed_actions: Vec<String>,
    pub token_ttl_seconds: i32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpsertDockerRegistryReq {
    pub service: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_repositories: Vec<String>,
    #[serde(default = "default_docker_actions")]
    pub allowed_actions: Vec<String>,
    #[serde(default = "default_docker_ttl")]
    pub token_ttl_seconds: i32,
}

fn default_docker_actions() -> Vec<String> {
    vec!["pull".into()]
}

fn default_docker_ttl() -> i32 {
    300
}

fn valid_repo_pattern(p: &str) -> bool {
    if p.is_empty() || p.len() > 255 || p.contains("..") || p.starts_with('/') || p.ends_with('/') {
        return false;
    }
    p.bytes().all(|b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b'/' | b'-' | b'_' | b'.' | b'*')
    })
}

fn repo_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return name == prefix || name.starts_with(&format!("{prefix}/"));
    }
    pattern == name
}

pub(crate) async fn list_registries(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Vec<DockerRegistryRep>>, ApiError> {
    let rows = crate::db::raw(
        "SELECT id,service,enabled,allowed_repositories,allowed_actions,token_ttl_seconds
         FROM docker_registry_clients WHERE realm_id=$1 ORDER BY service",
    )
    .bind(realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(DockerRegistryRep {
            id: r.col("id").map_err(db_error)?,
            service: r.col("service").map_err(db_error)?,
            enabled: r.col("enabled").map_err(db_error)?,
            allowed_repositories: serde_json::from_value(
                r.col("allowed_repositories").map_err(db_error)?,
            )
            .unwrap_or_default(),
            allowed_actions: serde_json::from_value(r.col("allowed_actions").map_err(db_error)?)
                .unwrap_or_default(),
            token_ttl_seconds: r.col("token_ttl_seconds").map_err(db_error)?,
        });
    }
    Ok(Json(out))
}

pub(crate) async fn upsert_registry(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    Json(req): Json<UpsertDockerRegistryReq>,
) -> Result<(StatusCode, Json<DockerRegistryRep>), ApiError> {
    let svc = req.service.trim();
    if svc.is_empty()
        || svc.len() > 255
        || !svc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return Err(invalid("invalid docker registry service name"));
    }
    if !(60..=3600).contains(&req.token_ttl_seconds) {
        return Err(invalid("token_ttl_seconds must be between 60 and 3600"));
    }
    if req.allowed_repositories.len() > 100
        || req
            .allowed_repositories
            .iter()
            .any(|p| !valid_repo_pattern(p))
    {
        return Err(invalid("invalid allowed_repositories pattern"));
    }
    if req.allowed_actions.is_empty()
        || req
            .allowed_actions
            .iter()
            .any(|a| !matches!(a.as_str(), "pull" | "push" | "delete"))
    {
        return Err(invalid(
            "allowed_actions must be subset of pull, push, delete",
        ));
    }
    let tenant_id: Uuid = crate::db::raw("SELECT tenant_id FROM realms WHERE id=$1")
        .bind(realm_id)
        .fetch_scalar_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;

    let id = Uuid::new_v4();
    let saved_id: Uuid = crate::db::raw(
        "INSERT INTO docker_registry_clients(id,realm_id,tenant_id,service,enabled,allowed_repositories,allowed_actions,token_ttl_seconds)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT(realm_id,service) DO UPDATE
           SET enabled=EXCLUDED.enabled,
               allowed_repositories=EXCLUDED.allowed_repositories,
               allowed_actions=EXCLUDED.allowed_actions,
               token_ttl_seconds=EXCLUDED.token_ttl_seconds
         RETURNING id",
    )
    .bind(id)
    .bind(realm_id)
    .bind(tenant_id)
    .bind(svc)
    .bind(req.enabled)
    .bind(json!(&req.allowed_repositories))
    .bind(json!(&req.allowed_actions))
    .bind(req.token_ttl_seconds)
    .fetch_scalar_one(&s.pool)
    .await
    .map_err(db_error)?;

    Ok((
        StatusCode::CREATED,
        Json(DockerRegistryRep {
            id: saved_id,
            service: svc.to_owned(),
            enabled: req.enabled,
            allowed_repositories: req.allowed_repositories,
            allowed_actions: req.allowed_actions,
            token_ttl_seconds: req.token_ttl_seconds,
        }),
    ))
}

fn unauthorized_docker() -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({"errors": [{"code": "UNAUTHORIZED", "message": "authentication required"}]})),
    )
        .into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"docker-v2\""),
    );
    resp
}

async fn authenticate_docker_caller(
    s: &AppState,
    realm_id: Uuid,
    headers: &HeaderMap,
) -> Result<Option<(Uuid, Uuid, String)>, ApiError> {
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Ok(None);
    };
    if let Some(b64) = auth.strip_prefix("Basic ") {
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
            return Ok(None);
        };
        let Ok(creds) = String::from_utf8(raw) else {
            return Ok(None);
        };
        let Some((username, password)) = creds.split_once(':') else {
            return Ok(None);
        };
        let row = crate::db::raw(
            "SELECT u.id,u.tenant_id,u.username,c.password_hash
             FROM users u
             JOIN user_credentials c ON c.tenant_id=u.tenant_id AND c.user_id=u.id
             WHERE u.realm_id=$1 AND lower(u.username)=lower($2) AND u.enabled",
        )
        .bind(realm_id)
        .bind(username)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?;
        let Some(r) = row else {
            return Ok(None);
        };
        let hash: String = r.col("password_hash").map_err(db_error)?;
        let Ok(parsed) = PasswordHash::new(&hash) else {
            return Ok(None);
        };
        if Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_err()
        {
            return Ok(None);
        }
        return Ok(Some((
            r.col("tenant_id").map_err(db_error)?,
            r.col("id").map_err(db_error)?,
            r.col("username").map_err(db_error)?,
        )));
    }
    if let Some(tok) = auth.strip_prefix("Bearer ").map(str::trim)
        && !tok.is_empty()
    {
        let digest = oauth::digest(tok);
        let row = crate::db::raw(
            "SELECT u.id,u.tenant_id,u.username
             FROM oauth_tokens t
             JOIN users u ON u.id=t.user_id AND u.tenant_id=t.tenant_id AND u.realm_id=t.realm_id AND u.enabled
             WHERE t.token_hash=$1 AND t.realm_id=$2 AND t.kind='access' AND t.revoked_at IS NULL AND t.expires_at>now()",
        )
        .bind(&digest)
        .bind(realm_id)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?;
        if let Some(r) = row {
            return Ok(Some((
                r.col("tenant_id").map_err(db_error)?,
                r.col("id").map_err(db_error)?,
                r.col("username").map_err(db_error)?,
            )));
        }
    }
    Ok(None)
}

async fn user_can_push_docker(
    pool: &crate::db::DbPool,
    tenant_id: Uuid,
    realm_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    crate::db::raw(
        "SELECT EXISTS(
           SELECT 1
           FROM role_assignments ra
           JOIN roles r ON r.id=ra.role_id AND r.tenant_id=ra.tenant_id AND r.realm_id=$2
           JOIN role_permissions rp ON rp.role_id=r.id AND rp.tenant_id=r.tenant_id
           WHERE ra.tenant_id=$1 AND ra.user_id=$3
             AND rp.permission IN ('docker:push','admin:authentication:manage')
         )",
    )
    .bind(tenant_id)
    .bind(realm_id)
    .bind(user_id)
    .fetch_scalar_one(pool)
    .await
    .map_err(db_error)
}

/// Docker Registry v2 Token Authentication endpoint:
/// `GET /realms/{realm_id}/protocol/docker-v2/auth?service=...&account=...&scope=...`
pub(crate) async fn token_endpoint(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Result<Response, ApiError> {
    let mut service: Option<String> = None;
    let mut account: Option<String> = None;
    let mut scopes: Vec<String> = Vec::new();
    for (k, v) in url::form_urlencoded::parse(raw_query.unwrap_or_default().as_bytes()) {
        match k.as_ref() {
            "service" => service = Some(v.into_owned()),
            "account" => account = Some(v.into_owned()),
            "scope" => scopes.push(v.into_owned()),
            _ => {}
        }
    }
    let Some(service) = service.filter(|v| !v.trim().is_empty()) else {
        return Err(invalid("service query parameter is required"));
    };

    let Some((tenant_id, user_id, username)) =
        authenticate_docker_caller(&s, realm_id, &headers).await?
    else {
        return Ok(unauthorized_docker());
    };
    if let Some(ref acct) = account
        && !acct.eq_ignore_ascii_case(&username)
    {
        return Err((
            StatusCode::FORBIDDEN,
            "account parameter does not match authenticated user".into(),
        ));
    }

    let reg = crate::db::raw(
        "SELECT enabled,allowed_repositories,allowed_actions,token_ttl_seconds
         FROM docker_registry_clients
         WHERE realm_id=$1 AND tenant_id=$2 AND service=$3",
    )
    .bind(realm_id)
    .bind(tenant_id)
    .bind(&service)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::FORBIDDEN,
        "docker registry service is not enabled for this realm".into(),
    ))?;

    let enabled: bool = reg.col("enabled").map_err(db_error)?;
    if !enabled {
        return Err((
            StatusCode::FORBIDDEN,
            "docker registry service is disabled".into(),
        ));
    }
    let allowed_repos: Vec<String> =
        serde_json::from_value(reg.col("allowed_repositories").map_err(db_error)?)
            .unwrap_or_default();
    let allowed_actions: Vec<String> =
        serde_json::from_value(reg.col("allowed_actions").map_err(db_error)?).unwrap_or_default();
    let ttl_secs: i32 = reg.col("token_ttl_seconds").map_err(db_error)?;

    if scopes.len() > 20 {
        return Err(invalid("too many scope parameters"));
    }

    let can_push = user_can_push_docker(&s.pool, tenant_id, realm_id, user_id).await?;
    let mut access_entries = Vec::new();
    for raw_scope in &scopes {
        let parts: Vec<&str> = raw_scope.split(':').collect();
        if parts.len() != 3 {
            return Err(invalid("malformed docker scope"));
        }
        let (res_type, res_name, raw_acts) = (parts[0], parts[1], parts[2]);
        if res_type != "repository" || !valid_repo_pattern(res_name) || res_name.contains('*') {
            return Err(invalid("invalid docker repository scope"));
        }
        if !allowed_repos.iter().any(|pat| repo_matches(pat, res_name)) {
            return Err((
                StatusCode::FORBIDDEN,
                "repository is not allowed for this registry client".into(),
            ));
        }
        let req_actions: Vec<&str> = raw_acts
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .collect();
        if req_actions.is_empty() {
            return Err(invalid("docker scope must request at least one action"));
        }
        let mut granted = Vec::new();
        for act in req_actions {
            if !matches!(act, "pull" | "push" | "delete") {
                return Err(invalid("unsupported docker action"));
            }
            if !allowed_actions.iter().any(|a| a == act) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "requested docker action is not allowed by registry policy".into(),
                ));
            }
            if matches!(act, "push" | "delete") && !can_push {
                return Err((
                    StatusCode::FORBIDDEN,
                    "user lacks docker:push permission".into(),
                ));
            }
            granted.push(act);
        }
        access_entries.push(json!({
            "type": "repository",
            "name": res_name,
            "actions": granted,
        }));
    }

    let (kid, seed) = oidc::active_signing_key(&s.pool, &s.oidc, realm_id).await?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "clock error".into()))?;
    let ttl_u64 = u64::try_from(ttl_secs).unwrap_or(300);
    let claims = json!({
        "iss": s.oidc.issuer(realm_id),
        "sub": username,
        "aud": service,
        "iat": now_secs,
        "nbf": now_secs,
        "exp": now_secs + ttl_u64,
        "jti": Uuid::new_v4().to_string(),
        "access": access_entries,
    });
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(kid);
    let token = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_der(&seed),
    )
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "jwt sign error".into()))?;

    let issued_at = chrono::Utc::now().to_rfc3339();
    let tx = s.pool.begin().await.map_err(db_error)?;
    audit_user(
        &tx,
        tenant_id,
        user_id,
        "docker.token_issued",
        realm_id,
        json!({"realm_id": realm_id, "service": service, "scope_count": scopes.len()}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "token": token,
            "access_token": token,
            "expires_in": ttl_secs,
            "issued_at": issued_at,
        })),
    )
        .into_response())
}
