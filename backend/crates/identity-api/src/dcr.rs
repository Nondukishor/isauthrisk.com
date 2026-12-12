//! OAuth 2.0 Dynamic Client Registration (RFC 7591) & Client Configuration Management (RFC 7592).
//!
//! Security invariants:
//! - Disabled by default per realm (`realm_dcr_policies.enabled = false`).
//! - Requires a hashed Initial Access Token (`iat_...`) by default, atomically decremented
//!   inside the registration transaction (supports expiry, max_uses, and operator revocation).
//! - Enforces realm `client_policy`, exact HTTPS redirect URIs (no fragments, wildcards, or
//!   userinfo), optional `allowed_redirect_hosts`, and atomic `max_clients` quota per realm.
//! - Dynamically registered clients are always marked `third_party = true` (mandatory user consent
//!   and shorter third-party token lifetimes).
//! - RFC 7592 `GET`/`PUT`/`DELETE` require the client's hashed Registration Access Token
//!   (`rat_...`), strictly bound to `(realm_id, client_id)` and never accepting OAuth access or
//!   operator tokens. `DELETE` revokes all active tokens/codes/PAR rows and invalidates the RAT.
use crate::*;
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

const MAX_REDIRECT_URIS: usize = 20;
const MAX_ALLOWED_HOSTS: usize = 50;
const MIN_IAT_TTL_SECONDS: i64 = 60;
const MAX_IAT_TTL_SECONDS: i64 = 2_592_000;
const DEFAULT_IAT_TTL_SECONDS: i64 = 3_600;
const MIN_MAX_CLIENTS: i32 = 1;
const MAX_MAX_CLIENTS: i32 = 10_000;
const MAX_IAT_USES: i32 = 1_000;

fn dcr_error(status: StatusCode, code: &'static str) -> ApiError {
    (status, code.into())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DcrPolicy {
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub require_initial_access_token: bool,
    #[serde(default = "default_max_clients")]
    pub max_clients: i32,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_max_clients() -> i32 {
    100
}

impl Default for DcrPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            require_initial_access_token: true,
            max_clients: default_max_clients(),
            allowed_redirect_hosts: Vec::new(),
        }
    }
}

fn valid_hostname(raw: &str) -> Option<String> {
    let host = raw.trim().to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || host.contains('/')
        || host.contains(':')
        || host.contains('*')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return None;
    }
    if host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        Some(host)
    } else {
        None
    }
}

impl DcrPolicy {
    fn validate_and_normalize(&mut self) -> Result<(), ApiError> {
        if !(MIN_MAX_CLIENTS..=MAX_MAX_CLIENTS).contains(&self.max_clients) {
            return Err(invalid("max_clients must be between 1 and 10000"));
        }
        if self.allowed_redirect_hosts.len() > MAX_ALLOWED_HOSTS {
            return Err(invalid("too many allowed_redirect_hosts (max 50)"));
        }
        let mut normalized = Vec::with_capacity(self.allowed_redirect_hosts.len());
        let mut seen = HashSet::new();
        for raw in &self.allowed_redirect_hosts {
            let host = valid_hostname(raw).ok_or_else(|| {
                invalid("allowed_redirect_hosts must contain valid DNS hostnames without wildcards or ports")
            })?;
            if seen.insert(host.clone()) {
                normalized.push(host);
            }
        }
        self.allowed_redirect_hosts = normalized;
        Ok(())
    }
}

pub(crate) async fn load_policy(pool: &PgPool, realm: Uuid) -> Result<DcrPolicy, ApiError> {
    let row = sqlx::query(
        "SELECT enabled, require_initial_access_token, max_clients, allowed_redirect_hosts
         FROM realm_dcr_policies WHERE realm_id=$1",
    )
    .bind(realm)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Ok(DcrPolicy::default());
    };
    Ok(DcrPolicy {
        enabled: row.try_get("enabled").map_err(db_error)?,
        require_initial_access_token: row
            .try_get("require_initial_access_token")
            .map_err(db_error)?,
        max_clients: row.try_get("max_clients").map_err(db_error)?,
        allowed_redirect_hosts: row.try_get("allowed_redirect_hosts").map_err(db_error)?,
    })
}

pub(crate) async fn is_enabled(pool: &PgPool, realm: Uuid) -> Result<bool, ApiError> {
    Ok(load_policy(pool, realm).await?.enabled)
}

pub(crate) async fn get_policy(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
) -> Result<Json<DcrPolicy>, ApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realms WHERE id=$1)")
        .bind(realm)
        .fetch_one(&s.pool)
        .await
        .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    Ok(Json(load_policy(&s.pool, realm).await?))
}

pub(crate) async fn put_policy(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
    Json(mut policy): Json<DcrPolicy>,
) -> Result<Json<DcrPolicy>, ApiError> {
    policy.validate_and_normalize()?;
    let mut tx = s.pool.begin().await.map_err(db_error)?;
    let tenant: Uuid = sqlx::query_scalar(
        "INSERT INTO realm_dcr_policies(
             realm_id, tenant_id, enabled, require_initial_access_token, max_clients, allowed_redirect_hosts
         )
         SELECT r.id, r.tenant_id, $2, $3, $4, $5 FROM realms r WHERE r.id=$1 AND r.enabled
         ON CONFLICT (realm_id) DO UPDATE
         SET enabled=EXCLUDED.enabled,
             require_initial_access_token=EXCLUDED.require_initial_access_token,
             max_clients=EXCLUDED.max_clients,
             allowed_redirect_hosts=EXCLUDED.allowed_redirect_hosts,
             updated_at=now()
         RETURNING tenant_id",
    )
    .bind(realm)
    .bind(policy.enabled)
    .bind(policy.require_initial_access_token)
    .bind(policy.max_clients)
    .bind(&policy.allowed_redirect_hosts)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    sqlx::query(
        "INSERT INTO audit_events(tenant_id,actor_kind,action,resource_id,details)
         VALUES($1,'operator','dcr.policy_updated',$2,$3)",
    )
    .bind(tenant)
    .bind(realm)
    .bind(serde_json::to_value(&policy).map_err(|_| invalid("invalid policy"))?)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(policy))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateIatRequest {
    #[serde(default)]
    description: String,
    #[serde(default = "default_iat_ttl")]
    expires_in_seconds: i64,
    #[serde(default = "default_iat_uses")]
    max_uses: i32,
}

fn default_iat_ttl() -> i64 {
    DEFAULT_IAT_TTL_SECONDS
}

fn default_iat_uses() -> i32 {
    1
}

#[derive(Serialize)]
pub(crate) struct IatView {
    id: Uuid,
    description: String,
    max_uses: i32,
    uses: i32,
    expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<String>,
    created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    initial_access_token: Option<String>,
}

pub(crate) async fn create_iat(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateIatRequest>,
) -> Result<(StatusCode, Json<IatView>), ApiError> {
    let description = req.description.trim();
    if description.len() > 200 || description.chars().any(char::is_control) {
        return Err(invalid(
            "description must be at most 200 non-control characters",
        ));
    }
    if !(MIN_IAT_TTL_SECONDS..=MAX_IAT_TTL_SECONDS).contains(&req.expires_in_seconds) {
        return Err(invalid("expires_in_seconds must be between 60 and 2592000"));
    }
    if !(1..=MAX_IAT_USES).contains(&req.max_uses) {
        return Err(invalid("max_uses must be between 1 and 1000"));
    }
    let mut tx = s.pool.begin().await.map_err(db_error)?;
    let tenant: Uuid = sqlx::query_scalar("SELECT tenant_id FROM realms WHERE id=$1 AND enabled")
        .bind(realm)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    let id = Uuid::new_v4();
    let token = format!("iat_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = Sha256::digest(token.as_bytes()).to_vec();
    let row = sqlx::query(
        "INSERT INTO oauth_dcr_initial_tokens(
             id, realm_id, tenant_id, token_hash, description, max_uses, expires_at
         ) VALUES($1,$2,$3,$4,$5,$6,now() + make_interval(secs => $7))
         RETURNING expires_at, created_at",
    )
    .bind(id)
    .bind(realm)
    .bind(tenant)
    .bind(&token_hash)
    .bind(description)
    .bind(req.max_uses)
    .bind(req.expires_in_seconds as f64)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(db_error)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(db_error)?;
    sqlx::query(
        "INSERT INTO audit_events(tenant_id,actor_kind,action,resource_id,details)
         VALUES($1,'operator','dcr.iat_created',$2,$3)",
    )
    .bind(tenant)
    .bind(id)
    .bind(json!({"realm_id": realm, "max_uses": req.max_uses, "expires_in_seconds": req.expires_in_seconds}))
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(IatView {
            id,
            description: description.to_owned(),
            max_uses: req.max_uses,
            uses: 0,
            expires_at: expires_at.to_rfc3339(),
            revoked_at: None,
            created_at: created_at.to_rfc3339(),
            initial_access_token: Some(token),
        }),
    ))
}

pub(crate) async fn list_iats(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<IatView>>, ApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realms WHERE id=$1)")
        .bind(realm)
        .fetch_one(&s.pool)
        .await
        .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let rows = sqlx::query(
        "SELECT id, description, max_uses, uses, expires_at, revoked_at, created_at
         FROM oauth_dcr_initial_tokens
         WHERE realm_id=$1
         ORDER BY created_at DESC",
    )
    .bind(realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let items = rows
        .into_iter()
        .map(|r| {
            Ok(IatView {
                id: r.try_get("id").map_err(db_error)?,
                description: r.try_get("description").map_err(db_error)?,
                max_uses: r.try_get("max_uses").map_err(db_error)?,
                uses: r.try_get("uses").map_err(db_error)?,
                expires_at: r
                    .try_get::<DateTime<Utc>, _>("expires_at")
                    .map_err(db_error)?
                    .to_rfc3339(),
                revoked_at: r
                    .try_get::<Option<DateTime<Utc>>, _>("revoked_at")
                    .map_err(db_error)?
                    .map(|dt| dt.to_rfc3339()),
                created_at: r
                    .try_get::<DateTime<Utc>, _>("created_at")
                    .map_err(db_error)?
                    .to_rfc3339(),
                initial_access_token: None,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(items))
}

pub(crate) async fn revoke_iat(
    State(s): State<Shared>,
    Path((realm, token_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut tx = s.pool.begin().await.map_err(db_error)?;
    let tenant: Option<Uuid> = sqlx::query_scalar(
        "UPDATE oauth_dcr_initial_tokens
         SET revoked_at=COALESCE(revoked_at, now())
         WHERE id=$1 AND realm_id=$2
         RETURNING tenant_id",
    )
    .bind(token_id)
    .bind(realm)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    let tenant = tenant.ok_or((
        StatusCode::NOT_FOUND,
        "initial access token not found".into(),
    ))?;
    sqlx::query(
        "INSERT INTO audit_events(tenant_id,actor_kind,action,resource_id,details)
         VALUES($1,'operator','dcr.iat_revoked',$2,$3)",
    )
    .bind(tenant)
    .bind(token_id)
    .bind(json!({"realm_id": realm}))
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(crate) struct RegisterMetadata {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    jwks: Option<Value>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    require_signed_request_object: bool,
    #[serde(default)]
    backchannel_logout_uri: Option<String>,
    #[serde(default)]
    backchannel_logout_session_required: bool,
}

#[derive(Serialize)]
pub(crate) struct ClientMetadataResponse {
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    post_logout_redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    token_endpoint_auth_method: String,
    require_signed_request_object: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_access_token: Option<String>,
    registration_client_uri: String,
}

struct ValidatedRegistration {
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    standard_flow_enabled: bool,
    client_credentials_enabled: bool,
    confidential: bool,
    auth_method: &'static str,
    policy_method: &'static str,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    require_signed_request_object: bool,
}

fn validate_https_uris(uris: &[String], allowed_hosts: &[String]) -> Result<(), ApiError> {
    if uris.len() > MAX_REDIRECT_URIS {
        return Err(dcr_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
    }
    for raw in uris {
        if raw.len() > 2048
            || !raw.starts_with("https://")
            || raw.contains('#')
            || raw.contains('*')
        {
            return Err(dcr_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
        }
        let parsed = url::Url::parse(raw)
            .map_err(|_| dcr_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"))?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(dcr_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
        }
        let host = parsed
            .host_str()
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| dcr_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"))?;
        if !allowed_hosts.is_empty() && !allowed_hosts.iter().any(|h| h == &host) {
            return Err(dcr_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
        }
    }
    Ok(())
}

fn validate_metadata(
    req: &RegisterMetadata,
    dcr_policy: &DcrPolicy,
    realm_policy: &client_policy::Policy,
) -> Result<ValidatedRegistration, ApiError> {
    let client_name = match &req.client_name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 200 || trimmed.chars().any(char::is_control) {
                return Err(dcr_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let grant_types = req
        .grant_types
        .clone()
        .unwrap_or_else(|| vec!["authorization_code".into()]);
    if grant_types.is_empty() {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }
    let mut seen_grants = HashSet::new();
    for g in &grant_types {
        if !matches!(
            g.as_str(),
            "authorization_code" | "refresh_token" | "client_credentials"
        ) || !seen_grants.insert(g.as_str())
        {
            return Err(dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
            ));
        }
    }
    let standard_flow_enabled = grant_types.iter().any(|g| g == "authorization_code");
    let client_credentials_enabled = grant_types.iter().any(|g| g == "client_credentials");
    if grant_types.iter().any(|g| g == "refresh_token") && !standard_flow_enabled {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }

    let response_types = req.response_types.clone().unwrap_or_else(|| {
        if standard_flow_enabled {
            vec!["code".into()]
        } else {
            Vec::new()
        }
    });
    if standard_flow_enabled {
        if response_types != ["code"] {
            return Err(dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
            ));
        }
    } else if !response_types.is_empty() {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }

    let (auth_method, policy_method, confidential) = match req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic")
    {
        "none" => ("none", "none", false),
        "client_secret_basic" => ("client_secret_basic", "client_secret", true),
        "client_secret_post" => ("client_secret_post", "client_secret", true),
        "client_secret_jwt" => ("client_secret_jwt", "client_secret_jwt", true),
        "private_key_jwt" => ("private_key_jwt", "private_key_jwt", true),
        _ => {
            return Err(dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
            ));
        }
    };

    if client_credentials_enabled && !confidential {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }
    let has_keys = req.jwks.is_some() || req.jwks_uri.is_some();
    if (policy_method == "private_key_jwt") != has_keys
        || (req.jwks.is_some() && req.jwks_uri.is_some())
        || (req.require_signed_request_object && !has_keys)
    {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }
    if realm_policy.admits(policy_method).is_err() || (realm_policy.require_jar && !has_keys) {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }

    validate_https_uris(&req.redirect_uris, &dcr_policy.allowed_redirect_hosts)?;
    validate_https_uris(
        &req.post_logout_redirect_uris,
        &dcr_policy.allowed_redirect_hosts,
    )?;
    if standard_flow_enabled && req.redirect_uris.is_empty() {
        return Err(dcr_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"));
    }
    if !standard_flow_enabled
        && (!req.redirect_uris.is_empty()
            || !req.post_logout_redirect_uris.is_empty()
            || req.backchannel_logout_uri.is_some())
    {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }
    let backchannel_logout_uri =
        backchannel_logout::validate_optional_uri(req.backchannel_logout_uri.as_deref())
            .map_err(|_| dcr_error(StatusCode::BAD_REQUEST, "invalid_client_metadata"))?;

    Ok(ValidatedRegistration {
        client_name,
        redirect_uris: req.redirect_uris.clone(),
        post_logout_redirect_uris: req.post_logout_redirect_uris.clone(),
        grant_types,
        response_types,
        standard_flow_enabled,
        client_credentials_enabled,
        confidential,
        auth_method,
        policy_method,
        backchannel_logout_uri,
        backchannel_logout_session_required: req.backchannel_logout_session_required,
        require_signed_request_object: req.require_signed_request_object,
    })
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let tok = raw.strip_prefix("Bearer ")?.trim();
    (!tok.is_empty() && tok.len() <= 256).then_some(tok)
}

fn stored_auth_method(client_type: &str, has_jwks: bool, has_secret_jwt: bool) -> &'static str {
    if client_type == "public" {
        "none"
    } else if has_jwks {
        "private_key_jwt"
    } else if has_secret_jwt {
        "client_secret_jwt"
    } else {
        "client_secret_basic"
    }
}

fn grants_and_responses(
    standard_flow_enabled: bool,
    client_credentials_enabled: bool,
) -> (Vec<String>, Vec<String>) {
    let mut grants = Vec::new();
    let mut responses = Vec::new();
    if standard_flow_enabled {
        grants.push("authorization_code".into());
        grants.push("refresh_token".into());
        responses.push("code".into());
    }
    if client_credentials_enabled {
        grants.push("client_credentials".into());
    }
    (grants, responses)
}

/// RFC 7591 `POST /realms/{realm_id}/protocol/openid-connect/register`.
pub(crate) async fn register(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<RegisterMetadata>,
) -> Result<(StatusCode, Json<ClientMetadataResponse>), ApiError> {
    if req.client_id.is_some() {
        // Server assigns opaque client_id; caller cannot claim an arbitrary client_id.
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }
    let dcr_policy = load_policy(&s.pool, realm).await?;
    if !dcr_policy.enabled {
        return Err(dcr_error(StatusCode::FORBIDDEN, "access_denied"));
    }
    let maybe_bearer = bearer_token(&headers);
    if dcr_policy.require_initial_access_token && maybe_bearer.is_none() {
        return Err(dcr_error(StatusCode::UNAUTHORIZED, "invalid_token"));
    }
    if let Some(tok) = maybe_bearer
        && !tok.starts_with("iat_")
    {
        return Err(dcr_error(StatusCode::UNAUTHORIZED, "invalid_token"));
    }

    let realm_policy = client_policy::load(&s.pool, realm).await?;
    let validated = validate_metadata(&req, &dcr_policy, &realm_policy)?;

    // Validate/fetch JWKS before opening the DB transaction (never hold a TX over outbound HTTP).
    if let Some(jwks) = &req.jwks {
        client_assertion::validate_jwks(jwks)
            .map_err(|_| dcr_error(StatusCode::BAD_REQUEST, "invalid_client_metadata"))?;
    }
    let jwks = match &req.jwks_uri {
        Some(uri) => Some(
            client_assertion::fetch_jwks(uri)
                .await
                .map_err(|_| dcr_error(StatusCode::BAD_REQUEST, "invalid_client_metadata"))?,
        ),
        None => req.jwks.clone(),
    };

    let id = Uuid::new_v4();
    let client_id = format!("dcr_{}", Uuid::new_v4().simple());
    let rat = format!("rat_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let rat_hash = Sha256::digest(rat.as_bytes()).to_vec();

    let secret = if matches!(
        validated.policy_method,
        "client_secret" | "client_secret_jwt"
    ) {
        Some(format!(
            "{}{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        ))
    } else {
        None
    };
    let hashed = if let Some(ref sec) = secret {
        Some(
            Argon2::default()
                .hash_password(sec.as_bytes(), &SaltString::generate(&mut OsRng))
                .map_err(|_| dcr_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))?
                .to_string(),
        )
    } else {
        None
    };
    let secret_jwt_encrypted = match (&secret, validated.policy_method) {
        (Some(sec), "client_secret_jwt") => Some(
            s.oidc
                .seal_bound(&client_assertion::secret_aad(id), sec.as_bytes())
                .map_err(|_| dcr_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))?,
        ),
        _ => None,
    };

    let mut tx = s.pool.begin().await.map_err(db_error)?;
    // Lock the realm DCR policy row so concurrent registrations enforce max_clients atomically.
    let locked = sqlx::query(
        "SELECT tenant_id, enabled, require_initial_access_token, max_clients
         FROM realm_dcr_policies
         WHERE realm_id=$1
         FOR UPDATE",
    )
    .bind(realm)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| dcr_error(StatusCode::FORBIDDEN, "access_denied"))?;
    let tenant: Uuid = locked.try_get("tenant_id").map_err(db_error)?;
    let still_enabled: bool = locked.try_get("enabled").map_err(db_error)?;
    let still_require_iat: bool = locked
        .try_get("require_initial_access_token")
        .map_err(db_error)?;
    let max_clients: i32 = locked.try_get("max_clients").map_err(db_error)?;
    if !still_enabled {
        return Err(dcr_error(StatusCode::FORBIDDEN, "access_denied"));
    }
    if still_require_iat && maybe_bearer.is_none() {
        return Err(dcr_error(StatusCode::UNAUTHORIZED, "invalid_token"));
    }

    let mut used_iat_id: Option<Uuid> = None;
    if let Some(tok) = maybe_bearer {
        let iat_hash = Sha256::digest(tok.as_bytes()).to_vec();
        let consumed: Option<Uuid> = sqlx::query_scalar(
            "UPDATE oauth_dcr_initial_tokens
             SET uses = uses + 1
             WHERE realm_id=$1 AND token_hash=$2
               AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses
             RETURNING id",
        )
        .bind(realm)
        .bind(&iat_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
        used_iat_id =
            Some(consumed.ok_or_else(|| dcr_error(StatusCode::UNAUTHORIZED, "invalid_token"))?);
    }

    let active_dcr_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_clients WHERE realm_id=$1 AND dynamically_registered AND enabled",
    )
    .bind(realm)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    if active_dcr_count >= i64::from(max_clients) {
        return Err(dcr_error(StatusCode::FORBIDDEN, "access_denied"));
    }

    let kind = if validated.confidential {
        "confidential"
    } else {
        "public"
    };
    let issued_at: i64 = sqlx::query_scalar(
        "INSERT INTO oauth_clients(
             id, realm_id, client_id, redirect_uris, client_type, secret_hash,
             post_logout_redirect_uris, backchannel_logout_uri, backchannel_logout_session_required,
             client_credentials_enabled, jwks, jwks_uri, jwks_fetched_at, secret_jwt_encrypted,
             standard_flow_enabled, third_party, require_signed_request_object,
             dynamically_registered, registration_access_token_hash, dcr_client_name
         )
         SELECT $1, r.id, $3, $4, $5, $6,
                $7, $8, $9,
                $10, $11, $12, CASE WHEN $12::text IS NULL THEN NULL ELSE now() END, $13,
                $14, true, $15,
                true, $16, $17
         FROM realms r WHERE r.id=$2 AND r.enabled
         RETURNING floor(extract(epoch FROM created_at))::bigint",
    )
    .bind(id)
    .bind(realm)
    .bind(&client_id)
    .bind(json!(&validated.redirect_uris))
    .bind(kind)
    .bind(&hashed)
    .bind(json!(&validated.post_logout_redirect_uris))
    .bind(&validated.backchannel_logout_uri)
    .bind(validated.backchannel_logout_session_required)
    .bind(validated.client_credentials_enabled)
    .bind(&jwks)
    .bind(&req.jwks_uri)
    .bind(&secret_jwt_encrypted)
    .bind(validated.standard_flow_enabled)
    .bind(validated.require_signed_request_object)
    .bind(&rat_hash)
    .bind(&validated.client_name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| dcr_error(StatusCode::NOT_FOUND, "invalid_request"))?;

    sqlx::query(
        "INSERT INTO audit_events(tenant_id,actor_kind,action,resource_id,details)
         VALUES($1,'system','dcr.client_registered',$2,$3)",
    )
    .bind(tenant)
    .bind(id)
    .bind(json!({
        "realm_id": realm,
        "client_id": client_id,
        "auth_method": validated.auth_method,
        "iat_id": used_iat_id,
    }))
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    let back = s.oidc.backchannel_issuer(realm, &headers);
    let registration_client_uri = format!("{back}/protocol/openid-connect/register/{client_id}");
    let secret_expires = secret.as_ref().map(|_| 0);
    Ok((
        StatusCode::CREATED,
        Json(ClientMetadataResponse {
            client_id,
            client_secret: secret,
            client_id_issued_at: issued_at,
            client_secret_expires_at: secret_expires,
            client_name: validated.client_name,
            redirect_uris: validated.redirect_uris,
            post_logout_redirect_uris: validated.post_logout_redirect_uris,
            grant_types: validated.grant_types,
            response_types: validated.response_types,
            token_endpoint_auth_method: validated.auth_method.to_owned(),
            require_signed_request_object: validated.require_signed_request_object,
            backchannel_logout_uri: validated.backchannel_logout_uri,
            backchannel_logout_session_required: validated.backchannel_logout_session_required,
            registration_access_token: Some(rat),
            registration_client_uri,
        }),
    ))
}

async fn authenticate_rat(
    pool: &PgPool,
    realm: Uuid,
    client_id: &str,
    headers: &HeaderMap,
) -> Result<sqlx::postgres::PgRow, ApiError> {
    let token = bearer_token(headers)
        .filter(|t| t.starts_with("rat_"))
        .ok_or_else(|| dcr_error(StatusCode::UNAUTHORIZED, "invalid_token"))?;
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    sqlx::query(
        "SELECT c.id, r.tenant_id, c.client_id, c.client_type, c.dcr_client_name,
                c.redirect_uris, c.post_logout_redirect_uris, c.backchannel_logout_uri,
                c.backchannel_logout_session_required, c.standard_flow_enabled,
                c.client_credentials_enabled, c.require_signed_request_object,
                (c.jwks IS NOT NULL) AS has_jwks,
                (c.jwks_uri IS NOT NULL) AS has_jwks_uri,
                (c.secret_jwt_encrypted IS NOT NULL) AS has_secret_jwt,
                floor(extract(epoch FROM c.created_at))::bigint AS issued_at
         FROM oauth_clients c
         JOIN realms r ON r.id = c.realm_id
         WHERE c.realm_id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled
           AND c.dynamically_registered AND c.registration_access_token_hash=$3",
    )
    .bind(realm)
    .bind(client_id)
    .bind(&hash)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| dcr_error(StatusCode::UNAUTHORIZED, "invalid_token"))
}

/// RFC 7592 `GET /realms/{realm_id}/protocol/openid-connect/register/{client_id}`.
pub(crate) async fn read_client(
    Path((realm, client_id)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<ClientMetadataResponse>, ApiError> {
    let row = authenticate_rat(&s.pool, realm, &client_id, &headers).await?;
    let client_type: String = row.try_get("client_type").map_err(db_error)?;
    let has_jwks: bool = row.try_get("has_jwks").map_err(db_error)?;
    let has_secret_jwt: bool = row.try_get("has_secret_jwt").map_err(db_error)?;
    let standard_flow_enabled: bool = row.try_get("standard_flow_enabled").map_err(db_error)?;
    let client_credentials_enabled: bool = row
        .try_get("client_credentials_enabled")
        .map_err(db_error)?;
    let (grant_types, response_types) =
        grants_and_responses(standard_flow_enabled, client_credentials_enabled);
    let redirect_uris: Vec<String> =
        serde_json::from_value(row.try_get("redirect_uris").map_err(db_error)?)
            .map_err(|_| dcr_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))?;
    let post_logout_redirect_uris: Vec<String> =
        serde_json::from_value(row.try_get("post_logout_redirect_uris").map_err(db_error)?)
            .map_err(|_| dcr_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))?;
    let back = s.oidc.backchannel_issuer(realm, &headers);
    Ok(Json(ClientMetadataResponse {
        client_id: client_id.clone(),
        client_secret: None,
        client_id_issued_at: row.try_get("issued_at").map_err(db_error)?,
        client_secret_expires_at: None,
        client_name: row.try_get("dcr_client_name").map_err(db_error)?,
        redirect_uris,
        post_logout_redirect_uris,
        grant_types,
        response_types,
        token_endpoint_auth_method: stored_auth_method(&client_type, has_jwks, has_secret_jwt)
            .to_owned(),
        require_signed_request_object: row
            .try_get("require_signed_request_object")
            .map_err(db_error)?,
        backchannel_logout_uri: row.try_get("backchannel_logout_uri").map_err(db_error)?,
        backchannel_logout_session_required: row
            .try_get("backchannel_logout_session_required")
            .map_err(db_error)?,
        registration_access_token: None,
        registration_client_uri: format!("{back}/protocol/openid-connect/register/{client_id}"),
    }))
}

/// RFC 7592 `PUT /realms/{realm_id}/protocol/openid-connect/register/{client_id}`.
pub(crate) async fn update_client(
    Path((realm, client_id)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<RegisterMetadata>,
) -> Result<Json<ClientMetadataResponse>, ApiError> {
    let row = authenticate_rat(&s.pool, realm, &client_id, &headers).await?;
    if let Some(ref body_cid) = req.client_id
        && body_cid != &client_id
    {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }
    let pk: Uuid = row.try_get("id").map_err(db_error)?;
    let tenant: Uuid = row.try_get("tenant_id").map_err(db_error)?;
    let client_type: String = row.try_get("client_type").map_err(db_error)?;
    let has_jwks: bool = row.try_get("has_jwks").map_err(db_error)?;
    let has_jwks_uri: bool = row.try_get("has_jwks_uri").map_err(db_error)?;
    let has_secret_jwt: bool = row.try_get("has_secret_jwt").map_err(db_error)?;
    let issued_at: i64 = row.try_get("issued_at").map_err(db_error)?;
    let stored_method = stored_auth_method(&client_type, has_jwks, has_secret_jwt);

    let dcr_policy = load_policy(&s.pool, realm).await?;
    let realm_policy = client_policy::load(&s.pool, realm).await?;

    // Preserve stored auth method if omitted on PUT, and forbid switching method/confidentiality.
    let mut normalized_req = req;
    if normalized_req.token_endpoint_auth_method.is_none() {
        normalized_req.token_endpoint_auth_method = Some(stored_method.to_owned());
    }
    let stored_policy_method = if stored_method == "client_secret_basic" {
        "client_secret"
    } else {
        stored_method
    };
    let req_policy_method = match normalized_req
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or(stored_method)
    {
        "none" => "none",
        "client_secret_basic" | "client_secret_post" => "client_secret",
        "client_secret_jwt" => "client_secret_jwt",
        "private_key_jwt" => "private_key_jwt",
        _ => {
            return Err(dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
            ));
        }
    };
    if req_policy_method != stored_policy_method {
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    }
    // For existing private_key_jwt clients, if neither jwks nor jwks_uri is passed on PUT, keep
    // existing keys by supplying a sentinel check separately.
    let keep_existing_keys = stored_policy_method == "private_key_jwt"
        && normalized_req.jwks.is_none()
        && normalized_req.jwks_uri.is_none();
    let new_jwks = if keep_existing_keys {
        None
    } else if let Some(ref jwks) = normalized_req.jwks {
        if has_jwks_uri {
            return Err(dcr_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
            ));
        }
        client_assertion::validate_jwks(jwks)
            .map_err(|_| dcr_error(StatusCode::BAD_REQUEST, "invalid_client_metadata"))?;
        Some(jwks.clone())
    } else if normalized_req.jwks_uri.is_some() {
        // Do not switch inline jwks <-> jwks_uri via PUT.
        return Err(dcr_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
        ));
    } else {
        None
    };

    // Build a temporary placeholder only when keeping existing keys so shared validation runs.
    if keep_existing_keys {
        normalized_req.jwks = Some(json!({"keys": []}));
    }
    let validated = validate_metadata(&normalized_req, &dcr_policy, &realm_policy)?;

    let mut tx = s.pool.begin().await.map_err(db_error)?;
    sqlx::query(
        "UPDATE oauth_clients
         SET dcr_client_name=$2,
             redirect_uris=$3,
             post_logout_redirect_uris=$4,
             backchannel_logout_uri=$5,
             backchannel_logout_session_required=$6,
             standard_flow_enabled=$7,
             client_credentials_enabled=$8,
             require_signed_request_object=$9,
             jwks=COALESCE($10, jwks),
             updated_at=now()
         WHERE id=$1 AND realm_id=$11 AND enabled AND dynamically_registered",
    )
    .bind(pk)
    .bind(&validated.client_name)
    .bind(json!(&validated.redirect_uris))
    .bind(json!(&validated.post_logout_redirect_uris))
    .bind(&validated.backchannel_logout_uri)
    .bind(validated.backchannel_logout_session_required)
    .bind(validated.standard_flow_enabled)
    .bind(validated.client_credentials_enabled)
    .bind(validated.require_signed_request_object)
    .bind(&new_jwks)
    .bind(realm)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "INSERT INTO audit_events(tenant_id,actor_kind,action,resource_id,details)
         VALUES($1,'system','dcr.client_updated',$2,$3)",
    )
    .bind(tenant)
    .bind(pk)
    .bind(json!({"realm_id": realm, "client_id": client_id}))
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    let back = s.oidc.backchannel_issuer(realm, &headers);
    Ok(Json(ClientMetadataResponse {
        client_id: client_id.clone(),
        client_secret: None,
        client_id_issued_at: issued_at,
        client_secret_expires_at: None,
        client_name: validated.client_name,
        redirect_uris: validated.redirect_uris,
        post_logout_redirect_uris: validated.post_logout_redirect_uris,
        grant_types: validated.grant_types,
        response_types: validated.response_types,
        token_endpoint_auth_method: validated.auth_method.to_owned(),
        require_signed_request_object: validated.require_signed_request_object,
        backchannel_logout_uri: validated.backchannel_logout_uri,
        backchannel_logout_session_required: validated.backchannel_logout_session_required,
        registration_access_token: None,
        registration_client_uri: format!("{back}/protocol/openid-connect/register/{client_id}"),
    }))
}

/// RFC 7592 `DELETE /realms/{realm_id}/protocol/openid-connect/register/{client_id}`.
pub(crate) async fn delete_client(
    Path((realm, client_id)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let row = authenticate_rat(&s.pool, realm, &client_id, &headers).await?;
    let pk: Uuid = row.try_get("id").map_err(db_error)?;
    let tenant: Uuid = row.try_get("tenant_id").map_err(db_error)?;

    let mut tx = s.pool.begin().await.map_err(db_error)?;
    sqlx::query(
        "UPDATE oauth_tokens SET revoked_at=now() WHERE realm_id=$1 AND client_pk=$2 AND revoked_at IS NULL",
    )
    .bind(realm)
    .bind(pk)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "UPDATE oauth_codes SET consumed_at=now() WHERE realm_id=$1 AND client_pk=$2 AND consumed_at IS NULL",
    )
    .bind(realm)
    .bind(pk)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "UPDATE oauth_pushed_requests SET consumed_at=now() WHERE realm_id=$1 AND client_pk=$2 AND consumed_at IS NULL",
    )
    .bind(realm)
    .bind(pk)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "UPDATE oauth_clients
         SET enabled=false, registration_access_token_hash=NULL, updated_at=now()
         WHERE id=$1 AND realm_id=$2 AND dynamically_registered",
    )
    .bind(pk)
    .bind(realm)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "INSERT INTO audit_events(tenant_id,actor_kind,action,resource_id,details)
         VALUES($1,'system','dcr.client_deleted',$2,$3)",
    )
    .bind(tenant)
    .bind(pk)
    .bind(json!({"realm_id": realm, "client_id": client_id}))
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dcr_policy_validates_bounds_and_hostnames() {
        let mut ok = DcrPolicy {
            enabled: true,
            require_initial_access_token: true,
            max_clients: 25,
            allowed_redirect_hosts: vec!["App.Example.COM".into(), "mcp.example.com".into()],
        };
        ok.validate_and_normalize().unwrap();
        assert_eq!(
            ok.allowed_redirect_hosts,
            vec!["app.example.com", "mcp.example.com"]
        );

        let mut bad_wild = DcrPolicy {
            allowed_redirect_hosts: vec!["*.example.com".into()],
            ..Default::default()
        };
        assert!(bad_wild.validate_and_normalize().is_err());

        let mut bad_port = DcrPolicy {
            allowed_redirect_hosts: vec!["app.example.com:8443".into()],
            ..Default::default()
        };
        assert!(bad_port.validate_and_normalize().is_err());

        let mut zero_cap = DcrPolicy {
            max_clients: 0,
            ..Default::default()
        };
        assert!(zero_cap.validate_and_normalize().is_err());
    }

    #[test]
    fn metadata_validation_enforces_https_hosts_grants_and_realm_policy() {
        let dcr_pol = DcrPolicy {
            enabled: true,
            require_initial_access_token: true,
            max_clients: 10,
            allowed_redirect_hosts: vec!["app.example.com".into()],
        };
        let realm_pol = client_policy::Policy::default();

        let base = || RegisterMetadata {
            client_id: None,
            client_name: Some("MCP Client".into()),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            grant_types: Some(vec!["authorization_code".into(), "refresh_token".into()]),
            response_types: Some(vec!["code".into()]),
            token_endpoint_auth_method: Some("none".into()),
            jwks: None,
            jwks_uri: None,
            require_signed_request_object: false,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
        };
        assert!(validate_metadata(&base(), &dcr_pol, &realm_pol).is_ok());

        // Disallowed redirect host rejected.
        let mut wrong_host = base();
        wrong_host.redirect_uris = vec!["https://evil.example.com/cb".into()];
        assert_eq!(
            validate_metadata(&wrong_host, &dcr_pol, &realm_pol)
                .err()
                .map(|e| e.1),
            Some("invalid_redirect_uri".into())
        );

        // HTTP redirect rejected.
        let mut http_uri = base();
        http_uri.redirect_uris = vec!["http://app.example.com/cb".into()];
        assert_eq!(
            validate_metadata(&http_uri, &dcr_pol, &realm_pol)
                .err()
                .map(|e| e.1),
            Some("invalid_redirect_uri".into())
        );

        // Implicit flow rejected.
        let mut implicit = base();
        implicit.response_types = Some(vec!["token".into()]);
        assert_eq!(
            validate_metadata(&implicit, &dcr_pol, &realm_pol)
                .err()
                .map(|e| e.1),
            Some("invalid_client_metadata".into())
        );

        // Public client requesting client_credentials rejected.
        let mut pub_cc = base();
        pub_cc.grant_types = Some(vec!["client_credentials".into()]);
        pub_cc.response_types = Some(vec![]);
        pub_cc.redirect_uris = vec![];
        assert_eq!(
            validate_metadata(&pub_cc, &dcr_pol, &realm_pol)
                .err()
                .map(|e| e.1),
            Some("invalid_client_metadata".into())
        );

        // Realm policy require_confidential blocks public DCR client.
        let strict_realm = client_policy::Policy {
            require_confidential: true,
            client_auth_methods: vec!["private_key_jwt".into()],
            ..Default::default()
        };
        assert_eq!(
            validate_metadata(&base(), &dcr_pol, &strict_realm)
                .err()
                .map(|e| e.1),
            Some("invalid_client_metadata".into())
        );
    }
}
