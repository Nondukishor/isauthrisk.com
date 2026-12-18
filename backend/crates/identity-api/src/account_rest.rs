//! Keycloak-compatible Account Management REST API: `/realms/{realm}/account/...`.
//!
//! Paths, JSON names and status codes follow Keycloak 26.4.2 as recorded in
//! `scripts/fixtures/keycloak-26.4.2-account.json`. Keycloak requires an access token whose
//! audience is the `account` client; here the equivalent is a live bearer access token of this
//! realm whose granted scope contains `account`, a client scope the operator assigns to the
//! clients that may manage accounts. Browser cookies are never accepted, so these routes need
//! no CSRF defence. DPoP-bound tokens are refused because no proof target is defined for them.
//!
//! The account logic itself is shared with the cookie-based console (`console.rs`).
use crate::console::{self, Caller};
use crate::db::{self, RowExt};
use crate::*;
use axum::extract::{Query, Request};
use axum::http::{HeaderValue, Method, header};
use axum::response::IntoResponse;
use identity_entity::{oauth_clients, oauth_consents, passkey_credentials};
use serde_json::{Value, json};

/// The scope that stands for Keycloak's `account` audience.
pub(crate) const ACCOUNT_SCOPE: &str = "account";

fn unauthorized() -> ApiError {
    (StatusCode::UNAUTHORIZED, "HTTP 401 Unauthorized".into())
}

/// Resolves the bearer token to the account it may manage.
async fn caller(
    s: &AppState,
    headers: &HeaderMap,
    method: &Method,
    realm: Uuid,
) -> Result<Caller, ApiError> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .filter(|t| t.len() == 96)
        .ok_or_else(unauthorized)?;
    let active = realms::Entity::find_by_id(realm)
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if !active {
        return Err((StatusCode::NOT_FOUND, "Realm not found.".into()));
    }
    let row = oidc::active_user_token(&s.pool, realm, token)
        .await?
        .ok_or_else(unauthorized)?;
    if row.col::<bool>("is_transient").map_err(db_error)? {
        return Err((
            StatusCode::FORBIDDEN,
            "Transient broker sessions have no stored account.".into(),
        ));
    }
    let bound: Option<String> = row.col("dpop_jkt").map_err(db_error)?;
    let scope: String = row.col("scope").map_err(db_error)?;
    if bound.is_some() || !scope.split_ascii_whitespace().any(|x| x == ACCOUNT_SCOPE) {
        return Err(unauthorized());
    }
    let session: Vec<u8> = row
        .col::<Option<Vec<u8>>>("session_hash")
        .map_err(db_error)?
        .ok_or_else(unauthorized)?;
    if !matches!(*method, Method::GET | Method::HEAD) {
        crate::impersonation::reject_impersonated(s, &session).await?;
    }
    Ok(Caller {
        tenant: row.col("tenant_id").map_err(db_error)?,
        user: row.col("user_id").map_err(db_error)?,
        session,
        realm,
    })
}

/// Account data is never cached. Errors get Keycloak bodies: `{"error": ...}` for 401 and
/// `{"errorMessage": ...}` otherwise; handlers that build their own JSON error are left alone.
async fn responses(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let status = response.status();
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));
    if !(status.is_client_error() || status.is_server_error()) || is_json {
        return response;
    }
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 8192).await.unwrap_or_default();
    let message = String::from_utf8_lossy(&bytes).into_owned();
    let mut out = if status == StatusCode::UNAUTHORIZED {
        (status, Json(json!({ "error": message }))).into_response()
    } else {
        (status, Json(json!({ "errorMessage": message }))).into_response()
    };
    if status == StatusCode::UNAUTHORIZED {
        out.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    for (name, value) in parts.headers.iter() {
        if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
            out.headers_mut().insert(name.clone(), value.clone());
        }
    }
    out
}

pub(crate) fn router() -> Router<Shared> {
    use axum::routing::{delete, get};
    let base = "/realms/{realm_id}/account";
    Router::new()
        .route(base, get(profile).post(update_profile))
        .route(&format!("{base}/"), get(profile).post(update_profile))
        .route(
            &format!("{base}/sessions"),
            get(sessions).delete(end_sessions),
        )
        .route(&format!("{base}/sessions/devices"), get(devices))
        .route(&format!("{base}/sessions/{{id}}"), delete(end_session))
        .route(&format!("{base}/credentials"), get(credentials))
        .route(
            &format!("{base}/credentials/{{id}}"),
            delete(remove_credential),
        )
        .route(&format!("{base}/linked-accounts"), get(linked_accounts))
        .route(&format!("{base}/linked-accounts/{{alias}}"), delete(unlink))
        .route(&format!("{base}/applications"), get(applications))
        .route(
            &format!("{base}/applications/{{client_id}}/consent"),
            get(consent)
                .post(grant_consent)
                .put(grant_consent)
                .delete(revoke_consent),
        )
        .layer(middleware::from_fn(responses))
}

// ---- Profile ----

/// One user-profile attribute; validators mirror the checks `apply_profile` enforces.
fn attribute(name: &str, required: bool, read_only: bool, validators: Value) -> Value {
    json!({"name": name, "displayName": format!("${{{name}}}"), "required": required,
           "readOnly": read_only, "multivalued": false, "annotations": {}, "validators": validators})
}

async fn profile(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let r = db::raw("SELECT u.username,u.email,u.email_verified,u.first_name,u.last_name,EXISTS(SELECT 1 FROM ldap_identity_links l WHERE l.tenant_id=u.tenant_id AND l.user_id=u.id) AS directory FROM users u WHERE u.tenant_id=$1 AND u.id=$2")
        .bind(c.tenant).bind(c.user).fetch_one(&s.pool).await.map_err(db_error)?;
    let directory: bool = r.col("directory").map_err(db_error)?;
    let mut out = json!({
        "id": c.user,
        "username": r.col::<String>("username").map_err(db_error)?,
        "emailVerified": r.col::<bool>("email_verified").map_err(db_error)?,
        "userProfileMetadata": {
            "attributes": [
                attribute("username", true, true, json!({})),
                attribute("email", false, directory, json!({
                    "email": {"ignore.empty.value": true},
                    "length": {"max": 254, "ignore.empty.value": true},
                })),
                attribute("firstName", false, directory, json!({
                    "length": {"max": 100, "ignore.empty.value": true},
                })),
                attribute("lastName", false, directory, json!({
                    "length": {"max": 100, "ignore.empty.value": true},
                })),
            ],
            "groups": [],
        },
    });
    // Like Keycloak, unset attributes are omitted rather than sent as null.
    for (key, column) in [
        ("email", "email"),
        ("firstName", "first_name"),
        ("lastName", "last_name"),
    ] {
        if let Some(v) = r.col::<Option<String>>(column).map_err(db_error)? {
            out[key] = Value::String(v);
        }
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileBody {
    username: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
}

/// Keycloak's user-profile validation error, naming the offending field.
fn field_error(field: &str, message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(
            json!({"field": field, "errorMessage": message, "params": [field],
                    "errors": [{"field": field, "errorMessage": message, "params": [field]}]}),
        ),
    )
        .into_response()
}

async fn update_profile(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(p): Json<ProfileBody>,
) -> Result<Response, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let username = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(c.tenant))
        .filter(users::COLUMN.id.eq(c.user))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("user".into())))?
        .username;
    if p.username.as_deref().is_some_and(|u| u != username) {
        return Ok(field_error("username", "error-user-attribute-read-only"));
    }
    let email = p.email.as_deref().map(str::trim).filter(|e| !e.is_empty());
    if email.is_some_and(|e| !flows::valid_email(e)) {
        return Ok(field_error("email", "error-invalid-email"));
    }
    for (field, value) in [("firstName", &p.first_name), ("lastName", &p.last_name)] {
        if flows::clean_name(value.as_deref()).is_err() {
            return Ok(field_error(field, "error-invalid-length"));
        }
    }
    console::apply_profile(
        &s,
        &c,
        console::ProfileUpdate::names(p.email, p.first_name, p.last_name),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---- Sessions ----

/// Coarse `Name/Major` browser and OS labels from a User-Agent, as Keycloak reports them.
fn browser_label(ua: &str) -> String {
    for (marker, name) in [
        ("Edg/", "Edge"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Version/", "Safari"),
    ] {
        if let Some(rest) = ua.split(marker).nth(1) {
            let major = rest.split(['.', ' ']).next().unwrap_or("");
            if !major.is_empty() && major.chars().all(|c| c.is_ascii_digit()) {
                return format!("{name}/{major}");
            }
        }
    }
    "Other/Unknown".into()
}
fn os_label(ua: &str) -> &'static str {
    if ua.contains("Android") {
        "Android"
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        "iOS"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Mac OS X") {
        "Mac OS X"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        "Other"
    }
}

struct SessionRow {
    rep: Value,
    current: bool,
    user_agent: String,
    last_access: i64,
    ip: String,
}

async fn load_sessions(s: &AppState, c: &Caller) -> Result<Vec<SessionRow>, ApiError> {
    // The login transaction writes the session and its `session.started` audit event together, so
    // both carry the same `now()`; that equality ties the recorded IP and User-Agent to the session.
    let rows = db::raw("SELECT s.id,s.token_hash=$3 AS current,extract(epoch FROM s.created_at)::bigint AS started,extract(epoch FROM s.refresh_expires_at)::bigint AS expires,extract(epoch FROM GREATEST(s.created_at,(SELECT max(t.created_at) FROM oauth_tokens t WHERE t.session_hash=s.token_hash)))::bigint AS last_access,a.details->>'client_ip' AS ip,a.details->>'user_agent' AS ua,s.token_hash FROM user_sessions s LEFT JOIN LATERAL (SELECT e.details FROM audit_events e WHERE e.tenant_id=s.tenant_id AND e.actor_id=s.user_id AND e.action='session.started' AND e.recorded_at=s.created_at LIMIT 1) a ON true WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.refresh_expires_at>now() ORDER BY s.created_at DESC LIMIT 100")
        .bind(c.tenant).bind(c.user).bind(&c.session).fetch_all(&s.pool).await.map_err(db_error)?;
    let clients = db::raw("SELECT t.session_hash,c.client_id,c.display_name,c.builtin IS NULL AS consent_required,bool_or(t.kind='refresh' AND ' '||t.scope||' ' LIKE '% offline_access %') AS offline FROM oauth_tokens t JOIN oauth_clients c ON c.id=t.client_pk WHERE t.tenant_id=$1 AND t.user_id=$2 AND t.revoked_at IS NULL AND t.expires_at>now() AND t.session_hash IS NOT NULL GROUP BY t.session_hash,c.client_id,c.display_name,c.builtin ORDER BY c.client_id")
        .bind(c.tenant).bind(c.user).fetch_all(&s.pool).await.map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let hash: Vec<u8> = r.col("token_hash").map_err(db_error)?;
            let mut list = Vec::new();
            for k in &clients {
                if k.col::<Vec<u8>>("session_hash").map_err(db_error)? != hash {
                    continue;
                }
                let mut client = json!({
                    "clientId": k.col::<String>("client_id").map_err(db_error)?,
                    "userConsentRequired": k.col::<bool>("consent_required").map_err(db_error)?,
                    "inUse": true,
                    "offlineAccess": k.col::<bool>("offline").map_err(db_error)?,
                });
                if let Some(name) = k.col::<Option<String>>("display_name").map_err(db_error)? {
                    client["clientName"] = Value::String(name);
                }
                list.push(client);
            }
            let user_agent: String = r
                .col::<Option<String>>("ua")
                .map_err(db_error)?
                .unwrap_or_default();
            let ip: String = r
                .col::<Option<String>>("ip")
                .map_err(db_error)?
                .unwrap_or_default();
            let last_access: i64 = r.col("last_access").map_err(db_error)?;
            let current: bool = r.col("current").map_err(db_error)?;
            let mut rep = json!({
                    "id": r.col::<Uuid>("id").map_err(db_error)?,
                    "ipAddress": ip,
                    "started": r.col::<i64>("started").map_err(db_error)?,
                    "lastAccess": last_access,
                    "expires": r.col::<i64>("expires").map_err(db_error)?,
                    "browser": browser_label(&user_agent),
                "clients": list,
            });
            // Like Keycloak, only the caller's own session carries `current`.
            if current {
                rep["current"] = Value::Bool(true);
            }
            Ok(SessionRow {
                rep,
                current,
                user_agent,
                last_access,
                ip,
            })
        })
        .collect()
}

async fn sessions(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    Ok(Json(
        load_sessions(&s, &c)
            .await?
            .into_iter()
            .map(|row| row.rep)
            .collect(),
    ))
}

/// Sessions grouped by device, which is identified by its User-Agent.
async fn devices(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let mut groups: Vec<(String, Vec<SessionRow>)> = Vec::new();
    for row in load_sessions(&s, &c).await? {
        match groups.iter_mut().find(|(ua, _)| *ua == row.user_agent) {
            Some((_, list)) => list.push(row),
            None => groups.push((row.user_agent.clone(), vec![row])),
        }
    }
    Ok(Json(
        groups
            .into_iter()
            .map(|(ua, list)| {
                let current = list.iter().any(|r| r.current);
                let last_access = list.iter().map(|r| r.last_access).max().unwrap_or(0);
                let ip = list.first().map(|r| r.ip.clone()).unwrap_or_default();
                json!({
                    "id": hex::encode(&Sha256::digest(ua.as_bytes())[..16]),
                    "ipAddress": ip,
                    "os": os_label(&ua),
                    "osVersion": "Unknown",
                    "browser": browser_label(&ua),
                    "device": "Other",
                    "lastAccess": last_access,
                    "current": current,
                    "mobile": ua.contains("Mobile"),
                    "sessions": list.into_iter().map(|r| r.rep).collect::<Vec<_>>(),
                })
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct EndSessions {
    #[serde(default)]
    current: bool,
}

/// `current=true` ends every session, including the caller's; the default keeps the caller's.
async fn end_sessions(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Query(q): Query<EndSessions>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let done = db::raw(
        "DELETE FROM user_sessions WHERE tenant_id=$1 AND user_id=$2 AND ($3 OR token_hash<>$4)",
    )
    .bind(c.tenant)
    .bind(c.user)
    .bind(q.current)
    .bind(&c.session)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    console::audit_by(
        &s.pool,
        &c,
        "account.sessions_ended",
        c.user,
        json!({"count": done, "include_current": q.current}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Idempotent like Keycloak: an unknown or foreign session id also answers 204.
async fn end_session(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.id.eq(id))
        .filter(user_sessions::COLUMN.tenant_id.eq(c.tenant))
        .filter(user_sessions::COLUMN.user_id.eq(c.user))
        .exec(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Credentials ----

/// Stable credential ids for the single-row password and TOTP credentials.
fn credential_id(c: &Caller, kind: &str) -> Uuid {
    let digest = Sha256::digest(format!("account-credential:{kind}:{}:{}", c.tenant, c.user));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

fn container(
    kind: &str,
    category: &str,
    icon: &str,
    create: Option<&str>,
    update: Option<&str>,
    removeable: bool,
    metadatas: Vec<Value>,
) -> Value {
    let mut out = json!({
        "type": kind, "category": category,
        "displayName": format!("{kind}-display-name"), "helptext": format!("{kind}-help-text"),
        "iconCssClass": icon, "removeable": removeable, "userCredentialMetadatas": metadatas,
    });
    if let Some(a) = create {
        out["createAction"] = Value::String(a.into());
    }
    if let Some(a) = update {
        out["updateAction"] = Value::String(a.into());
    }
    out
}
fn metadata(id: Uuid, kind: &str, created_ms: i64) -> Value {
    // Keycloak puts algorithm parameters in `credentialData`; none are disclosed here.
    json!({"credential": {"id": id, "type": kind, "createdDate": created_ms, "credentialData": "{}"}})
}

async fn credentials(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let password: Option<i64> = db::raw("SELECT (extract(epoch FROM updated_at)*1000)::bigint FROM user_credentials WHERE tenant_id=$1 AND user_id=$2")
        .bind(c.tenant).bind(c.user).fetch_scalar_optional(&s.pool).await.map_err(db_error)?;
    let totp: Option<i64> = db::raw("SELECT (extract(epoch FROM created_at)*1000)::bigint FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND enabled")
        .bind(c.tenant).bind(c.user).fetch_scalar_optional(&s.pool).await.map_err(db_error)?;
    let passkeys = db::raw("SELECT id,(extract(epoch FROM created_at)*1000)::bigint AS created FROM passkey_credentials WHERE tenant_id=$1 AND user_id=$2 ORDER BY created_at")
        .bind(c.tenant).bind(c.user).fetch_all(&s.pool).await.map_err(db_error)?
        .into_iter()
        .map(|r| Ok(metadata(r.col("id").map_err(db_error)?, "webauthn-passwordless", r.col("created").map_err(db_error)?)))
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(vec![
        container(
            "password",
            "basic-authentication",
            "kcAuthenticatorPasswordClass",
            None,
            Some("UPDATE_PASSWORD"),
            false,
            password
                .map(|ms| metadata(credential_id(&c, "password"), "password", ms))
                .into_iter()
                .collect(),
        ),
        container(
            "otp",
            "two-factor",
            "kcAuthenticatorOTPClass",
            Some("CONFIGURE_TOTP"),
            Some("CONFIGURE_TOTP"),
            true,
            totp.map(|ms| metadata(credential_id(&c, "otp"), "otp", ms))
                .into_iter()
                .collect(),
        ),
        container(
            "webauthn-passwordless",
            "passwordless",
            "kcAuthenticatorWebAuthnPasswordlessClass",
            Some("webauthn-register-passwordless"),
            None,
            true,
            passkeys,
        ),
    ]))
}

async fn remove_credential(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    if id == credential_id(&c, "password") {
        return Err(invalid("password credentials cannot be removed"));
    }
    if id == credential_id(&c, "otp") {
        let done = user_totp::Entity::delete_many()
            .filter(user_totp::COLUMN.tenant_id.eq(c.tenant))
            .filter(user_totp::COLUMN.user_id.eq(c.user))
            .filter(user_totp::COLUMN.enabled.eq(true))
            .exec(&s.pool)
            .await
            .map_err(db_error)?
            .rows_affected;
        if done == 1 {
            console::audit_by(&s.pool, &c, "account.totp_removed", c.user, json!({})).await?;
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
    } else {
        let passkey = passkey_credentials::Entity::find_by_id(id)
            .filter(passkey_credentials::COLUMN.tenant_id.eq(c.tenant))
            .filter(passkey_credentials::COLUMN.user_id.eq(c.user))
            .one(&s.pool)
            .await
            .map_err(db_error)?
            .is_some();
        if passkey {
            console::remove_passkey_as(&s, &c, id)
                .await
                .map_err(|(status, m)| {
                    // Keycloak answers a refused removal with 400.
                    (
                        if status == StatusCode::CONFLICT {
                            StatusCode::BAD_REQUEST
                        } else {
                            status
                        },
                        m,
                    )
                })?;
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
    }
    Ok((
        StatusCode::NOT_FOUND,
        Json(json!({"error": "Credential not found"})),
    )
        .into_response())
}

// ---- Linked accounts ----

async fn linked_accounts(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let rows = db::raw("SELECT p.alias,p.display_name,p.protocol,p.configuration ? 'preset' AS social,l.external_sub FROM external_identity_providers p LEFT JOIN external_identity_links l ON l.provider_id=p.id AND l.tenant_id=$1 AND l.user_id=$2 WHERE p.realm_id=$3 AND p.enabled AND p.protocol<>'ldap' ORDER BY p.alias")
        .bind(c.tenant).bind(c.user).bind(c.realm).fetch_all(&s.pool).await.map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let linked: Option<String> = r.col("external_sub").map_err(db_error)?;
            let mut out = json!({
                "connected": linked.is_some(),
                "social": r.col::<bool>("social").map_err(db_error)?,
                "providerAlias": r.col::<String>("alias").map_err(db_error)?,
                "providerName": r.col::<String>("protocol").map_err(db_error)?,
                "displayName": r.col::<String>("display_name").map_err(db_error)?,
            });
            if let Some(name) = linked {
                out["linkedUsername"] = Value::String(name);
            }
            Ok(out)
        })
        .collect::<Result<Vec<_>, ApiError>>()
        .map(Json)
}

async fn unlink(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, alias)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    // Keycloak answers both an unknown link and a refused removal with 400.
    console::unlink_as(&s, &c, &alias)
        .await
        .map_err(|(status, m)| match status {
            StatusCode::NOT_FOUND | StatusCode::CONFLICT => (StatusCode::BAD_REQUEST, m),
            _ => (status, m),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- Applications and consent ----

async fn client_pk(s: &AppState, realm: Uuid, client_id: &str) -> Result<Uuid, ApiError> {
    oauth_clients::Entity::find()
        .filter(oauth_clients::COLUMN.realm_id.eq(realm))
        .filter(oauth_clients::COLUMN.client_id.eq(client_id))
        .filter(oauth_clients::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .map(|m| m.id)
        .ok_or((
            StatusCode::NOT_FOUND,
            "No client with clientId found".into(),
        ))
}

/// The user's consent for one client, or `None` when nothing is granted. `openid` is implicit
/// in Keycloak and is not listed.
async fn consent_rep(s: &AppState, c: &Caller, client: Uuid) -> Result<Option<Value>, ApiError> {
    let rows = db::raw("SELECT g.scope,COALESCE(cs.id::text,g.scope) AS id,(extract(epoch FROM g.granted_at)*1000)::bigint AS ms FROM oauth_consents g LEFT JOIN client_scopes cs ON cs.realm_id=g.realm_id AND cs.name=g.scope WHERE g.realm_id=$1 AND g.client_pk=$2 AND g.tenant_id=$3 AND g.user_id=$4 AND g.scope<>'openid' ORDER BY g.scope")
        .bind(c.realm).bind(client).bind(c.tenant).bind(c.user).fetch_all(&s.pool).await.map_err(db_error)?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut times = Vec::new();
    let mut scopes = Vec::new();
    for r in rows {
        let name: String = r.col("scope").map_err(db_error)?;
        times.push(r.col::<i64>("ms").map_err(db_error)?);
        // Keycloak sends the display text twice, once under its historical misspelling.
        scopes.push(json!({"id": r.col::<String>("id").map_err(db_error)?,
                           "name": name, "displayText": name, "displayTest": name}));
    }
    Ok(Some(json!({
        "grantedScopes": scopes,
        "createdDate": times.iter().min(),
        "lastUpdatedDate": times.iter().max(),
    })))
}

async fn applications(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let rows = db::raw("SELECT k.id,k.client_id,k.display_name,k.builtin IS NULL AS consent_required,EXISTS(SELECT 1 FROM oauth_tokens t WHERE t.client_pk=k.id AND t.tenant_id=$1 AND t.user_id=$2 AND t.revoked_at IS NULL AND t.expires_at>now()) AS in_use,EXISTS(SELECT 1 FROM oauth_tokens t WHERE t.client_pk=k.id AND t.tenant_id=$1 AND t.user_id=$2 AND t.kind='refresh' AND t.revoked_at IS NULL AND t.expires_at>now() AND ' '||t.scope||' ' LIKE '% offline_access %') AS offline FROM oauth_clients k WHERE k.realm_id=$3 AND k.enabled AND (EXISTS(SELECT 1 FROM oauth_consents g WHERE g.client_pk=k.id AND g.tenant_id=$1 AND g.user_id=$2) OR EXISTS(SELECT 1 FROM oauth_tokens t WHERE t.client_pk=k.id AND t.tenant_id=$1 AND t.user_id=$2 AND t.revoked_at IS NULL AND t.expires_at>now())) ORDER BY k.client_id")
        .bind(c.tenant).bind(c.user).bind(c.realm).fetch_all(&s.pool).await.map_err(db_error)?;
    let mut out = Vec::new();
    for r in rows {
        let mut app = json!({
            "clientId": r.col::<String>("client_id").map_err(db_error)?,
            "userConsentRequired": r.col::<bool>("consent_required").map_err(db_error)?,
            "inUse": r.col::<bool>("in_use").map_err(db_error)?,
            "offlineAccess": r.col::<bool>("offline").map_err(db_error)?,
        });
        if let Some(name) = r.col::<Option<String>>("display_name").map_err(db_error)? {
            app["clientName"] = Value::String(name);
        }
        if let Some(consent) = consent_rep(&s, &c, r.col("id").map_err(db_error)?).await? {
            app["consent"] = consent;
        }
        out.push(app);
    }
    Ok(Json(out))
}

async fn consent(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, client_id)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let client = client_pk(&s, realm, &client_id).await?;
    Ok(match consent_rep(&s, &c, client).await? {
        Some(rep) => Json(rep).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

#[derive(Deserialize)]
struct GrantedScope {
    id: Option<String>,
    name: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConsentBody {
    granted_scopes: Vec<GrantedScope>,
}

/// Replaces the consent with the listed scopes. Each must be a client scope assigned to the
/// client, named by id or name; role policies still decide what a token finally receives.
async fn grant_consent(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, client_id)): Path<(Uuid, String)>,
    Json(body): Json<ConsentBody>,
) -> Result<Json<Value>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let client = client_pk(&s, realm, &client_id).await?;
    if body.granted_scopes.is_empty() || body.granted_scopes.len() > 64 {
        return Err(invalid("grantedScopes must list 1 to 64 scopes"));
    }
    let assigned = db::raw("SELECT cs.id::text AS id,cs.name FROM client_scope_assignments a JOIN client_scopes cs ON cs.id=a.scope_id WHERE a.client_pk=$1 AND a.realm_id=$2")
        .bind(client).bind(realm).fetch_all(&s.pool).await.map_err(db_error)?;
    let mut names = Vec::new();
    for wanted in &body.granted_scopes {
        let found = assigned.iter().find(|r| {
            let id: String = r.col("id").unwrap_or_default();
            let name: String = r.col("name").unwrap_or_default();
            wanted.id.as_deref() == Some(id.as_str())
                || wanted.name.as_deref() == Some(name.as_str())
        });
        let Some(row) = found else {
            return Err(invalid("scope is not assigned to the client"));
        };
        let name: String = row.col("name").map_err(db_error)?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    // Every grant here includes `openid`, so a consent made through this API covers it too.
    let has_openid = assigned
        .iter()
        .any(|r| r.col::<String>("name").ok().as_deref() == Some("openid"));
    if has_openid && !names.iter().any(|n| n == "openid") {
        names.push("openid".into());
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("DELETE FROM oauth_consents WHERE realm_id=$1 AND client_pk=$2 AND tenant_id=$3 AND user_id=$4 AND NOT (scope = ANY($5))")
        .bind(realm).bind(client).bind(c.tenant).bind(c.user).bind(&names).execute(&tx).await.map_err(db_error)?;
    for name in &names {
        db::raw("INSERT INTO oauth_consents(realm_id,client_pk,tenant_id,user_id,scope) VALUES($1,$2,$3,$4,$5) ON CONFLICT (realm_id,client_pk,tenant_id,user_id,scope) DO UPDATE SET granted_at=now()")
            .bind(realm).bind(client).bind(c.tenant).bind(c.user).bind(name).execute(&tx).await.map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    console::audit_by(
        &s.pool,
        &c,
        "account.consent_granted",
        client,
        json!({"scopes": names}),
    )
    .await?;
    consent_rep(&s, &c, client).await?.map(Json).ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "consent not stored".into(),
    ))
}

/// Removes the consent and revokes every token the client holds for the user. Keycloak revokes
/// only offline tokens; revoking all of them is the stricter choice.
async fn revoke_consent(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, client_id)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let client = client_pk(&s, realm, &client_id).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    oauth_consents::Entity::delete_many()
        .filter(oauth_consents::COLUMN.realm_id.eq(realm))
        .filter(oauth_consents::COLUMN.client_pk.eq(client))
        .filter(oauth_consents::COLUMN.tenant_id.eq(c.tenant))
        .filter(oauth_consents::COLUMN.user_id.eq(c.user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    db::raw("UPDATE oauth_tokens SET revoked_at=now() WHERE client_pk=$1 AND tenant_id=$2 AND user_id=$3 AND revoked_at IS NULL")
        .bind(client).bind(c.tenant).bind(c.user).execute(&tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    console::audit_by(&s.pool, &c, "account.consent_revoked", client, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn user_agent_labels() {
        let chrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        assert_eq!(browser_label(chrome), "Chrome/120");
        assert_eq!(os_label(chrome), "Mac OS X");
        let edge =
            "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0";
        assert_eq!(browser_label(edge), "Edge/120");
        assert_eq!(os_label(edge), "Windows");
        assert_eq!(browser_label("Python-urllib/3.13"), "Other/Unknown");
        assert_eq!(browser_label(""), "Other/Unknown");
        assert_eq!(os_label("curl/8"), "Other");
    }
}
