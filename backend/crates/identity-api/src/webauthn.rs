//! WebAuthn/passkey ceremony module. Requires configured HTTPS origin outside localhost.
//! Credential lookup is usernameless only after future discoverable-credential support;
//! current login intentionally uses tenant + username to prevent cross-tenant confusion.
use super::*;
use crate::db::{self, RowExt};
use axum::Json;
use identity_entity::{passkey_credentials, webauthn_challenges};
use serde_json::Value;
use url::Url;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

fn engine() -> Result<Webauthn, ApiError> {
    let origin = env::var("WEBAUTHN_ORIGIN").map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "WEBAUTHN_ORIGIN missing".into(),
        )
    })?;
    let rp_id = env::var("WEBAUTHN_RP_ID").map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "WEBAUTHN_RP_ID missing".into(),
        )
    })?;
    let url = Url::parse(&origin).map_err(|_| invalid("invalid WebAuthn origin"))?;
    if (url.scheme() != "https" && url.host_str() != Some("localhost"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(
            "WebAuthn origin must be an HTTPS origin (localhost HTTP allowed)",
        ));
    }
    WebauthnBuilder::new(&rp_id, &url)
        .map_err(|_| invalid("invalid WebAuthn RP ID or origin"))?
        .build()
        .map_err(|_| invalid("invalid WebAuthn configuration"))
}
async fn enrollment_identity(
    s: &AppState,
    headers: &HeaderMap,
) -> Result<(Uuid, Uuid, Vec<u8>, i64), ApiError> {
    let (tenant, user, session_hash) = if headers.get(axum::http::header::AUTHORIZATION).is_some() {
        session_identity(s, headers).await?
    } else {
        if !browser::origin_ok(headers) {
            return Err((StatusCode::FORBIDDEN, "invalid origin".into()));
        }
        let (tenant, user, session_hash, _) = browser::browser_identity(s, headers).await?;
        (tenant, user, session_hash)
    };
    crate::impersonation::reject_impersonated(s, &session_hash).await?;
    let row = db::raw("SELECT u.auth_version FROM user_sessions ss JOIN users u ON u.tenant_id=ss.tenant_id AND u.id=ss.user_id WHERE ss.token_hash=$1 AND ss.tenant_id=$2 AND ss.user_id=$3 AND ss.expires_at>now() AND ss.created_at>now()-interval '5 minutes' AND ss.acr='urn:identity:loa:2' AND u.enabled")
        .bind(&session_hash).bind(tenant).bind(user)
        .fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or((StatusCode::FORBIDDEN, "recent strong authentication is required to enroll a passkey".into()))?;
    let auth_version: i64 = row.col("auth_version").map_err(db_error)?;
    Ok((tenant, user, session_hash, auth_version))
}
fn bad_ceremony() -> ApiError {
    (
        StatusCode::UNAUTHORIZED,
        "invalid or expired WebAuthn ceremony".into(),
    )
}
fn bad_response() -> ApiError {
    (
        StatusCode::UNAUTHORIZED,
        "WebAuthn verification failed".into(),
    )
}

#[derive(Serialize)]
pub(super) struct Ceremony {
    ceremony_id: Uuid,
    options: Value,
}

async fn save_ceremony(
    s: &AppState,
    (tenant, user): (Uuid, Uuid),
    kind: &str,
    state: Value,
    options: Value,
    auth_version: i64,
    session_binding: Option<&[u8]>,
) -> Result<Json<Ceremony>, ApiError> {
    let id = Uuid::new_v4();
    webauthn_challenges::Entity::insert(webauthn_challenges::ActiveModel {
        challenge_hash: Set(Sha256::digest(id.as_bytes()).to_vec()),
        tenant_id: Set(tenant),
        user_id: Set(Some(user)),
        ceremony: Set(kind.into()),
        ceremony_id: Set(id),
        state_json: Set(Some(state)),
        auth_version: Set(auth_version),
        session_binding: Set(session_binding.map(<[u8]>::to_vec)),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(Ceremony {
        ceremony_id: id,
        options,
    }))
}

#[derive(Deserialize)]
pub(super) struct Finish {
    ceremony_id: Uuid,
    credential: Value,
}

async fn consume(
    s: &AppState,
    id: Uuid,
    kind: &str,
    tenant: Option<Uuid>,
    user: Option<Uuid>,
    session_binding: Option<&[u8]>,
) -> Result<(Uuid, Uuid, Value, i64), ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row=db::raw("DELETE FROM webauthn_challenges c WHERE c.ceremony_id=$1 AND c.ceremony=$2 AND c.expires_at>now() AND ($3::uuid IS NULL OR c.tenant_id=$3) AND ($4::uuid IS NULL OR c.user_id=$4) AND ($5::bytea IS NULL OR c.session_binding=$5) AND EXISTS(SELECT 1 FROM users u WHERE u.tenant_id=c.tenant_id AND u.id=c.user_id AND u.enabled AND u.auth_version=c.auth_version) RETURNING c.tenant_id,c.user_id,c.state_json,c.auth_version")
 .bind(id).bind(kind).bind(tenant).bind(user).bind(session_binding).fetch_optional(&tx).await.map_err(db_error)?.ok_or_else(bad_ceremony)?;
    let t: Uuid = row.col("tenant_id").map_err(db_error)?;
    let u: Uuid = row.col("user_id").map_err(db_error)?;
    let state: Value = row.col("state_json").map_err(db_error)?;
    let auth_version: i64 = row.col("auth_version").map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok((t, u, state, auth_version))
}

pub(super) async fn registration_start(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Ceremony>, ApiError> {
    let (tenant, user, session_binding, auth_version) = enrollment_identity(&s, &headers).await?;
    let username = users::Entity::find()
        .filter(users::COLUMN.id.eq(user))
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(bad_ceremony)?
        .username;
    let rows = passkey_credentials::Entity::find()
        .filter(passkey_credentials::COLUMN.tenant_id.eq(tenant))
        .filter(passkey_credentials::COLUMN.user_id.eq(user))
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    let keys: Vec<Passkey> = rows
        .into_iter()
        .map(|r| {
            let v = r
                .credential_json
                .ok_or_else(|| invalid("invalid stored passkey"))?;
            serde_json::from_value(v).map_err(|_| invalid("invalid stored passkey"))
        })
        .collect::<Result<_, _>>()?;
    let excludes = keys.iter().map(|k| k.cred_id().clone()).collect::<Vec<_>>();
    let (options, state) = engine()?
        .start_passkey_registration(user, &username, &username, Some(excludes))
        .map_err(|_| invalid("unable to start registration"))?;
    save_ceremony(
        &s,
        (tenant, user),
        "registration",
        serde_json::to_value(state).map_err(|_| invalid("serialization failed"))?,
        serde_json::to_value(options).map_err(|_| invalid("serialization failed"))?,
        auth_version,
        Some(&session_binding),
    )
    .await
}

pub(super) async fn registration_finish(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<Finish>,
) -> Result<StatusCode, ApiError> {
    let (tenant, user, session_binding, _) = enrollment_identity(&s, &headers).await?;
    let (t, u, raw, auth_version) = consume(
        &s,
        req.ceremony_id,
        "registration",
        Some(tenant),
        Some(user),
        Some(&session_binding),
    )
    .await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let active = db::raw(
        "SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2 AND enabled AND auth_version=$3 FOR UPDATE",
    )
    .bind(t)
    .bind(u)
    .bind(auth_version)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    if active.is_none() {
        return Err(bad_ceremony());
    }
    let session = db::raw(
        "SELECT 1 FROM user_sessions WHERE token_hash=$1 AND tenant_id=$2 AND user_id=$3 AND expires_at>clock_timestamp() AND created_at>clock_timestamp()-interval '5 minutes' AND acr='urn:identity:loa:2' FOR UPDATE",
    )
    .bind(&session_binding)
    .bind(t)
    .bind(u)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    if session.is_none() {
        return Err(bad_ceremony());
    }
    let state: PasskeyRegistration = serde_json::from_value(raw).map_err(|_| bad_ceremony())?;
    let response: RegisterPublicKeyCredential =
        serde_json::from_value(req.credential).map_err(|_| bad_response())?;
    let key = engine()?
        .finish_passkey_registration(&response, &state)
        .map_err(|_| bad_response())?;
    passkey_credentials::Entity::insert(passkey_credentials::ActiveModel {
        tenant_id: Set(t),
        user_id: Set(u),
        credential_id: Set(key.cred_id().as_ref().to_vec()),
        public_key_cose: Set(Vec::new()),
        credential_json: Set(Some(
            serde_json::to_value(&key).map_err(|_| invalid("serialization failed"))?,
        )),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit_user(&tx, t, u, "passkey.enrolled", u, serde_json::json!({})).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
pub(super) struct LoginStart {
    tenant_id: Uuid,
    /// Environment of the account. Required once the login name exists in more than one.
    realm_id: Option<Uuid>,
    username: String,
}
pub(super) async fn authentication_start(
    State(s): State<Shared>,
    Json(req): Json<LoginStart>,
) -> Result<Json<Ceremony>, ApiError> {
    if req.username.is_empty() || req.username.len() > 200 {
        return Err(bad_response());
    }
    login_security::check_throttle(&s, req.tenant_id, &req.username).await?;
    let matches = db::raw(
        "SELECT id,auth_version FROM users WHERE tenant_id=$1 AND username=$2 AND enabled
         AND ($3::uuid IS NULL OR realm_id=$3) LIMIT 2",
    )
    .bind(req.tenant_id)
    .bind(&req.username)
    .bind(req.realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    // A login name shared by two environments is ambiguous without the realm: refuse it.
    let [user_row] = matches.as_slice() else {
        return Err(bad_response());
    };
    let user: Uuid = user_row.col("id").map_err(db_error)?;
    let auth_version: i64 = user_row.col("auth_version").map_err(db_error)?;
    let records = passkey_credentials::Entity::find()
        .filter(passkey_credentials::COLUMN.tenant_id.eq(req.tenant_id))
        .filter(passkey_credentials::COLUMN.user_id.eq(user))
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    let keys: Vec<Passkey> = records
        .into_iter()
        .map(|r| {
            let v = r.credential_json.ok_or_else(bad_response)?;
            serde_json::from_value(v).map_err(|_| bad_response())
        })
        .collect::<Result<_, _>>()?;
    if keys.is_empty() {
        return Err(bad_response());
    }
    let (options, state) = engine()?
        .start_passkey_authentication(&keys)
        .map_err(|_| bad_response())?;
    save_ceremony(
        &s,
        (req.tenant_id, user),
        "authentication",
        serde_json::to_value(state).map_err(|_| invalid("serialization failed"))?,
        serde_json::to_value(options).map_err(|_| invalid("serialization failed"))?,
        auth_version,
        None,
    )
    .await
}

#[derive(Serialize)]
pub(super) struct Authenticated {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}
pub(super) async fn authentication_finish(
    State(s): State<Shared>,
    Json(req): Json<Finish>,
) -> Result<Json<Authenticated>, ApiError> {
    authentication_finish_inner(s, req, None).await
}

async fn authentication_finish_inner(
    s: Shared,
    req: Finish,
    activity_details: Option<Value>,
) -> Result<Json<Authenticated>, ApiError> {
    let (tenant, user, raw, auth_version) =
        consume(&s, req.ceremony_id, "authentication", None, None, None).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let state: PasskeyAuthentication = serde_json::from_value(raw).map_err(|_| bad_ceremony())?;
    let response: PublicKeyCredential =
        serde_json::from_value(req.credential).map_err(|_| bad_response())?;
    let result = engine()?
        .finish_passkey_authentication(&response, &state)
        .map_err(|_| bad_response())?;
    let records=db::raw("SELECT id,credential_json FROM passkey_credentials WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE").bind(tenant).bind(user).fetch_all(&tx).await.map_err(db_error)?;
    let mut matched = false;
    for record in records {
        let mut key: Passkey =
            serde_json::from_value(record.col("credential_json").map_err(db_error)?)
                .map_err(|_| bad_response())?;
        if key.update_credential(&result).is_some() {
            matched = true;
            let id: Uuid = record.col("id").map_err(db_error)?;
            db::raw(
                "UPDATE passkey_credentials SET credential_json=$1,last_used_at=now() WHERE id=$2",
            )
            .bind(serde_json::to_value(key).map_err(|_| bad_response())?)
            .bind(id)
            .execute(&tx)
            .await
            .map_err(db_error)?;
            break;
        }
    }
    if !matched {
        return Err(bad_response());
    }
    let exists = db::raw(
        "SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2 AND enabled AND auth_version=$3 FOR UPDATE",
    )
    .bind(tenant)
    .bind(user)
    .bind(auth_version)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    if exists.is_none() {
        return Err(bad_response());
    }
    let token = format!(
        "{}{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let assurance = assurance::Assurance::passkey();
    // The tenant's session-lifetime policy is the access window; refreshing extends it.
    let session_lifetime = security_policy::session_lifetime_seconds(&s.pool, tenant).await? as f64;
    db::raw("INSERT INTO user_sessions(tenant_id,user_id,token_hash,expires_at,amr,acr) VALUES($1,$2,$3,now()+make_interval(secs=>$6),$4,$5)")
 .bind(tenant).bind(user).bind(Sha256::digest(token.as_bytes()).to_vec()).bind(serde_json::json!(assurance.amr)).bind(&assurance.acr).bind(session_lifetime).execute(&tx).await.map_err(db_error)?;
    let details = activity_details.unwrap_or_else(|| serde_json::json!({ "acr": assurance.acr }));
    audit_user(&tx, tenant, user, "session.started", user, details).await?;
    tx.commit().await.map_err(db_error)?;
    telemetry::record_auth("webauthn", "success", None);
    telemetry::record_mfa("webauthn", "success");
    telemetry::record_session_event("created");
    let expires_in = security_policy::session_lifetime_seconds(&s.pool, tenant).await?;
    Ok(Json(Authenticated {
        access_token: token,
        token_type: "Bearer",
        expires_in: expires_in as u64,
    }))
}

/// Browser-only completion: sets an HttpOnly session cookie after cryptographic verification.
/// The existing API handler remains available to native and non-browser clients.
pub(super) async fn browser_login_finish(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<Finish>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    use axum::{http::header::SET_COOKIE, response::IntoResponse};
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid origin".into()));
    }
    let details = browser::session_activity_details(&headers, &assurance::Assurance::passkey().acr);
    let response = authentication_finish_inner(s, req, Some(details)).await?;
    let token = response.0.access_token;
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let mut result = StatusCode::NO_CONTENT.into_response();
    result.headers_mut().insert(
        SET_COOKIE,
        format!(
            "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{secure}"
        )
        .parse()
        .map_err(|_| invalid("invalid cookie"))?,
    );
    result.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(result)
}
