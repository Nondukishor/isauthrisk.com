//! OAuth 2.0 public-client authorization-code + PKCE (S256) prototype.
//! This is not a production-certified authorization server.
use super::*;
use crate::db::{self, DbRow, DbTx, RowExt};
use axum::{
    extract::{Form, Path},
    http::header::AUTHORIZATION,
    response::{IntoResponse, Redirect},
};
use identity_entity::{oauth_clients, oauth_codes, oauth_pushed_requests};
use serde::Deserialize;
use serde_json::Value;

pub(super) fn opaque() -> String {
    format!(
        "{}{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
}
pub(super) fn digest(v: &str) -> Vec<u8> {
    Sha256::digest(v.as_bytes()).to_vec()
}
fn valid_challenge(v: &str) -> bool {
    v.len() == 43
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn valid_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~')
}
pub(super) fn scope_ok(v: &str) -> bool {
    v.len() <= 256
        && !v.is_empty()
        && v.split_ascii_whitespace().all(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|c| {
                    c.is_ascii_alphanumeric() || c == b'_' || c == b':' || c == b'-' || c == b'.'
                })
        })
}
fn oauth_error(code: &'static str) -> ApiError {
    (StatusCode::BAD_REQUEST, code.into())
}
fn b64url(input: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in input.chunks(3) {
        let a = c[0];
        let b = *c.get(1).unwrap_or(&0);
        let d = *c.get(2).unwrap_or(&0);
        out.push(ABC[(a >> 2) as usize] as char);
        out.push(ABC[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        if c.len() > 1 {
            out.push(ABC[(((b & 15) << 2) | (d >> 6)) as usize] as char);
        }
        if c.len() > 2 {
            out.push(ABC[(d & 63) as usize] as char);
        }
    }
    out
}
fn verify_pkce(verifier: &str, challenge: &str) -> bool {
    if !valid_verifier(verifier) {
        return false;
    }
    let expected = b64url(&Sha256::digest(verifier.as_bytes()));
    bool::from(expected.as_bytes().ct_eq(challenge.as_bytes()))
}
/// Exact match against the registered URIs. Only built-in clients register a path; it is
/// resolved against the browser origin (`BROWSER_ORIGIN`), never against the request, as
/// federation callbacks are.
fn redirect_allowed(registered: &Value, uri: &str, frontend: &str) -> bool {
    registered.as_array().is_some_and(|uris| {
        let frontend = frontend.trim_end_matches('/');
        uris.iter()
            .filter_map(Value::as_str)
            .any(|u| match u.strip_prefix('/') {
                Some(path) if !frontend.is_empty() => {
                    uri.strip_prefix(frontend).and_then(|r| r.strip_prefix('/')) == Some(path)
                }
                Some(_) => false,
                None => u == uri,
            })
    })
}
fn browser_origin() -> String {
    std::env::var("BROWSER_ORIGIN").unwrap_or_default()
}
fn redirect_response(uri: &str, code: &str, state: Option<&str>) -> Result<Redirect, ApiError> {
    // The stored URI has already been exact-matched. Preserve its query string.
    let separator = if uri.contains('?') { '&' } else { '?' };
    let mut target = format!("{uri}{separator}code={code}");
    if let Some(s) = state {
        target.push_str("&state=");
        target.push_str(&urlencoding::encode(s));
    }
    Ok(Redirect::to(&target))
}
#[derive(Deserialize, serde::Serialize, Clone)]
pub(super) struct Authorize {
    pub(super) client_id: String,
    pub(super) redirect_uri: String,
    pub(super) response_type: String,
    pub(super) code_challenge: String,
    pub(super) code_challenge_method: String,
    pub(super) scope: Option<String>,
    pub(super) state: Option<String>,
    pub(super) nonce: Option<String>,
    pub(super) acr_values: Option<String>,
    pub(super) max_age: Option<u64>,
    pub(super) dpop_jkt: Option<String>,
}

/// Validate the same request at PAR submission, JAR verification, and authorization.
pub(super) fn validate_authorize(q: &Authorize) -> Result<(), ApiError> {
    if q.dpop_jkt.as_deref().is_some_and(|v| !valid_challenge(v)) {
        return Err(oauth_error("invalid_request"));
    }
    if !assurance::valid_acr_request(q.acr_values.as_deref())
        || q.max_age.is_some_and(|v| v > 86400 * 30)
    {
        return Err(oauth_error("invalid_request"));
    }
    if q.response_type != "code"
        || q.code_challenge_method != "S256"
        || !valid_challenge(&q.code_challenge)
        || q.state
            .as_deref()
            .is_none_or(|x| x.len() < 16 || x.len() > 1024)
    {
        return Err(oauth_error("invalid_request"));
    }
    let scope = q.scope.clone().unwrap_or_else(|| "openid".into());
    if q.nonce
        .as_deref()
        .is_some_and(|n| n.is_empty() || n.len() > 256 || !n.is_ascii())
    {
        return Err(oauth_error("invalid_request"));
    }
    if !scope_ok(&scope) {
        return Err(oauth_error("invalid_scope"));
    }
    Ok(())
}

pub(super) type Parameters = std::collections::HashMap<String, String>;
const PAR_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

fn parameters(raw: &str) -> Result<Parameters, ApiError> {
    if raw.len() > 8192 {
        return Err(oauth_error("invalid_request"));
    }
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_str(raw).map_err(|_| oauth_error("invalid_request"))?;
    let mut out = Parameters::new();
    for (k, v) in pairs {
        if out.insert(k, v).is_some() {
            return Err(oauth_error("invalid_request"));
        }
    }
    Ok(out)
}

fn decode_authorize(p: &Parameters) -> Result<Authorize, ApiError> {
    // Re-encode rather than deserialize JSON: max_age is a form-encoded integer.
    let encoded = serde_urlencoded::to_string(p).map_err(|_| oauth_error("invalid_request"))?;
    let q = serde_urlencoded::from_str(&encoded).map_err(|_| oauth_error("invalid_request"))?;
    validate_authorize(&q)?;
    Ok(q)
}

pub(super) struct ResolvedAuthorize {
    pub authorize: Authorize,
    pub par_hash: Option<Vec<u8>>,
    pub jar_replay: Option<jar::JarReplay>,
}

/// Never fetch remote `request_uri` URLs. Only this server's unexpired PAR references or
/// client-signed RFC 9101 JAR `request` objects resolve.
pub(super) async fn resolve_authorize(
    s: &AppState,
    realm: Uuid,
    raw: &str,
) -> Result<ResolvedAuthorize, ApiError> {
    let p = parameters(raw)?;
    let policy = client_policy::load(&s.pool, realm).await?;
    if let Some(uri) = p.get("request_uri") {
        if p.contains_key("request") || p.len() != 2 || !p.contains_key("client_id") {
            return Err(oauth_error("invalid_request"));
        }
        if !uri
            .strip_prefix(PAR_PREFIX)
            .is_some_and(|v| v.len() == 96 && v.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(oauth_error("invalid_request_uri"));
        }
        let hash = digest(uri);
        let row = db::raw(
            "SELECT p.parameters, p.jar_verified, c.require_signed_request_object
             FROM oauth_pushed_requests p
             JOIN oauth_clients c ON c.id=p.client_pk AND c.realm_id=p.realm_id
             JOIN realms r ON r.id=p.realm_id
             WHERE p.request_hash=$1 AND p.realm_id=$2 AND c.client_id=$3
               AND c.enabled AND r.enabled AND p.consumed_at IS NULL AND p.expires_at>now()",
        )
        .bind(&hash)
        .bind(realm)
        .bind(&p["client_id"])
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or(oauth_error("invalid_request_uri"))?;
        let jar_verified: bool = row.col("jar_verified").map_err(db_error)?;
        let client_requires_jar: bool =
            row.col("require_signed_request_object").map_err(db_error)?;
        if (policy.require_jar || client_requires_jar) && !jar_verified {
            return Err(oauth_error("invalid_request"));
        }
        let q: Authorize = serde_json::from_value(row.col("parameters").map_err(db_error)?)
            .map_err(|_| oauth_error("invalid_request_uri"))?;
        validate_authorize(&q)?;
        return Ok(ResolvedAuthorize {
            authorize: q,
            par_hash: Some(hash),
            jar_replay: None,
        });
    }
    if p.contains_key("request") {
        if policy.require_par {
            return Err(oauth_error("invalid_request"));
        }
        let verified = jar::resolve_and_verify(s, realm, &p).await?;
        return Ok(ResolvedAuthorize {
            authorize: verified.authorize,
            par_hash: None,
            jar_replay: verified.replay,
        });
    }
    if policy.require_par || policy.require_jar {
        return Err(oauth_error("invalid_request"));
    }
    let q = decode_authorize(&p)?;
    let client_requires_jar: Option<bool> = db::raw(
        "SELECT c.require_signed_request_object
         FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
         WHERE c.realm_id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled",
    )
    .bind(realm)
    .bind(&q.client_id)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?;
    if client_requires_jar == Some(true) {
        return Err(oauth_error("invalid_request"));
    }
    Ok(ResolvedAuthorize {
        authorize: q,
        par_hash: None,
        jar_replay: None,
    })
}

/// Resolve the protected parameters for the existing consent page without exposing
/// them in a browser redirect or accepting browser overrides.
pub(super) async fn consent_parameters(
    s: &AppState,
    realm: Uuid,
    uri: &str,
    session: &[u8],
) -> Result<(String, String), ApiError> {
    let resolved = resolve_authorize(s, realm, uri.split_once('?').map_or("", |(_, q)| q)).await?;
    if let Some(hash) = resolved.par_hash {
        let bound: bool = db::raw("SELECT EXISTS (SELECT 1 FROM oauth_pushed_requests WHERE request_hash=$1 AND session_hash=$2)")
            .bind(hash).bind(session).fetch_scalar_one(&s.pool).await.map_err(db_error)?;
        if !bound {
            return Err(oauth_error("invalid_request_uri"));
        }
    }
    Ok((
        resolved.authorize.client_id,
        resolved.authorize.scope.unwrap_or_else(|| "openid".into()),
    ))
}

pub(super) async fn deny_pushed_request(
    tx: &DbTx,
    uri: &str,
    session: &[u8],
) -> Result<(), ApiError> {
    let p = parameters(uri.split_once('?').map_or("", |(_, q)| q))?;
    if let Some(reference) = p.get("request_uri") {
        db::raw("UPDATE oauth_pushed_requests SET consumed_at=now() WHERE request_hash=$1 AND session_hash=$2 AND consumed_at IS NULL")
            .bind(digest(reference)).bind(session).execute(tx).await.map_err(db_error)?;
    }
    Ok(())
}

pub(super) async fn pushed_authorization(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let raw = serde_urlencoded::to_string(pairs).map_err(|_| oauth_error("invalid_request"))?;
    let mut p = parameters(&raw)?;
    if p.contains_key("request_uri") {
        return Err(oauth_error("invalid_request"));
    }
    let secret = p.remove("client_secret");
    let assertion_type = p.remove("client_assertion_type");
    let assertion = p.remove("client_assertion");
    let has_jar = p.contains_key("request");
    let outer_client_id = if has_jar {
        p.get("client_id")
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or(oauth_error("invalid_request"))?
    } else {
        decode_authorize(&p)?.client_id
    };
    let row = db::raw(
        "SELECT c.id,c.client_type,c.secret_hash,c.jwks,c.redirect_uris,c.standard_flow_enabled,c.require_signed_request_object
         FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
         WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled",
    )
    .bind(realm)
    .bind(&outer_client_id)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or(oauth_error("invalid_client"))?;
    if !row.col::<bool>("standard_flow_enabled").map_err(db_error)? {
        return Err(oauth_error("unauthorized_client"));
    }
    authenticate_client(
        &s,
        realm,
        &row,
        &headers,
        &outer_client_id,
        ClientAuth {
            secret: secret.as_deref(),
            assertion_type: assertion_type.as_deref(),
            assertion: assertion.as_deref(),
        },
    )
    .await?;
    let client_requires_jar: bool = row.col("require_signed_request_object").map_err(db_error)?;
    let policy = client_policy::load(&s.pool, realm).await?;
    let (q, jar_replay, jar_verified) = if has_jar {
        let verified = jar::resolve_and_verify(&s, realm, &p).await?;
        (verified.authorize, verified.replay, true)
    } else {
        if policy.require_jar || client_requires_jar {
            return Err(oauth_error("invalid_request"));
        }
        (decode_authorize(&p)?, None, false)
    };
    if !redirect_allowed(
        &row.col("redirect_uris").map_err(db_error)?,
        &q.redirect_uri,
        &browser_origin(),
    ) {
        return Err(oauth_error("invalid_redirect_uri"));
    }
    let client: Uuid = row.col("id").map_err(db_error)?;
    client_scopes::validate_requested(
        &s.pool,
        realm,
        client,
        q.scope.as_deref().unwrap_or("openid"),
    )
    .await?;
    let uri = format!("{PAR_PREFIX}{}", opaque());
    let tx = s.pool.begin().await.map_err(db_error)?;
    if let Some(ref replay) = jar_replay {
        jar::consume_replay(&tx, realm, replay).await?;
    }
    oauth_pushed_requests::Entity::insert(oauth_pushed_requests::ActiveModel {
        request_hash: Set(digest(&uri)),
        realm_id: Set(realm),
        client_pk: Set(client),
        parameters: Set(serde_json::to_value(q).map_err(|_| oauth_error("server_error"))?),
        jar_verified: Set(jar_verified),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"request_uri":uri,"expires_in":300})),
    ))
}

pub(super) async fn authorize(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Result<impl IntoResponse, ApiError> {
    let raw = raw.unwrap_or_default();
    let ResolvedAuthorize {
        authorize: q,
        par_hash: par,
        jar_replay,
    } = resolve_authorize(&s, realm_id, &raw).await?;
    let scope = q.scope.as_deref().unwrap_or("openid");
    let request_uri = format!("/realms/{realm_id}/protocol/openid-connect/auth?{raw}");
    let browser_auth = browser::browser_identity(&s, &headers).await;
    let (tenant, user, session_hash, auth_time) = match browser_auth {
        Ok(info) => info,
        Err(_) => {
            if headers.get(AUTHORIZATION).is_some() {
                let (tenant, user, hash) = session_identity(&s, &headers).await?;
                let row=db::raw("SELECT floor(extract(epoch from created_at))::bigint AS auth_time FROM user_sessions WHERE token_hash=$1").bind(&hash).fetch_one(&s.pool).await.map_err(db_error)?;
                (tenant, user, hash, row.col("auth_time").map_err(db_error)?)
            } else {
                return Ok(Redirect::to(&format!(
                    "/browser/login?return_to={}",
                    urlencoding::encode(&request_uri)
                )));
            }
        }
    };
    // Assurance is loaded from the server-side session, never from a browser parameter.
    let session_row=db::raw("SELECT ss.amr,ss.acr,ss.transient_subject IS NOT NULL AS is_transient FROM user_sessions ss LEFT JOIN users u ON u.tenant_id=ss.tenant_id AND u.id=ss.user_id AND u.realm_id=ss.realm_id WHERE ss.token_hash=$1 AND ss.tenant_id=$2 AND COALESCE(ss.user_id,ss.transient_subject)=$3 AND ss.realm_id=$4 AND ss.expires_at>now() AND (ss.transient_subject IS NOT NULL OR COALESCE(u.enabled,false))")
      .bind(&session_hash).bind(tenant).bind(user).bind(realm_id).fetch_optional(&s.pool).await.map_err(db_error)?;
    let Some(session_row) = session_row else {
        // A session from another environment is not a login here. Within the tenant the
        // browser is sent to this environment's own sign-in; another tenant's session
        // learns nothing about the client.
        let same_tenant = realms::Entity::find_by_id(realm_id)
            .filter(realms::COLUMN.tenant_id.eq(tenant))
            .one(&s.pool)
            .await
            .map_err(db_error)?
            .is_some();
        if !same_tenant {
            return Err(oauth_error("invalid_client"));
        }
        if headers.get(AUTHORIZATION).is_some() {
            return Err(oauth_error("login_required"));
        }
        return Ok(Redirect::to(&format!(
            "/browser/login?return_to={}",
            urlencoding::encode(&request_uri)
        )));
    };
    let amr: Vec<String> = serde_json::from_value(session_row.col("amr").map_err(db_error)?)
        .map_err(|_| oauth_error("login_required"))?;
    let acr: String = session_row.col("acr").map_err(db_error)?;
    let is_transient: bool = session_row.col("is_transient").map_err(db_error)?;
    let context = assurance::Assurance {
        amr: amr.clone(),
        acr: acr.clone(),
    };
    if let Some(required) = q.acr_values.as_deref()
        && !context.meets(required)
    {
        if headers.get(AUTHORIZATION).is_none() && required == "urn:identity:loa:2" {
            return Ok(Redirect::to(&format!(
                "/browser/step-up?return_to={}",
                urlencoding::encode(&request_uri)
            )));
        }
        return Err(oauth_error("interaction_required"));
    }
    if let Some(max_age) = q.max_age {
        let current = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| oauth_error("server_error"))?
            .as_secs();
        if current.saturating_sub(auth_time.max(0) as u64) > max_age {
            return Err(oauth_error("login_required"));
        }
    }
    let row=db::raw("SELECT c.id,c.redirect_uris,c.standard_flow_enabled FROM oauth_clients c JOIN realms r ON c.realm_id=r.id WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled AND r.tenant_id=$3")
      .bind(realm_id).bind(&q.client_id).bind(tenant).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or(oauth_error("invalid_client"))?;
    if !row.col::<bool>("standard_flow_enabled").map_err(db_error)? {
        return Err(oauth_error("unauthorized_client"));
    }
    telemetry::mdc_put(telemetry::MdcKey::Client, &q.client_id);
    let uris: Value = row.col("redirect_uris").map_err(db_error)?;
    if !redirect_allowed(&uris, &q.redirect_uri, &browser_origin()) {
        return Err(oauth_error("invalid_redirect_uri"));
    }
    let client_pk: Uuid = row.col("id").map_err(db_error)?;
    let prepared = client_scopes::prepare_for_session(
        &s.pool,
        realm_id,
        client_pk,
        tenant,
        user,
        Some(&session_hash),
        scope,
    )
    .await?;
    let interactive = headers.get(AUTHORIZATION).is_none();
    match flows::gate_for_session(&s.pool, realm_id, tenant, user, &session_hash, &acr).await {
        Ok(flows::Gate::Open) => {}
        Err(_) => return Err(oauth_error("interaction_required")),
        Ok(_) if !interactive => return Err(oauth_error("interaction_required")),
        Ok(flows::Gate::StepUp) => return Ok(Redirect::to(&flows::step_up_url(&request_uri))),
        Ok(flows::Gate::Actions(_)) => return Ok(flows::actions_redirect(&request_uri)),
    }
    if let Some(hash) = &par {
        let bound = db::raw("UPDATE oauth_pushed_requests SET session_hash=$2 WHERE request_hash=$1 AND consumed_at IS NULL AND expires_at>now() AND (session_hash IS NULL OR session_hash=$2)")
            .bind(hash).bind(&session_hash).execute(&s.pool).await.map_err(db_error)?;
        if bound != 1 {
            return Err(oauth_error("invalid_request_uri"));
        }
    }
    if !prepared.consented {
        return Ok(Redirect::to(&format!(
            "/browser/consent?return_to={}",
            urlencoding::encode(&request_uri)
        )));
    }
    let code = opaque();
    let client: Uuid = row.col("id").map_err(db_error)?;
    let used_par = par.is_some();
    let tx = s.pool.begin().await.map_err(db_error)?;
    if let Some(hash) = par {
        let used = db::raw("UPDATE oauth_pushed_requests SET consumed_at=now() WHERE request_hash=$1 AND session_hash=$2 AND consumed_at IS NULL AND expires_at>now()")
            .bind(hash).bind(&session_hash).execute(&tx).await.map_err(db_error)?;
        if used != 1 {
            return Err(oauth_error("invalid_request_uri"));
        }
    }
    if let Some(ref replay) = jar_replay {
        jar::consume_replay(&tx, realm_id, replay).await?;
    }
    oauth_codes::Entity::insert(oauth_codes::ActiveModel {
        code_hash: Set(digest(&code)),
        realm_id: Set(realm_id),
        client_pk: Set(client),
        user_id: Set((!is_transient).then_some(user)),
        transient_subject: Set(is_transient.then_some(user)),
        tenant_id: Set(tenant),
        redirect_uri: Set(q.redirect_uri.clone()),
        code_challenge: Set(q.code_challenge.clone()),
        scope: Set(prepared.scope.clone()),
        nonce: Set(q.nonce.clone()),
        auth_time: Set(auth_time),
        amr: Set(serde_json::json!(amr)),
        acr: Set(acr),
        session_hash: Set(Some(session_hash)),
        dpop_jkt: Set(q.dpop_jkt.clone()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    let code_audit_details = serde_json::json!({
        "realm_id": realm_id,
        "scope": prepared.scope,
        "par": used_par,
        "jar": jar_replay.is_some(),
        "transient": is_transient,
    });
    if is_transient {
        audit_events::Entity::insert(audit_events::ActiveModel {
            tenant_id: Set(tenant),
            actor_kind: Set("system".to_owned()),
            action: Set("oauth.code_issued".to_owned()),
            resource_id: Set(Some(client)),
            details: Set(code_audit_details),
            ..Default::default()
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    } else {
        audit_user(
            &tx,
            tenant,
            user,
            "oauth.code_issued",
            client,
            code_audit_details,
        )
        .await?;
    }
    tx.commit().await.map_err(db_error)?;
    telemetry::record_oauth_request("authorize", "success");
    redirect_response(&q.redirect_uri, &code, q.state.as_deref())
}
#[derive(Deserialize)]
pub(super) struct TokenRequest {
    grant_type: String,
    #[serde(default)]
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    pub(crate) code: Option<String>,
    pub(crate) redirect_uri: Option<String>,
    pub(crate) code_verifier: Option<String>,
    pub(crate) refresh_token: Option<String>,
    pub(crate) device_code: Option<String>,
    pub(crate) auth_req_id: Option<String>,
    #[serde(rename = "pre-authorized_code")]
    pub pre_authorized_code: Option<String>,
    pub tx_code: Option<String>,
    pub scope: Option<String>,
    pub audience: Option<String>,
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    /// External-to-internal exchange: the alias of the OIDC provider that issued `subject_token`.
    pub subject_issuer: Option<String>,
    pub requested_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub requested_subject: Option<String>,
    pub resource: Option<String>,
}
#[derive(Serialize)]
pub(super) struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<&'static str>,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_nonce_expires_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_details: Option<Value>,
}
pub(super) struct TokenGrant<'a> {
    pub realm: Uuid,
    pub client: Uuid,
    pub tenant: Uuid,
    pub user: Uuid,
    pub is_transient: bool,
    pub scope: String,
    pub family: Uuid,
    pub session_hash: &'a [u8],
    pub dpop_jkt: Option<&'a str>,
    /// Claims from a post-login hook, stored on both tokens and carried across rotation.
    pub hook_claims: &'a serde_json::Map<String, Value>,
}
/// Access and refresh token lifetimes in seconds. Third-party applications get shorter ones.
pub(super) fn token_lifetimes(third_party: bool) -> (i64, i64) {
    if third_party {
        (300, 24 * 60 * 60)
    } else {
        (900, 7 * 24 * 60 * 60)
    }
}
pub(super) async fn issue(tx: &DbTx, grant: TokenGrant<'_>) -> Result<TokenResponse, ApiError> {
    issue_with_absolute(tx, grant, None).await
}

pub(super) async fn issue_with_absolute(
    tx: &DbTx,
    grant: TokenGrant<'_>,
    existing_absolute_expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<TokenResponse, ApiError> {
    let TokenGrant {
        realm,
        client,
        tenant,
        user,
        is_transient,
        scope,
        family,
        session_hash,
        dpop_jkt,
        hook_claims,
    } = grant;
    let access = opaque();
    let refresh = opaque();
    let row = oauth_clients::Entity::find_by_id(client)
        .one(tx)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("client".into())))?;
    let third_party = row.third_party;
    let (default_access, default_refresh) = token_lifetimes(third_party);
    let access_seconds: i64 = row
        .access_token_lifetime_seconds
        .map(i64::from)
        .unwrap_or(default_access);
    let idle_seconds: i64 = row
        .refresh_token_idle_seconds
        .map(i64::from)
        .unwrap_or(default_refresh);
    let abs_seconds: i64 = row
        .refresh_token_absolute_seconds
        .map(i64::from)
        .unwrap_or(default_refresh.max(idle_seconds));
    db::raw(
        "INSERT INTO oauth_tokens(token_hash,family_id,realm_id,client_pk,tenant_id,user_id,transient_subject,kind,scope,expires_at,absolute_expires_at,session_hash,dpop_jkt,hook_claims)
         VALUES
           ($1,$2,$3,$4,$5,$6,$16,'access',$7,now()+make_interval(secs=>$11),NULL,$9,$10,$13),
           ($8,$2,$3,$4,$5,$6,$16,'refresh',$7,LEAST(now()+make_interval(secs=>$12), COALESCE($14, now()+make_interval(secs=>$15))),COALESCE($14, now()+make_interval(secs=>$15)),$9,$10,$13)",
    )
    .bind(digest(&access))
    .bind(family)
    .bind(realm)
    .bind(client)
    .bind(tenant)
    .bind((!is_transient).then_some(user))
    .bind(&scope)
    .bind(digest(&refresh))
    .bind(session_hash)
    .bind(dpop_jkt)
    .bind(access_seconds as f64)
    .bind(idle_seconds as f64)
    .bind(Value::Object(hook_claims.clone()))
    .bind(existing_absolute_expires_at)
    .bind(abs_seconds as f64)
    .bind(is_transient.then_some(user))
    .execute(tx)
    .await
    .map_err(db_error)?;
    audit_user(
        tx,
        tenant,
        user,
        "token.issued",
        user,
        serde_json::json!({ "realm_id": realm, "client_pk": client, "scope": scope.clone() }),
    )
    .await?;
    Ok(TokenResponse {
        access_token: access,
        token_type: if dpop_jkt.is_some() { "DPoP" } else { "Bearer" },
        expires_in: access_seconds as u64,
        refresh_token: Some(refresh),
        issued_token_type: None,
        scope,
        id_token: None,
        c_nonce: None,
        c_nonce_expires_in: None,
        authorization_details: None,
    })
}
pub(super) async fn token(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<TokenRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    if q.grant_type == oid4vci::PRE_AUTH_GRANT_TYPE {
        return oid4vci::token_grant(&s, realm_id, &headers, &q).await;
    }
    if q.client_id.is_empty() {
        return Err(oauth_error("invalid_request"));
    }
    if q.grant_type == "urn:ietf:params:oauth:grant-type:token-exchange" {
        return exchange::token(&s, realm_id, &headers, &q).await;
    }
    if matches!(
        q.grant_type.as_str(),
        "urn:ietf:params:oauth:grant-type:device_code" | "urn:openid:params:grant-type:ciba"
    ) {
        return device::token(
            &s,
            realm_id,
            &headers,
            &q.client_id,
            ClientAuth {
                secret: q.client_secret.as_deref(),
                assertion_type: q.client_assertion_type.as_deref(),
                assertion: q.client_assertion.as_deref(),
            },
            if q.grant_type == "urn:openid:params:grant-type:ciba" {
                q.auth_req_id.as_deref()
            } else {
                q.device_code.as_deref()
            },
            q.grant_type == "urn:openid:params:grant-type:ciba",
        )
        .await;
    }
    let client=db::raw("SELECT c.id,r.tenant_id,c.client_type,c.secret_hash,c.jwks,c.third_party,c.client_credentials_enabled,c.refresh_token_leeway_seconds,c.access_token_lifetime_seconds FROM oauth_clients c JOIN realms r ON r.id=c.realm_id WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled")
  .bind(realm_id).bind(&q.client_id).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or(oauth_error("invalid_client"))?;
    authenticate_client(
        &s,
        realm_id,
        &client,
        &headers,
        &q.client_id,
        ClientAuth {
            secret: q.client_secret.as_deref(),
            assertion_type: q.client_assertion_type.as_deref(),
            assertion: q.client_assertion.as_deref(),
        },
    )
    .await?;
    let proof = dpop::check(&s, realm_id, &headers, "POST", "token", None).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let client_pk: Uuid = client.col("id").map_err(db_error)?;
    let tenant: Uuid = client.col("tenant_id").map_err(db_error)?;
    let client_type: String = client.col("client_type").map_err(db_error)?;
    let cc_enabled: bool = client.col("client_credentials_enabled").map_err(db_error)?;
    let leeway_seconds: i32 = client
        .col("refresh_token_leeway_seconds")
        .map_err(db_error)?;
    let cc_third_party: bool = client.col("third_party").map_err(db_error)?;
    let cc_access_override: Option<i32> = client
        .col("access_token_lifetime_seconds")
        .map_err(db_error)?;
    let response = match q.grant_type.as_str() {
        "authorization_code" => {
            let code = q
                .code
                .as_deref()
                .filter(|s| s.len() == 96)
                .ok_or(oauth_error("invalid_grant"))?;
            let redirect = q
                .redirect_uri
                .as_deref()
                .ok_or(oauth_error("invalid_grant"))?;
            let verifier = q
                .code_verifier
                .as_deref()
                .ok_or(oauth_error("invalid_grant"))?;
            let row=db::raw("SELECT a.dpop_jkt,COALESCE(a.user_id,a.transient_subject) AS user_id,a.transient_subject IS NOT NULL AS is_transient,a.code_challenge,a.scope,a.nonce,a.auth_time,a.amr,a.acr,a.session_hash FROM oauth_codes a LEFT JOIN users u ON u.id=a.user_id AND u.tenant_id=a.tenant_id AND u.realm_id=a.realm_id WHERE a.code_hash=$1 AND a.realm_id=$2 AND a.client_pk=$3 AND a.tenant_id=$4 AND a.redirect_uri=$5 AND a.consumed_at IS NULL AND a.expires_at>now() AND (a.transient_subject IS NOT NULL OR COALESCE(u.enabled,false)) AND EXISTS (SELECT 1 FROM user_sessions ss WHERE ss.token_hash=a.session_hash AND ss.tenant_id=a.tenant_id AND COALESCE(ss.user_id,ss.transient_subject)=COALESCE(a.user_id,a.transient_subject) AND ss.realm_id=a.realm_id AND ss.expires_at>now()) FOR UPDATE OF a")
     .bind(digest(code)).bind(realm_id).bind(client_pk).bind(tenant).bind(redirect).fetch_optional(&tx).await.map_err(db_error)?.ok_or(oauth_error("invalid_grant"))?;
            dpop::require(
                row.col::<Option<String>>("dpop_jkt")
                    .map_err(db_error)?
                    .as_deref(),
                proof.as_deref(),
            )?;
            let challenge: String = row.col("code_challenge").map_err(db_error)?;
            if !verify_pkce(verifier, &challenge) {
                telemetry::record_pkce_failure();
                telemetry::record_oauth_error("token", "pkce_verification_failed");
                return Err(oauth_error("invalid_grant"));
            }
            let code_user: Uuid = row.col("user_id").map_err(db_error)?;
            let code_is_transient: bool = row.col("is_transient").map_err(db_error)?;
            let code_acr: String = row.col("acr").map_err(db_error)?;
            let session_hash: Vec<u8> = row.col("session_hash").map_err(db_error)?;
            if flows::gate_for_session(
                &s.pool,
                realm_id,
                tenant,
                code_user,
                &session_hash,
                &code_acr,
            )
            .await
            .map_err(|_| oauth_error("invalid_grant"))?
                != flows::Gate::Open
            {
                return Err(oauth_error("invalid_grant"));
            }
            db::raw("UPDATE oauth_codes SET consumed_at=now() WHERE code_hash=$1")
                .bind(digest(code))
                .execute(&tx)
                .await
                .map_err(db_error)?;
            let user_id: Uuid = row.col("user_id").map_err(db_error)?;
            let granted_scope: String = row.col("scope").map_err(db_error)?;
            let nonce: Option<String> = row.col("nonce").map_err(db_error)?;
            let auth_time: i64 = row.col("auth_time").map_err(db_error)?;
            let amr: Vec<String> = serde_json::from_value(row.col("amr").map_err(db_error)?)
                .map_err(|_| oauth_error("invalid_grant"))?;
            let acr: String = row.col("acr").map_err(db_error)?;
            let event = serde_json::json!({
                "user": hooks::user_summary_for_session(&s.pool, tenant, user_id, Some(&session_hash)).await?,
                "client": { "client_id": q.client_id },
                "grant_type": "authorization_code",
                "scope": granted_scope,
                "authentication": { "amr": amr, "acr": acr, "auth_time": auth_time },
            });
            let Some(hook_claims) = hooks::decide(
                &s,
                tenant,
                realm_id,
                hooks::Trigger::PostLogin,
                Some(user_id),
                event,
            )
            .await?
            else {
                // The code stays consumed: a denied login cannot be retried with it.
                tx.commit().await.map_err(db_error)?;
                return Err(oauth_error("invalid_grant"));
            };
            let mut response = issue(
                &tx,
                TokenGrant {
                    realm: realm_id,
                    client: client_pk,
                    tenant,
                    user: user_id,
                    is_transient: code_is_transient,
                    scope: granted_scope.clone(),
                    family: Uuid::new_v4(),
                    session_hash: &session_hash,
                    dpop_jkt: proof.as_deref(),
                    hook_claims: &hook_claims,
                },
            )
            .await?;
            if granted_scope
                .split_ascii_whitespace()
                .any(|x| x == "openid")
            {
                let mut extra = super::client_scopes::claims_for_session(
                    &s.pool,
                    realm_id,
                    client_pk,
                    (tenant, user_id),
                    Some(&session_hash),
                    &granted_scope,
                    true,
                )
                .await?;
                extra.extend(hook_claims);
                response.id_token = Some(
                    super::oidc::id_token(
                        &s.pool,
                        &s.oidc,
                        realm_id,
                        super::oidc::IdentityClaims {
                            user: user_id,
                            client: &q.client_id,
                            nonce: nonce.as_deref(),
                            auth_time: auth_time as u64,
                            amr: &amr,
                            acr: &acr,
                            session_hash: &session_hash,
                        },
                        &extra,
                    )
                    .await?,
                );
            }
            response
        }
        "refresh_token" => {
            let refresh = q
                .refresh_token
                .as_deref()
                .filter(|x| x.len() == 96)
                .ok_or_else(|| {
                    telemetry::record_token_refreshed("invalid_grant");
                    oauth_error("invalid_grant")
                })?;
            let row=db::raw("SELECT t.dpop_jkt,t.family_id,COALESCE(t.user_id,t.transient_subject) AS user_id,t.transient_subject IS NOT NULL AS is_transient,t.scope,t.consumed_at,t.revoked_at,t.absolute_expires_at,t.session_hash,t.hook_claims,(SELECT ss.acr FROM user_sessions ss WHERE ss.token_hash=t.session_hash AND ss.realm_id=t.realm_id) AS session_acr FROM oauth_tokens t LEFT JOIN users u ON u.tenant_id=t.tenant_id AND u.id=t.user_id AND u.realm_id=t.realm_id WHERE t.token_hash=$1 AND t.kind='refresh' AND t.realm_id=$2 AND t.client_pk=$3 AND t.tenant_id=$4 AND t.expires_at>now() AND (t.absolute_expires_at IS NULL OR t.absolute_expires_at>now()) AND (t.transient_subject IS NOT NULL OR COALESCE(u.enabled,false)) AND EXISTS (SELECT 1 FROM user_sessions ss WHERE ss.token_hash=t.session_hash AND ss.tenant_id=t.tenant_id AND COALESCE(ss.user_id,ss.transient_subject)=COALESCE(t.user_id,t.transient_subject) AND ss.realm_id=t.realm_id AND ss.expires_at>now()) FOR UPDATE OF t")
      .bind(digest(refresh)).bind(realm_id).bind(client_pk).bind(tenant).fetch_optional(&tx).await.map_err(db_error)?.ok_or(oauth_error("invalid_grant"))?;
            dpop::require(
                row.col::<Option<String>>("dpop_jkt")
                    .map_err(db_error)?
                    .as_deref(),
                proof.as_deref(),
            )?;
            let family: Uuid = row.col("family_id").map_err(db_error)?;
            let consumed: Option<chrono::DateTime<chrono::Utc>> =
                row.col("consumed_at").map_err(db_error)?;
            let revoked: Option<chrono::DateTime<chrono::Utc>> =
                row.col("revoked_at").map_err(db_error)?;
            let absolute_expires_at: Option<chrono::DateTime<chrono::Utc>> =
                row.col("absolute_expires_at").map_err(db_error)?;
            if let Some(consumed_at) = consumed {
                let within_leeway = leeway_seconds > 0
                    && consumed_at + chrono::Duration::seconds(i64::from(leeway_seconds))
                        >= chrono::Utc::now();
                if !within_leeway {
                    db::raw("UPDATE oauth_tokens SET revoked_at=now() WHERE family_id=$1 AND revoked_at IS NULL").bind(family).execute(&tx).await.map_err(db_error)?;
                    audit_events::Entity::insert(audit_events::ActiveModel {
                        tenant_id: Set(tenant),
                        actor_kind: Set("system".to_owned()),
                        action: Set("token.refresh_replay".to_owned()),
                        resource_id: Set(Some(client_pk)),
                        details: Set(serde_json::json!({
                            "realm_id": realm_id,
                            "family_id": family,
                            "family_revoked": true,
                        })),
                        ..Default::default()
                    })
                    .exec_without_returning(&tx)
                    .await
                    .map_err(db_error)?;
                    tx.commit().await.map_err(db_error)?;
                }
                return Err(oauth_error("invalid_grant"));
            }
            if revoked.is_some() {
                return Err(oauth_error("invalid_grant"));
            }
            let session_acr: String = row.col("session_acr").map_err(db_error)?;
            let refresh_user: Uuid = row.col("user_id").map_err(db_error)?;
            let refresh_is_transient: bool = row.col("is_transient").map_err(db_error)?;
            let refresh_session: Vec<u8> = row.col("session_hash").map_err(db_error)?;
            if flows::gate_for_session(
                &s.pool,
                realm_id,
                tenant,
                refresh_user,
                &refresh_session,
                &session_acr,
            )
            .await
            .map_err(|_| oauth_error("invalid_grant"))?
                != flows::Gate::Open
            {
                return Err(oauth_error("invalid_grant"));
            }
            if !refresh_is_transient {
                // MAU is an identity/month measure, not a raw token request count.
                // The unique key makes rotation retries harmless.
                db::raw("INSERT INTO tenant_monthly_active_users(tenant_id,user_id,month_start) VALUES($1,$2,date_trunc('month',now() AT TIME ZONE 'UTC')::date) ON CONFLICT (tenant_id,user_id,month_start) DO NOTHING")
                    .bind(tenant)
                    .bind(refresh_user)
                    .execute(&tx)
                    .await
                    .map_err(db_error)?;
            }
            db::raw(
                "UPDATE oauth_tokens SET consumed_at=now(),revoked_at=now() WHERE token_hash=$1",
            )
            .bind(digest(refresh))
            .execute(&tx)
            .await
            .map_err(db_error)?;
            // Revoke prior access tokens in this family upon rotation.
            db::raw("UPDATE oauth_tokens SET revoked_at=now() WHERE family_id=$1 AND kind='access' AND revoked_at IS NULL").bind(family).execute(&tx).await.map_err(db_error)?;
            let hook_claims = match row.col::<Value>("hook_claims").map_err(db_error)? {
                Value::Object(claims) => claims,
                _ => serde_json::Map::new(),
            };
            let res = issue_with_absolute(
                &tx,
                TokenGrant {
                    realm: realm_id,
                    client: client_pk,
                    tenant,
                    user: refresh_user,
                    is_transient: refresh_is_transient,
                    scope: row.col("scope").map_err(db_error)?,
                    family,
                    dpop_jkt: proof.as_deref(),
                    hook_claims: &hook_claims,
                    session_hash: &refresh_session,
                },
                absolute_expires_at,
            )
            .await?;
            telemetry::record_token_refreshed("success");
            res
        }
        "client_credentials" => {
            if client_type != "confidential" || !cc_enabled {
                return Err(oauth_error("unauthorized_client"));
            }
            let raw_scope = q.scope.as_deref().unwrap_or("").trim();
            let scopes: Vec<&str> = if raw_scope.is_empty() {
                Vec::new()
            } else {
                raw_scope.split_whitespace().collect()
            };
            if scopes.contains(&"openid")
                || scopes.iter().any(|s| {
                    s.is_empty()
                        || !s.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'_' | b'-' | b':' | b'.' | b'/')
                        })
                })
            {
                return Err(oauth_error("invalid_scope"));
            }
            let scope = scopes.join(" ");
            let access = opaque();
            let access_seconds = cc_access_override
                .map(i64::from)
                .unwrap_or_else(|| token_lifetimes(cc_third_party).0);
            let family = Uuid::new_v4();
            db::raw(
                "INSERT INTO oauth_tokens(token_hash,family_id,realm_id,client_pk,tenant_id,user_id,kind,scope,expires_at,session_hash,dpop_jkt,hook_claims)
                 VALUES($1,$2,$3,$4,$5,NULL,'access',$6,now()+make_interval(secs=>$7),NULL,$8,'{}'::jsonb)",
            )
            .bind(digest(&access))
            .bind(family)
            .bind(realm_id)
            .bind(client_pk)
            .bind(tenant)
            .bind(&scope)
            .bind(access_seconds as f64)
            .bind(proof.as_deref())
            .execute(&tx)
            .await
            .map_err(db_error)?;
            audit_events::Entity::insert(audit_events::ActiveModel {
                tenant_id: Set(tenant),
                actor_kind: Set("system".to_owned()),
                actor_id: Set(None),
                action: Set("token.client_credentials_issued".to_owned()),
                resource_id: Set(Some(client_pk)),
                details: Set(
                    serde_json::json!({ "realm_id": realm_id, "client_id": q.client_id, "scope": scope.clone() }),
                ),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;
            TokenResponse {
                access_token: access,
                token_type: if proof.is_some() { "DPoP" } else { "Bearer" },
                expires_in: access_seconds as u64,
                refresh_token: None,
                issued_token_type: None,
                scope,
                id_token: None,
                c_nonce: None,
                c_nonce_expires_in: None,
                authorization_details: None,
            }
        }
        _ => return Err(oauth_error("unsupported_grant_type")),
    };
    tx.commit().await.map_err(db_error)?;
    telemetry::record_oauth_request("token", "success");
    telemetry::record_token_issued("access_token");
    if response.id_token.is_some() {
        telemetry::record_token_issued("id_token");
    }
    if response.refresh_token.is_some() {
        telemetry::record_token_issued("refresh_token");
    }
    Ok(Json(response))
}
#[derive(Deserialize)]
pub(super) struct RevokeRequest {
    client_id: String,
    client_secret: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
    token: String,
}
pub(super) async fn revoke(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<RevokeRequest>,
) -> Result<StatusCode, ApiError> {
    let client=db::raw("SELECT c.id,c.client_type,c.secret_hash,c.jwks,r.tenant_id FROM oauth_clients c JOIN realms r ON r.id=c.realm_id WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled")
  .bind(realm_id).bind(&q.client_id).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or(oauth_error("invalid_client"))?;
    authenticate_client(
        &s,
        realm_id,
        &client,
        &headers,
        &q.client_id,
        ClientAuth {
            secret: q.client_secret.as_deref(),
            assertion_type: q.client_assertion_type.as_deref(),
            assertion: q.client_assertion.as_deref(),
        },
    )
    .await?;
    let pk: Uuid = client.col("id").map_err(db_error)?;
    let tenant: Uuid = client.col("tenant_id").map_err(db_error)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row=db::raw("SELECT family_id,kind,revoked_at FROM oauth_tokens WHERE token_hash=$1 AND client_pk=$2 AND realm_id=$3 FOR UPDATE")
  .bind(digest(&q.token)).bind(pk).bind(realm_id).fetch_optional(&tx).await.map_err(db_error)?;
    if let Some(row) = row {
        let family: Uuid = row.col("family_id").map_err(db_error)?;
        let kind: String = row.col("kind").map_err(db_error)?;
        let already_revoked: Option<chrono::DateTime<chrono::Utc>> =
            row.col("revoked_at").map_err(db_error)?;
        let revoked_rows = if kind == "refresh" {
            db::raw("UPDATE oauth_tokens SET revoked_at=now() WHERE family_id=$1 AND revoked_at IS NULL").bind(family).execute(&tx).await.map_err(db_error)?
        } else {
            db::raw("UPDATE oauth_tokens SET revoked_at=now() WHERE token_hash=$1 AND revoked_at IS NULL")
                .bind(digest(&q.token))
                .execute(&tx)
                .await
                .map_err(db_error)?
        };
        if already_revoked.is_none() || revoked_rows > 0 {
            audit_events::Entity::insert(audit_events::ActiveModel {
                tenant_id: Set(tenant),
                actor_kind: Set("system".to_owned()),
                action: Set("token.revoked".to_owned()),
                resource_id: Set(Some(pk)),
                details: Set(serde_json::json!({
                    "realm_id": realm_id,
                    "family_id": family,
                    "token_kind": kind,
                    "revoked_count": revoked_rows,
                })),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;
        }
    }
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::OK)
}
pub(super) fn client_auth_secret(
    headers: &HeaderMap,
    claimed_id: &str,
    body_secret: Option<&str>,
) -> Result<Option<String>, ApiError> {
    use base64::Engine;
    let invalid_client = || (StatusCode::UNAUTHORIZED, "invalid_client".into());
    let mut authorization = headers.get_all(AUTHORIZATION).iter();
    if let Some(header) = authorization.next() {
        if authorization.next().is_some() || body_secret.is_some() {
            return Err(oauth_error("invalid_request"));
        }
        let (_, encoded) = header
            .to_str()
            .ok()
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
            .ok_or_else(invalid_client)?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim_start_matches(' '))
            .map_err(|_| invalid_client())?;
        let pair = std::str::from_utf8(&decoded).map_err(|_| invalid_client())?;
        let (id, secret) = pair.split_once(':').ok_or_else(invalid_client)?;
        let id = id.replace('+', " ");
        let secret = secret.replace('+', " ");
        let id = urlencoding::decode(&id).map_err(|_| invalid_client())?;
        let secret = urlencoding::decode(&secret).map_err(|_| invalid_client())?;
        if id != claimed_id {
            return Err(invalid_client());
        }
        return Ok(Some(secret.into_owned()));
    }
    Ok(body_secret.map(str::to_string))
}
/// Credentials a client presented in the request body; `Authorization` is read separately.
#[derive(Clone, Copy, Default)]
pub(super) struct ClientAuth<'a> {
    pub secret: Option<&'a str>,
    pub assertion_type: Option<&'a str>,
    pub assertion: Option<&'a str>,
}

pub(crate) async fn authenticate_client_for_oid4vci(
    s: &AppState,
    realm: Uuid,
    row: &DbRow,
    headers: &HeaderMap,
    q: &TokenRequest,
) -> Result<(), ApiError> {
    authenticate_client(
        s,
        realm,
        row,
        headers,
        &q.client_id,
        ClientAuth {
            secret: q.client_secret.as_deref(),
            assertion_type: q.client_assertion_type.as_deref(),
            assertion: q.client_assertion.as_deref(),
        },
    )
    .await
}
/// Authenticates a client by exactly one method: none (public), client secret (Basic or post),
/// or `private_key_jwt`. `row` must carry `id`, `client_type`, `secret_hash` and `jwks`.
pub(super) async fn authenticate_client(
    s: &AppState,
    realm: Uuid,
    row: &DbRow,
    headers: &HeaderMap,
    client_id: &str,
    auth: ClientAuth<'_>,
) -> Result<(), ApiError> {
    telemetry::mdc_put(telemetry::MdcKey::Client, client_id);
    let jwks: Option<Value> = row.col("jwks").map_err(db_error)?;
    let pk: Uuid = row.col("id").map_err(db_error)?;
    let extra = db::raw(
        "SELECT secret_jwt_encrypted, jwks_uri, federated_idp_id, federated_subject,
            spiffe_trust_domain_id, spiffe_id,
            k8s_cluster_id, k8s_namespace, k8s_service_account,
            floor(extract(epoch FROM now()-jwks_fetched_at))::bigint AS jwks_age
         FROM oauth_clients WHERE id=$1",
    )
    .bind(pk)
    .fetch_one(&s.pool)
    .await
    .map_err(db_error)?;
    let secret_jwt: Option<Vec<u8>> = extra.col("secret_jwt_encrypted").map_err(db_error)?;
    let federated_idp: Option<Uuid> = extra.col("federated_idp_id").map_err(db_error)?;
    let federated_sub: Option<String> = extra.col("federated_subject").map_err(db_error)?;
    let federated = federated_idp.zip(federated_sub);
    let spiffe_td: Option<Uuid> = extra.col("spiffe_trust_domain_id").map_err(db_error)?;
    let spiffe_id: Option<String> = extra.col("spiffe_id").map_err(db_error)?;
    let spiffe = spiffe_td.zip(spiffe_id);
    let k8s_cluster: Option<Uuid> = extra.col("k8s_cluster_id").map_err(db_error)?;
    let k8s_ns: Option<String> = extra.col("k8s_namespace").map_err(db_error)?;
    let k8s_sa: Option<String> = extra.col("k8s_service_account").map_err(db_error)?;
    let kubernetes = match (k8s_cluster, k8s_ns, k8s_sa) {
        (Some(c), Some(ns), Some(sa)) => Some((c, ns, sa)),
        _ => None,
    };
    if auth.assertion_type.is_none() && auth.assertion.is_none() {
        // A key-registered, federated, SPIFFE, or Kubernetes client has no secret, so this path always rejects it.
        if secret_jwt.is_some() || federated.is_some() || spiffe.is_some() || kubernetes.is_some() {
            return Err((StatusCode::UNAUTHORIZED, "invalid_client".into()));
        }
        let secret = client_auth_secret(headers, client_id, auth.secret)?;
        match verify_client(row, secret.as_deref()) {
            Err((StatusCode::UNAUTHORIZED, _))
                if rotated_secret_matches(s, row, secret.as_deref()).await? => {}
            result => result?,
        }
        let kind: String = row.col("client_type").map_err(db_error)?;
        let method = if kind == "public" {
            "none"
        } else {
            "client_secret"
        };
        return client_policy::check_auth_method(s, realm, method).await;
    }
    if auth.secret.is_some() || headers.contains_key(AUTHORIZATION) {
        return Err(oauth_error("invalid_request"));
    }
    let invalid_client = || (StatusCode::UNAUTHORIZED, "invalid_client".into());
    let assertion_type_ok = match auth.assertion_type {
        Some(client_assertion::ASSERTION_TYPE) => true,
        Some(spiffe::ASSERTION_TYPE_SPIFFE) => spiffe.is_some(),
        _ => false,
    };
    if !assertion_type_ok {
        return Err(invalid_client());
    }
    let Some(assertion) = auth.assertion else {
        return Err(invalid_client());
    };
    let secret = secret_jwt
        .map(|sealed| {
            s.oidc
                .open_bound(&client_assertion::secret_aad(pk), &sealed)
        })
        .transpose()?;
    if jwks.is_none()
        && secret.is_none()
        && federated.is_none()
        && spiffe.is_none()
        && kubernetes.is_none()
    {
        return Err(invalid_client());
    }
    let keys = client_assertion::ClientKeys {
        jwks,
        jwks_uri: extra.col("jwks_uri").map_err(db_error)?,
        jwks_age: extra.col("jwks_age").map_err(db_error)?,
        secret,
        federated,
        spiffe,
        kubernetes,
    };
    let method =
        client_assertion::verify(s, realm, pk, client_id, keys, assertion, headers).await?;
    client_policy::check_auth_method(s, realm, method).await
}
pub(super) fn verify_client(row: &DbRow, secret: Option<&str>) -> Result<(), ApiError> {
    let kind: String = row.col("client_type").map_err(db_error)?;
    if kind == "public" {
        if secret.is_some() {
            return Err((StatusCode::UNAUTHORIZED, "invalid_client".into()));
        }
        return Ok(());
    }
    let saved: Option<String> = row.col("secret_hash").map_err(db_error)?;
    let Some(saved) = saved else {
        return Err((StatusCode::UNAUTHORIZED, "invalid_client".into()));
    };
    let Some(secret) = secret.filter(|v| v.len() >= 32 && v.len() <= 4096) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid_client".into()));
    };
    if !secret_matches(&saved, secret)? {
        return Err((StatusCode::UNAUTHORIZED, "invalid_client".into()));
    }
    Ok(())
}
fn secret_matches(saved: &str, secret: &str) -> Result<bool, ApiError> {
    let parsed = PasswordHash::new(saved).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "client secret error".into(),
        )
    })?;
    Ok(Argon2::default()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok())
}
/// During a rotation grace period the previous secret of a confidential client still works.
async fn rotated_secret_matches(
    s: &AppState,
    row: &DbRow,
    secret: Option<&str>,
) -> Result<bool, ApiError> {
    let Some(secret) = secret.filter(|v| v.len() >= 32 && v.len() <= 4096) else {
        return Ok(false);
    };
    let pk: Uuid = row.col("id").map_err(db_error)?;
    let saved: Option<String> = db::raw(
        "SELECT rotated_secret_hash FROM oauth_clients
         WHERE id=$1 AND client_type='confidential' AND rotated_secret_expires_at>now()",
    )
    .bind(pk)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?
    .flatten();
    match saved {
        Some(saved) => secret_matches(&saved, secret),
        None => Ok(false),
    }
}

#[derive(Deserialize)]
pub(super) struct IntrospectRequest {
    token: String,
    client_id: String,
    client_secret: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
    token_type_hint: Option<String>,
}
pub(super) async fn introspect(
    Path(realm_id): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<IntrospectRequest>,
) -> Result<Json<Value>, ApiError> {
    let client=db::raw("SELECT c.id,c.client_type,c.secret_hash,c.jwks FROM oauth_clients c JOIN realms r ON r.id=c.realm_id WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled")
  .bind(realm_id).bind(&q.client_id).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or(oauth_error("invalid_client"))?;
    // Introspection requires a confidential caller even if public clients can use the token endpoint.
    let kind: String = client.col("client_type").map_err(db_error)?;
    if kind != "confidential" {
        return Err((StatusCode::UNAUTHORIZED, "invalid_client".into()));
    }
    authenticate_client(
        &s,
        realm_id,
        &client,
        &headers,
        &q.client_id,
        ClientAuth {
            secret: q.client_secret.as_deref(),
            assertion_type: q.client_assertion_type.as_deref(),
            assertion: q.client_assertion.as_deref(),
        },
    )
    .await?;
    if q.token.len() > 4096 {
        return Ok(Json(serde_json::json!({"active":false})));
    }
    let client_pk: Uuid = client.col("id").map_err(db_error)?;
    // Restricted to tokens issued to the authenticating client to avoid cross-client information leaks.
    let row=db::raw("SELECT t.dpop_jkt,t.user_id,t.transient_subject,t.scope,t.kind,t.created_at,t.expires_at,t.client_pk,t.hook_claims FROM oauth_tokens t LEFT JOIN users u ON u.id=t.user_id AND u.tenant_id=t.tenant_id AND u.realm_id=t.realm_id WHERE t.token_hash=$1 AND t.realm_id=$2 AND t.client_pk=$3 AND t.revoked_at IS NULL AND t.consumed_at IS NULL AND t.expires_at>now() AND (t.parent_token_hash IS NULL OR EXISTS (SELECT 1 FROM oauth_tokens parent JOIN oauth_clients source ON source.id=parent.client_pk AND source.enabled WHERE parent.token_hash=t.parent_token_hash AND parent.revoked_at IS NULL AND parent.consumed_at IS NULL AND parent.expires_at>now())) AND ((t.user_id IS NULL AND t.transient_subject IS NULL) OR (t.transient_subject IS NOT NULL AND EXISTS (SELECT 1 FROM user_sessions ss WHERE ss.token_hash=t.session_hash AND ss.tenant_id=t.tenant_id AND ss.transient_subject=t.transient_subject AND ss.realm_id=t.realm_id AND ss.expires_at>now())) OR (COALESCE(u.enabled,false) AND EXISTS (SELECT 1 FROM user_sessions ss WHERE ss.token_hash=t.session_hash AND ss.tenant_id=t.tenant_id AND ss.user_id=t.user_id AND ss.realm_id=t.realm_id AND ss.expires_at>now())))")
  .bind(digest(&q.token)).bind(realm_id).bind(client_pk).fetch_optional(&s.pool).await.map_err(db_error)?;
    if let Some(row) = row {
        let kind: String = row.col("kind").map_err(db_error)?;
        if q.token_type_hint
            .as_deref()
            .is_some_and(|hint| hint != "access_token" && hint != "refresh_token")
        { /* hints are advisory */
        }
        let created: chrono::DateTime<chrono::Utc> = row.col("created_at").map_err(db_error)?;
        let expires: chrono::DateTime<chrono::Utc> = row.col("expires_at").map_err(db_error)?;
        let user: Option<Uuid> = row.col("user_id").map_err(db_error)?;
        let transient_sub: Option<Uuid> = row.col("transient_subject").map_err(db_error)?;
        let scope: String = row.col("scope").map_err(db_error)?;
        let jkt: Option<String> = row.col("dpop_jkt").map_err(db_error)?;
        let sub = user
            .or(transient_sub)
            .map(|u| u.to_string())
            .unwrap_or_else(|| q.client_id.clone());
        let mut body = serde_json::json!({"active":true,"client_id":q.client_id,"sub":sub,"scope":scope,"token_type":"Bearer","iat":created.timestamp(),"exp":expires.timestamp(),"iss":s.oidc.issuer(realm_id),"token_kind":kind});
        if let Some(jkt) = jkt {
            body["cnf"] = serde_json::json!({"jkt":jkt});
            body["token_type"] = serde_json::json!("DPoP");
        }
        // Hook claims never replace a protocol member (reserved names are refused at intake).
        if let (Value::Object(claims), Some(fields)) = (
            row.col::<Value>("hook_claims").map_err(db_error)?,
            body.as_object_mut(),
        ) {
            for (name, value) in claims {
                fields.entry(name).or_insert(value);
            }
        }
        return Ok(Json(body));
    }
    Ok(Json(serde_json::json!({"active":false})))
}

/// Apply OAuth wire-format errors and prevent caching credentials at protocol endpoints.
pub(super) async fn protocol_response(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    let protocol = request.uri().path().contains("/protocol/openid-connect/");
    let userinfo = request.uri().path().ends_with("/userinfo");
    let bearer_auth = userinfo
        || request
            .uri()
            .path()
            .contains("/protocol/openid-connect/register");
    let dpop_scheme = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("DPoP "));
    let mut response = next.run(request).await;
    if !protocol {
        return response;
    }
    if response.status().is_client_error() || response.status().is_server_error() {
        let (mut parts, body) = response.into_parts();
        let bytes = axum::body::to_bytes(body, 8192).await.unwrap_or_default();
        let message = std::str::from_utf8(&bytes).unwrap_or("");
        let code = match message {
            "invalid_request"
            | "invalid_scope"
            | "invalid_client"
            | "invalid_grant"
            | "unsupported_grant_type"
            | "invalid_token"
            | "insufficient_scope"
            | "login_required"
            | "interaction_required"
            | "invalid_redirect_uri"
            | "invalid_client_metadata"
            | "invalid_request_uri"
            | "invalid_request_object"
            | "request_not_supported"
            | "unauthorized_client"
            | "authorization_pending"
            | "slow_down"
            | "access_denied"
            | "expired_token"
            | "invalid_dpop_proof"
            | "unknown_user_id"
            | "invalid_binding_message"
            | "invalid_target" => message,
            _ if parts.status.is_server_error() => "server_error",
            _ => "invalid_request",
        };
        let payload = serde_json::json!({"error": code}).to_string();
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if parts.status == StatusCode::UNAUTHORIZED {
            parts.headers.insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(if userinfo && dpop_scheme {
                    "DPoP"
                } else if bearer_auth {
                    "Bearer"
                } else {
                    "Basic realm=\"oauth\""
                }),
            );
        }
        response = axum::response::Response::from_parts(parts, axum::body::Body::from(payload));
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn third_party_clients_get_shorter_token_lifetimes() {
        assert_eq!(token_lifetimes(false), (900, 7 * 24 * 60 * 60));
        let (access, refresh) = token_lifetimes(true);
        assert_eq!((access, refresh), (300, 24 * 60 * 60));
        assert!(access < token_lifetimes(false).0 && refresh < token_lifetimes(false).1);
    }

    #[test]
    fn basic_credentials_respect_http_scheme_and_oauth_form_encoding() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let mut headers = HeaderMap::new();
        let encoded = STANDARD.encode("client+name:secret%2Bvalue+here");
        headers.insert(AUTHORIZATION, format!("bAsIc   {encoded}").parse().unwrap());
        assert_eq!(
            client_auth_secret(&headers, "client name", None)
                .unwrap()
                .as_deref(),
            Some("secret+value here")
        );
        assert!(client_auth_secret(&headers, "different client", None).is_err());
        assert!(client_auth_secret(&headers, "client name", Some("body")).is_err());
        headers.append(AUTHORIZATION, "Basic Zm9vOmJhcg==".parse().unwrap());
        assert!(client_auth_secret(&headers, "client name", None).is_err());
    }

    #[test]
    fn malformed_basic_cannot_fall_back_to_body_credentials() {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_bytes(b"Basic \xff").unwrap(),
        );
        assert!(client_auth_secret(&headers, "client", Some("body")).is_err());
    }

    #[test]
    fn authorization_parameter_boundaries() {
        assert!(parameters("client_id=a&client_id=b").is_err());
        assert!(parameters("client_id=a&%63lient_id=b").is_err());
        assert!(parameters(&"a".repeat(8193)).is_err());
        let p = parameters("scope=openid+profile&state=a%2Bb").unwrap();
        assert_eq!(p["scope"], "openid profile");
        assert_eq!(p["state"], "a+b");
    }
    #[test]
    fn pkce_rfc7636_vector() {
        let v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(verify_pkce(
            v,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!verify_pkce(
            "wrong",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }
    #[test]
    fn redirects_are_exact() {
        let frontend = "https://id.example";
        let allowed = serde_json::json!(["https://app.example/callback"]);
        assert!(redirect_allowed(
            &allowed,
            "https://app.example/callback",
            frontend
        ));
        assert!(!redirect_allowed(
            &allowed,
            "https://app.example/callback/evil",
            frontend
        ));
        // A built-in client's path resolves against the frontend URL only.
        let path = serde_json::json!(["/realms/r/account/"]);
        assert!(redirect_allowed(
            &path,
            "https://id.example/realms/r/account/",
            frontend
        ));
        assert!(!redirect_allowed(
            &path,
            "https://evil.example/realms/r/account/",
            frontend
        ));
        assert!(!redirect_allowed(
            &path,
            "https://id.example.evil/realms/r/account/",
            frontend
        ));
        assert!(!redirect_allowed(
            &path,
            "https://id.example/realms/r/account/x",
            frontend
        ));
        assert!(!redirect_allowed(&path, "/realms/r/account/", frontend));
        assert!(!redirect_allowed(&path, "/realms/r/account/", ""));
    }
}
