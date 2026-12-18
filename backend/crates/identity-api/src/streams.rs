//! Log streams and user lifecycle event streams to external HTTPS sinks (GAP-LOGSTREAM).
//!
//! A workspace environment (`realm`) can configure one or more named HTTPS webhook streams, each
//! subscribing to a non-empty subset of event categories (`authentication`, `user_lifecycle`,
//! `security`, `management`). Database triggers queue matching `users` lifecycle mutations and
//! `audit_events` rows into `stream_deliveries` after scrubbing sensitive fields. Before signing
//! and transmitting an event, [`redact`] scrubs the payload again so passwords, secrets, tokens,
//! hashes, codes, cookies and private keys never leave the server.
//!
//! Each delivery is a JSON POST signed with HMAC-SHA256 over `"{timestamp}.{body}"` in
//! `Identity-Signature: t=<unix-seconds>,v1=<hex>`, paired with `Identity-Stream-Id`,
//! `Identity-Delivery-Id` and `Identity-Delivery-Attempt`. Failed attempts retry with
//! [`hooks::BACKOFF_SECONDS`] up to [`hooks::MAX_ATTEMPTS`]; exhausting all attempts marks the
//! row `dead` and pauses the stream (`paused_reason = 'failures'`) until an owner resumes it.
use crate::db::{self, DbPool, RowExt};
use crate::*;
use axum::http::Method;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_entity::realm_event_streams;
use reqwest::header::CONTENT_TYPE;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

const MANAGE: &str = "admin:audit:read";
const DEFAULT_TIMEOUT_MS: i32 = 2000;
const LEASE_SECONDS: i64 = 60;
const BATCH: i64 = 20;
const RETENTION_DAYS: i32 = 30;

pub(crate) const ALLOWED_CATEGORIES: &[&str] =
    &["authentication", "user_lifecycle", "security", "management"];

const EXACT_SENSITIVE_KEYS: &[&str] = &[
    "code",
    "recovery_code",
    "recovery_codes",
    "user_code",
    "device_code",
    "authorization_code",
    "otp_code",
    "mfa_code",
    "verification_code",
];

const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "otp",
    "totp",
    "passkey",
    "private_key",
    "key_material",
    "credential",
    "hash",
    "verifier",
    "challenge",
    "assertion",
    "saml_response",
    "seed",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    EXACT_SENSITIVE_KEYS.contains(&lower.as_str())
        || SENSITIVE_KEY_FRAGMENTS
            .iter()
            .any(|part| lower.contains(part))
}

fn looks_like_jwt(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("eyJ") else {
        return false;
    };
    let mut parts = rest.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !h.is_empty()
        && !p.is_empty()
        && [h, p, s].iter().all(|seg| {
            seg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn is_sensitive_string(value: &str) -> bool {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    trimmed.starts_with("whsec_")
        || trimmed.starts_with("stsec_")
        || looks_like_jwt(trimmed)
        || lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.starts_with("dpop ")
        || trimmed.starts_with("$argon2")
        || trimmed.starts_with("$2a$")
        || trimmed.starts_with("$2b$")
        || trimmed.starts_with("$scrypt")
        || trimmed.contains("-----BEGIN ")
}

/// Recursively replaces sensitive object keys and secret/token-shaped strings with `"[REDACTED]"`.
pub(crate) fn redact(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    clean.insert(k.clone(), Value::String("[REDACTED]".into()));
                } else {
                    clean.insert(k.clone(), redact(v));
                }
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact).collect()),
        Value::String(s) if is_sensitive_string(s) => Value::String("[REDACTED]".into()),
        other => other.clone(),
    }
}

/// Classifies an audit event action into a stream category, or `None` for internal delivery logs.
#[cfg(test)]
pub(crate) fn classify_action(action: &str) -> Option<&'static str> {
    if action.starts_with("stream.") || action == "hook.delivered" || action == "action.executed" {
        return None;
    }
    if action.starts_with("user.")
        || action.starts_with("credential.")
        || action.starts_with("invitation.")
    {
        return Some("user_lifecycle");
    }
    if action.starts_with("security")
        || action.starts_with("password.")
        || action.starts_with("lockout.")
        || action.starts_with("signing_key.")
        || action.starts_with("audit.")
        || action == "token.refresh_replay"
        || action == "hook.paused"
    {
        return Some("security");
    }
    if [
        "session.",
        "mfa.",
        "oauth.",
        "token.",
        "passwordless.",
        "kerberos.",
        "broker.",
        "saml.",
        "saml_idp.",
        "login.",
        "first_broker_login.",
        "required_action.",
        "recovery.",
        "passkey.",
    ]
    .iter()
    .any(|prefix| action.starts_with(prefix))
    {
        return Some("authentication");
    }
    Some("management")
}

struct StreamTarget {
    id: Uuid,
    realm: Uuid,
    url: String,
    encrypted_secret: Vec<u8>,
    timeout_ms: i32,
}

struct StreamEnvelope {
    id: Uuid,
    category: String,
    event_type: String,
    created_at: i64,
    attempt: i32,
}

fn secret_aad(realm: Uuid, stream: Uuid) -> String {
    format!("identity-stream-signing-secret:v1:{realm}:{stream}")
}

fn backoff(attempts: i32) -> Option<i64> {
    if attempts >= hooks::MAX_ATTEMPTS {
        return None;
    }
    usize::try_from(attempts - 1)
        .ok()
        .and_then(|i| hooks::BACKOFF_SECONDS.get(i).copied())
}

async fn deliver(
    s: &AppState,
    tenant: Uuid,
    stream: &StreamTarget,
    envelope: &StreamEnvelope,
    data: &Value,
) -> (Result<(), &'static str>, Option<u16>) {
    let Ok(secret) = s.oidc.open_bound(
        &secret_aad(stream.realm, stream.id),
        &stream.encrypted_secret,
    ) else {
        return (Err("secret_unavailable"), None);
    };
    let Ok(url) = federation_net::remote_url(&stream.url) else {
        return (Err("insecure_url"), None);
    };
    let Ok(client) = federation_net::client() else {
        return (Err("client_unavailable"), None);
    };
    let timestamp = chrono::Utc::now().timestamp();
    let scrubbed = redact(data);
    let body = json!({
        "id": envelope.id,
        "stream_id": stream.id,
        "tenant_id": tenant,
        "realm_id": stream.realm,
        "category": envelope.category,
        "event_type": envelope.event_type,
        "created_at": envelope.created_at,
        "data": scrubbed,
    })
    .to_string()
    .into_bytes();
    let request = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .header("Identity-Stream-Id", stream.id.to_string())
        .header("Identity-Delivery-Id", envelope.id.to_string())
        .header("Identity-Delivery-Attempt", envelope.attempt.to_string())
        .header(
            "Identity-Signature",
            hooks::signature(&secret, timestamp, &body),
        )
        .body(body);
    let limit = Duration::from_millis(u64::try_from(stream.timeout_ms).unwrap_or(0));
    let exchange = async {
        let response = request.send().await.map_err(|e| {
            if e.is_timeout() {
                ("timeout", None)
            } else {
                ("unreachable", None)
            }
        })?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(("http_error", Some(status)));
        }
        Ok(status)
    };
    match tokio::time::timeout(limit, exchange).await {
        Err(_) => (Err("timeout"), None),
        Ok(Err((outcome, status))) => (Err(outcome), status),
        Ok(Ok(status)) => (Ok(()), Some(status)),
    }
}

async fn record_attempt(
    pool: &DbPool,
    tenant: Uuid,
    stream: &StreamTarget,
    envelope: &StreamEnvelope,
    outcome: &str,
    status: Option<u16>,
    started: Instant,
) -> Result<(), ApiError> {
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("system".to_owned()),
        action: Set("stream.delivered".to_owned()),
        resource_id: Set(Some(stream.id)),
        details: Set(json!({
            "realm_id": stream.realm,
            "category": envelope.category,
            "event_type": envelope.event_type,
            "outcome": outcome,
            "http_status": status,
            "duration_ms": started.elapsed().as_millis() as u64,
            "delivery_id": envelope.id,
            "attempt": envelope.attempt,
        })),
        ..Default::default()
    })
    .exec_without_returning(pool)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn settle(
    pool: &DbPool,
    tenant: Uuid,
    stream: &StreamTarget,
    envelope: &StreamEnvelope,
    outcome: &str,
    status: Option<u16>,
) -> Result<(), ApiError> {
    let status = status.map(i32::from);
    if outcome == "delivered" {
        db::raw(
            "UPDATE stream_deliveries SET status='delivered',payload=NULL,delivered_at=now(),lease_until=NULL,last_outcome=$2,last_http_status=$3,updated_at=now() WHERE id=$1",
        )
        .bind(envelope.id)
        .bind(outcome)
        .bind(status)
        .execute(pool)
        .await
        .map_err(db_error)?;
        return Ok(());
    }
    if let Some(wait) = backoff(envelope.attempt) {
        db::raw(
            "UPDATE stream_deliveries SET next_attempt_at=now()+make_interval(secs => $2),lease_until=NULL,last_outcome=$3,last_http_status=$4,updated_at=now() WHERE id=$1",
        )
        .bind(envelope.id)
        .bind(wait as f64)
        .bind(outcome)
        .bind(status)
        .execute(pool)
        .await
        .map_err(db_error)?;
        return Ok(());
    }
    let tx = pool.begin().await.map_err(db_error)?;
    db::raw(
        "UPDATE stream_deliveries SET status='dead',lease_until=NULL,last_outcome=$2,last_http_status=$3,updated_at=now() WHERE id=$1",
    )
    .bind(envelope.id)
    .bind(outcome)
    .bind(status)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    let paused = db::raw(
        "UPDATE realm_event_streams SET paused_at=now(),paused_reason='failures',updated_at=now() WHERE id=$1 AND tenant_id=$2 AND paused_at IS NULL",
    )
    .bind(stream.id)
    .bind(tenant)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    if paused == 1 {
        audit_events::Entity::insert(audit_events::ActiveModel {
            tenant_id: Set(tenant),
            actor_kind: Set("system".to_owned()),
            action: Set("stream.paused".to_owned()),
            resource_id: Set(Some(stream.id)),
            details: Set(json!({
                "realm_id": stream.realm,
                "reason": "failures",
                "delivery_id": envelope.id,
                "outcome": outcome,
            })),
            ..Default::default()
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(())
}

async fn sweep(pool: &DbPool) -> Result<(), ApiError> {
    db::raw(
        "UPDATE stream_deliveries SET status='dead',lease_until=NULL,last_outcome='lease_expired',updated_at=now() WHERE status='pending' AND attempts>=$1 AND lease_until<now()",
    )
    .bind(hooks::MAX_ATTEMPTS)
    .execute(pool)
    .await
    .map_err(db_error)?;
    db::raw(
        "DELETE FROM stream_deliveries WHERE status IN ('delivered','dead') AND updated_at < now() - make_interval(days => $1)",
    )
    .bind(RETENTION_DAYS)
    .execute(pool)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn drain(s: &AppState) -> Result<(), ApiError> {
    let rows = db::raw(
        "UPDATE stream_deliveries d SET lease_until=now()+make_interval(secs => $1),attempts=d.attempts+1,updated_at=now() \
         FROM realm_event_streams st WHERE st.id=d.stream_id AND st.tenant_id=d.tenant_id AND d.id IN ( \
           SELECT q.id FROM stream_deliveries q \
           JOIN realm_event_streams qs ON qs.id=q.stream_id AND qs.tenant_id=q.tenant_id \
           JOIN realms r ON r.id=qs.realm_id AND r.tenant_id=qs.tenant_id \
           WHERE q.status='pending' AND q.next_attempt_at<=now() AND q.attempts<$2 \
             AND (q.lease_until IS NULL OR q.lease_until<now()) \
             AND qs.enabled AND qs.paused_at IS NULL AND r.enabled \
           ORDER BY q.next_attempt_at LIMIT $3 FOR UPDATE OF q SKIP LOCKED) \
         RETURNING d.id,d.tenant_id,d.category,d.event_type,d.payload,d.attempts,extract(epoch FROM d.created_at)::bigint AS created_at, \
           st.id AS stream_id,st.realm_id,st.url,st.encrypted_secret,st.timeout_ms",
    )
    .bind(LEASE_SECONDS as f64)
    .bind(hooks::MAX_ATTEMPTS)
    .bind(BATCH)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;

    for row in rows {
        let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
        let data: Value = row.col("payload").map_err(db_error)?;
        let envelope = StreamEnvelope {
            id: row.col("id").map_err(db_error)?,
            category: row.col("category").map_err(db_error)?,
            event_type: row.col("event_type").map_err(db_error)?,
            created_at: row.col("created_at").map_err(db_error)?,
            attempt: row.col("attempts").map_err(db_error)?,
        };
        let stream = StreamTarget {
            id: row.col("stream_id").map_err(db_error)?,
            realm: row.col("realm_id").map_err(db_error)?,
            url: row.col("url").map_err(db_error)?,
            encrypted_secret: row.col("encrypted_secret").map_err(db_error)?,
            timeout_ms: row.col("timeout_ms").map_err(db_error)?,
        };
        let started = Instant::now();
        let (result, status) = deliver(s, tenant, &stream, &envelope, &data).await;
        let outcome = match result {
            Ok(()) => "delivered",
            Err(outcome) => outcome,
        };
        settle(&s.pool, tenant, &stream, &envelope, outcome, status).await?;
        record_attempt(
            &s.pool, tenant, &stream, &envelope, outcome, status, started,
        )
        .await?;
    }
    Ok(())
}

pub(crate) fn spawn_worker(s: Shared) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut rounds: u64 = 0;
        loop {
            tick.tick().await;
            if rounds.is_multiple_of(60) {
                let sweep_res = sweep(&s.pool).await;
                telemetry::record_background_job("streams_sweep", sweep_res.is_ok());
                if let Err(e) = sweep_res {
                    eprintln!("stream delivery sweep failed: {}", e.1);
                }
            }
            rounds = rounds.wrapping_add(1);
            let drain_res = drain(&s).await;
            telemetry::record_background_job("streams_drain", drain_res.is_ok());
            if let Err(e) = drain_res {
                eprintln!("stream delivery round failed: {}", e.1);
            }
        }
    });
}

// ---------------------------------------------------------------- management API

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct StreamView {
    id: Uuid,
    name: String,
    url: String,
    categories: Vec<String>,
    timeout_ms: i32,
    enabled: bool,
    paused: bool,
    paused_reason: Option<String>,
    created_at: String,
    updated_at: String,
}

const COLUMNS: &str = "id,name,url,categories,timeout_ms,enabled,paused_at IS NOT NULL AS paused,paused_reason,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS updated_at";

fn validate_name(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 100 || trimmed.chars().any(char::is_control) {
        return Err(invalid("stream name must be 1 to 100 printable characters"));
    }
    Ok(trimmed.to_owned())
}

fn validate_url(raw: &str) -> Result<String, ApiError> {
    if raw.len() > 2048 {
        return Err(invalid("stream URL is too long"));
    }
    Ok(federation_net::remote_url(raw)
        .map_err(|_| {
            invalid("stream URL must be a public HTTPS URL without credentials or fragment")
        })?
        .to_string())
}

fn validate_categories(raw: &[String]) -> Result<Vec<String>, ApiError> {
    if raw.is_empty() || raw.len() > ALLOWED_CATEGORIES.len() {
        return Err(invalid("select between 1 and 4 event categories"));
    }
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    for item in raw {
        let name = item.trim();
        if !ALLOWED_CATEGORIES.contains(&name) {
            return Err(invalid(
                "event categories must be authentication, user_lifecycle, security, or management",
            ));
        }
        if seen.insert(name) {
            ordered.push(name.to_owned());
        }
    }
    Ok(ordered)
}

fn validate_timeout(value: Option<i32>) -> Result<Option<i32>, ApiError> {
    match value {
        Some(ms) if !(100..=5000).contains(&ms) => {
            Err(invalid("timeout_ms must be between 100 and 5000"))
        }
        other => Ok(other),
    }
}

fn host(url: &str) -> Option<String> {
    url::Url::parse(url).ok()?.host_str().map(str::to_owned)
}

fn new_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    format!("stsec_{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn not_found() -> ApiError {
    (StatusCode::NOT_FOUND, "event stream not found".into())
}

fn write_error(e: DbErr) -> ApiError {
    match db::db_constraint(&e) {
        Some("realm_event_streams_realm_id_name_key") => (
            StatusCode::CONFLICT,
            "an event stream with that name already exists in this environment".into(),
        ),
        _ => db_error(e),
    }
}

async fn owned_stream(s: &AppState, tenant: Uuid, realm: Uuid, id: Uuid) -> Result<(), ApiError> {
    realm_event_streams::Entity::find_by_id(id)
        .filter(realm_event_streams::COLUMN.realm_id.eq(realm))
        .filter(realm_event_streams::COLUMN.tenant_id.eq(tenant))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .map(|_| ())
        .ok_or_else(not_found)
}

pub(crate) async fn list(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<StreamView>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let streams = db::raw(&format!(
        "SELECT {COLUMNS} FROM realm_event_streams WHERE realm_id=$1 AND tenant_id=$2 ORDER BY created_at, id"
    ))
    .bind(realm)
    .bind(c.tenant)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(streams))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateStream {
    name: String,
    url: String,
    categories: Vec<String>,
    timeout_ms: Option<i32>,
}

#[derive(Serialize)]
pub(crate) struct StreamWithSecret {
    stream: StreamView,
    /// Shown once; only an encrypted copy is kept to sign deliveries.
    secret: String,
}

pub(crate) async fn create(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateStream>,
) -> Result<(StatusCode, Json<StreamWithSecret>), ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let name = validate_name(&req.name)?;
    let url = validate_url(&req.url)?;
    let categories = validate_categories(&req.categories)?;
    let timeout_ms = validate_timeout(req.timeout_ms)?.unwrap_or(DEFAULT_TIMEOUT_MS);
    let id = Uuid::new_v4();
    let secret = new_secret();
    let encrypted = s
        .oidc
        .seal_bound(&secret_aad(realm, id), secret.as_bytes())?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let stream: StreamView = db::raw(&format!(
        "INSERT INTO realm_event_streams(id,tenant_id,realm_id,name,url,encrypted_secret,categories,timeout_ms) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(c.tenant)
    .bind(realm)
    .bind(&name)
    .bind(&url)
    .bind(encrypted)
    .bind(&categories)
    .bind(timeout_ms)
    .fetch_model_one(&tx)
    .await
    .map_err(write_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "stream.created",
        id,
        json!({
            "realm_id": realm,
            "name": stream.name,
            "host": host(&url),
            "categories": stream.categories,
            "timeout_ms": timeout_ms,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(StreamWithSecret { stream, secret }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateStream {
    name: Option<String>,
    url: Option<String>,
    categories: Option<Vec<String>>,
    timeout_ms: Option<i32>,
    enabled: Option<bool>,
    paused: Option<bool>,
}

pub(crate) async fn update(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateStream>,
) -> Result<Json<StreamView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let name = req.name.as_deref().map(validate_name).transpose()?;
    let url = req.url.as_deref().map(validate_url).transpose()?;
    let categories = req
        .categories
        .as_deref()
        .map(validate_categories)
        .transpose()?;
    let timeout_ms = validate_timeout(req.timeout_ms)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let stream: StreamView = db::raw(&format!(
        "UPDATE realm_event_streams SET name=COALESCE($4,name),url=COALESCE($5,url),categories=COALESCE($6,categories),\
         timeout_ms=COALESCE($7,timeout_ms),enabled=COALESCE($8,enabled),\
         paused_at=CASE WHEN $9::boolean IS NULL THEN paused_at WHEN $9 THEN COALESCE(paused_at,now()) END,\
         paused_reason=CASE WHEN $9::boolean IS NULL THEN paused_reason WHEN $9 THEN COALESCE(paused_reason,'manual') END,\
         updated_at=now() WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(realm)
    .bind(c.tenant)
    .bind(&name)
    .bind(&url)
    .bind(&categories)
    .bind(timeout_ms)
    .bind(req.enabled)
    .bind(req.paused)
    .fetch_model_optional(&tx)
    .await
    .map_err(write_error)?
    .ok_or_else(not_found)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "stream.updated",
        id,
        json!({
            "realm_id": realm,
            "name": stream.name,
            "host": host(&stream.url),
            "url_changed": url.is_some(),
            "categories": stream.categories,
            "timeout_ms": stream.timeout_ms,
            "enabled": stream.enabled,
            "paused": stream.paused,
            "pause_changed": req.paused.is_some(),
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(stream))
}

pub(crate) async fn rotate_secret(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<StreamWithSecret>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let secret = new_secret();
    let encrypted = s
        .oidc
        .seal_bound(&secret_aad(realm, id), secret.as_bytes())?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let stream: StreamView = db::raw(&format!(
        "UPDATE realm_event_streams SET encrypted_secret=$4,updated_at=now() WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(realm)
    .bind(c.tenant)
    .bind(encrypted)
    .fetch_model_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(not_found)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "stream.secret_rotated",
        id,
        json!({ "realm_id": realm, "name": stream.name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(StreamWithSecret { stream, secret }))
}

pub(crate) async fn delete(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let name: String = db::raw(
        "DELETE FROM realm_event_streams WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING name",
    )
    .bind(id)
    .bind(realm)
    .bind(c.tenant)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(not_found)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "stream.deleted",
        id,
        json!({ "realm_id": realm, "name": name }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct StreamDeliveryLog {
    recorded_at: String,
    category: Option<String>,
    event_type: Option<String>,
    outcome: Option<String>,
    http_status: Option<i32>,
    duration_ms: Option<i64>,
}

pub(crate) async fn deliveries(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<StreamDeliveryLog>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    owned_stream(&s, c.tenant, realm, id).await?;
    let rows = db::raw(
        "SELECT to_char(recorded_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS recorded_at, \
         details->>'category' AS category, details->>'event_type' AS event_type, \
         details->>'outcome' AS outcome, (details->>'http_status')::int AS http_status, \
         (details->>'duration_ms')::bigint AS duration_ms \
         FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='stream.delivered' \
         ORDER BY recorded_at DESC, id DESC LIMIT 50",
    )
    .bind(c.tenant)
    .bind(id)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct QueuedStreamDelivery {
    id: Uuid,
    category: String,
    event_type: String,
    status: String,
    attempts: i32,
    next_attempt_at: Option<String>,
    last_outcome: Option<String>,
    last_http_status: Option<i32>,
    created_at: String,
    delivered_at: Option<String>,
}

pub(crate) async fn queue(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<QueuedStreamDelivery>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    owned_stream(&s, c.tenant, realm, id).await?;
    const TS: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";
    let rows = db::raw(&format!(
        "SELECT id,category,event_type,status,attempts, \
         CASE WHEN status='pending' THEN to_char(next_attempt_at AT TIME ZONE 'UTC',{TS}) END AS next_attempt_at, \
         last_outcome,last_http_status,to_char(created_at AT TIME ZONE 'UTC',{TS}) AS created_at, \
         to_char(delivered_at AT TIME ZONE 'UTC',{TS}) AS delivered_at \
         FROM stream_deliveries WHERE stream_id=$1 AND tenant_id=$2 ORDER BY created_at DESC, id DESC LIMIT 50"
    ))
    .bind(id)
    .bind(c.tenant)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

pub(crate) async fn retry(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id, delivery)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    owned_stream(&s, c.tenant, realm, id).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let state: Option<String> = db::raw(
        "SELECT status FROM stream_deliveries WHERE id=$1 AND stream_id=$2 AND tenant_id=$3 FOR UPDATE",
    )
    .bind(delivery)
    .bind(id)
    .bind(c.tenant)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?;
    match state.as_deref() {
        None => return Err((StatusCode::NOT_FOUND, "delivery not found".into())),
        Some("dead") => {}
        Some(_) => {
            return Err((
                StatusCode::CONFLICT,
                "only dead-lettered deliveries can be retried".into(),
            ));
        }
    }
    db::raw(
        "UPDATE stream_deliveries SET status='pending',attempts=0,next_attempt_at=now(),lease_until=NULL,updated_at=now() WHERE id=$1",
    )
    .bind(delivery)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "stream.delivery_retried",
        id,
        json!({ "realm_id": realm, "delivery_id": delivery }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::ACCEPTED)
}

pub(crate) async fn send_test(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<(StatusCode, Json<QueuedStreamDelivery>), ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let categories = realm_event_streams::Entity::find_by_id(id)
        .filter(realm_event_streams::COLUMN.realm_id.eq(realm))
        .filter(realm_event_streams::COLUMN.tenant_id.eq(c.tenant))
        .one(&tx)
        .await
        .map_err(db_error)?
        .map(|m| m.categories)
        .ok_or_else(not_found)?;
    let category = categories
        .first()
        .cloned()
        .unwrap_or_else(|| "management".into());
    let delivery_id = Uuid::new_v4();
    const TS: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";
    let queued: QueuedStreamDelivery = db::raw(&format!(
        "INSERT INTO stream_deliveries(id,tenant_id,stream_id,category,event_type,payload) \
         VALUES($1,$2,$3,$4,'stream.test',$5) \
         RETURNING id,category,event_type,status,attempts, \
           to_char(next_attempt_at AT TIME ZONE 'UTC',{TS}) AS next_attempt_at, \
           last_outcome,last_http_status,to_char(created_at AT TIME ZONE 'UTC',{TS}) AS created_at, \
           to_char(delivered_at AT TIME ZONE 'UTC',{TS}) AS delivered_at"
    ))
    .bind(delivery_id)
    .bind(c.tenant)
    .bind(id)
    .bind(&category)
    .bind(json!({
        "message": "Synthetic verification event from Identity Event Streams",
        "triggered_by": c.user,
        "sample_token": "Bearer synthetic-token-never-delivered",
    }))
    .fetch_model_one(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "stream.tested",
        id,
        json!({ "realm_id": realm, "delivery_id": delivery_id }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::ACCEPTED, Json(queued)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_redact_secrets_tokens_hashes_and_credentials() {
        let input = json!({
            "user": {
                "id": "11111111-1111-1111-1111-111111111111",
                "username": "alice",
                "email": "alice@example.com",
                "password": "PlaintextPassword123!",
                "password_hash": "$argon2id$v=19$m=19456,t=2,p=1$salt$hash",
                "totp_secret": "JBSWY3DPEHPK3PXP",
                "recovery_code": "ABCD-EFGH"
            },
            "oauth": {
                "client_id": "portal-web",
                "client_secret": "cs_live_secret",
                "access_token": "at_123",
                "refresh_token": "rt_456",
                "id_token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln",
                "code": "auth_code_789",
                "code_verifier": "pkce_verifier",
                "status_code": 200
            },
            "headers": {
                "authorization": "Bearer secret-session-token",
                "cookie": "identity_session=raw_cookie"
            },
            "notes": [
                "safe note",
                "whsec_inline_webhook_secret",
                "stsec_inline_stream_secret",
                "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl",
                "Bearer inline-token-value",
                "$argon2id$v=19$m=4096$inline",
                "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC\n-----END PRIVATE KEY-----"
            ]
        });

        let scrubbed = redact(&input);
        assert_eq!(scrubbed["user"]["username"], json!("alice"));
        assert_eq!(scrubbed["user"]["email"], json!("alice@example.com"));
        assert_eq!(scrubbed["user"]["password"], json!("[REDACTED]"));
        assert_eq!(scrubbed["user"]["password_hash"], json!("[REDACTED]"));
        assert_eq!(scrubbed["user"]["totp_secret"], json!("[REDACTED]"));
        assert_eq!(scrubbed["user"]["recovery_code"], json!("[REDACTED]"));
        assert_eq!(scrubbed["oauth"]["client_id"], json!("portal-web"));
        assert_eq!(scrubbed["oauth"]["status_code"], json!(200));
        assert_eq!(scrubbed["oauth"]["client_secret"], json!("[REDACTED]"));
        assert_eq!(scrubbed["oauth"]["access_token"], json!("[REDACTED]"));
        assert_eq!(scrubbed["oauth"]["refresh_token"], json!("[REDACTED]"));
        assert_eq!(scrubbed["oauth"]["id_token"], json!("[REDACTED]"));
        assert_eq!(scrubbed["oauth"]["code"], json!("[REDACTED]"));
        assert_eq!(scrubbed["oauth"]["code_verifier"], json!("[REDACTED]"));
        assert_eq!(scrubbed["headers"]["authorization"], json!("[REDACTED]"));
        assert_eq!(scrubbed["headers"]["cookie"], json!("[REDACTED]"));
        assert_eq!(
            scrubbed["notes"],
            json!([
                "safe note",
                "[REDACTED]",
                "[REDACTED]",
                "[REDACTED]",
                "[REDACTED]",
                "[REDACTED]",
                "[REDACTED]"
            ])
        );

        let serialized = scrubbed.to_string();
        for forbidden in [
            "PlaintextPassword123!",
            "$argon2id",
            "JBSWY3DPEHPK3PXP",
            "ABCD-EFGH",
            "cs_live_secret",
            "at_123",
            "rt_456",
            "auth_code_789",
            "pkce_verifier",
            "secret-session-token",
            "raw_cookie",
            "whsec_inline",
            "stsec_inline",
            "eyJhbGci",
            "inline-token-value",
            "BEGIN PRIVATE KEY",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "leaked {forbidden} in {serialized}"
            );
        }
    }

    #[test]
    fn streams_validate_categories_names_urls_and_timeouts() {
        assert_eq!(
            validate_name("  SIEM Webhook  ").unwrap(),
            "SIEM Webhook".to_string()
        );
        assert!(validate_name("").is_err());
        assert!(validate_name("   ").is_err());
        assert!(validate_name(&"a".repeat(101)).is_err());
        assert!(validate_name("bad\nname").is_err());

        assert_eq!(
            validate_categories(&[
                "authentication".into(),
                "user_lifecycle".into(),
                "authentication".into()
            ])
            .unwrap(),
            vec!["authentication".to_string(), "user_lifecycle".to_string()]
        );
        assert!(validate_categories(&[]).is_err());
        assert!(validate_categories(&["unknown_category".into()]).is_err());

        for bad in [
            "http://siem.example.com/ingest",
            "https://127.0.0.1/ingest",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/ingest",
            "https://user:pw@siem.example.com/ingest",
            "https://siem.example.com/ingest#frag",
        ] {
            assert!(validate_url(bad).is_err(), "{bad}");
        }
        assert_eq!(
            validate_url("https://siem.example.com/v1/events?source=identity").unwrap(),
            "https://siem.example.com/v1/events?source=identity"
        );
        assert!(validate_timeout(Some(99)).is_err());
        assert!(validate_timeout(Some(5001)).is_err());
        assert_eq!(validate_timeout(Some(2500)).unwrap(), Some(2500));
    }

    #[test]
    fn streams_classify_audit_actions_and_skip_internal_noise() {
        assert_eq!(classify_action("stream.delivered"), None);
        assert_eq!(classify_action("stream.paused"), None);
        assert_eq!(classify_action("hook.delivered"), None);
        assert_eq!(classify_action("action.executed"), None);
        assert_eq!(
            classify_action("user.email_verified"),
            Some("user_lifecycle")
        );
        assert_eq!(
            classify_action("credential.changed_by_user"),
            Some("user_lifecycle")
        );
        assert_eq!(classify_action("session.started"), Some("authentication"));
        assert_eq!(
            classify_action("mfa.totp_confirmed"),
            Some("authentication")
        );
        assert_eq!(classify_action("password.breach_check"), Some("security"));
        assert_eq!(classify_action("audit.checkpoint"), Some("security"));
        assert_eq!(classify_action("token.refresh_replay"), Some("security"));
        assert_eq!(classify_action("token.issued"), Some("authentication"));
        assert_eq!(
            classify_action("saml_idp.slo_completed"),
            Some("authentication")
        );
        assert_eq!(classify_action("hook.paused"), Some("security"));
        assert_eq!(
            classify_action("role.delegated_assignment"),
            Some("management")
        );
    }

    #[test]
    fn streams_secrets_and_backoff_are_well_formed() {
        let (a, b) = (new_secret(), new_secret());
        assert!(a.starts_with("stsec_") && a.len() == 49 && a != b);
        let waits: Vec<_> = (1..=hooks::MAX_ATTEMPTS).map(backoff).collect();
        assert_eq!(
            waits,
            vec![Some(10), Some(60), Some(300), Some(1800), Some(7200), None]
        );
    }
}
