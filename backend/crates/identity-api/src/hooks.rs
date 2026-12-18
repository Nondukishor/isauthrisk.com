//! Signed outbound extensibility hooks.
//!
//! A realm (environment) registers at most one HTTPS endpoint per trigger. Each delivery is a JSON
//! POST signed with HMAC-SHA256 over `"{timestamp}.{body}"`, sent as
//! `Identity-Signature: t=<unix seconds>,v1=<hex>`. Receivers must reject a signature more than
//! 300 seconds from their clock and a repeated `id` (also sent as `Identity-Delivery-Id`);
//! `verify` is the reference check.
//!
//! Decision triggers (`pre_registration`, `post_login`, `credentials_exchange`) wait for the
//! hook and deny on anything but a well-formed `{"allow": true}` 2xx answer, including timeouts.
//! `post_login` and `credentials_exchange` may return `claims`; reserved protocol claims are
//! refused. Notification triggers (`post_registration`, `post_change_password`) never affect the
//! caller: each event is queued in `hook_deliveries` and sent by a background worker with up to
//! [`MAX_ATTEMPTS`] attempts and [`BACKOFF_SECONDS`] backoff. Every attempt of one event carries
//! the same delivery id (receivers deduplicate on it) and a fresh signature timestamp. After the
//! last failed attempt the event is dead-lettered and its hook is paused until an owner resumes
//! it; dead letters can be retried. Every attempt is audited as `hook.delivered`.
//! Targets go through the SSRF-guarded federation client: HTTPS, public addresses, no redirects.
use crate::db::{self, DbPool, RowExt};
use crate::*;
use axum::http::Method;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use identity_entity::hook_deliveries;
use reqwest::header::CONTENT_TYPE;
use serde_json::{Map, Value, json};
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;
pub(crate) type Claims = Map<String, Value>;

#[cfg(test)]
const REPLAY_WINDOW_SECONDS: i64 = 300;
const MAX_CLAIMS: usize = 32;
const MAX_CLAIMS_BYTES: usize = 4096;
const DEFAULT_TIMEOUT_MS: i32 = 2000;
const MANAGE: &str = "admin:authentication:manage";
/// Attempts per notification, including the first.
pub(crate) const MAX_ATTEMPTS: i32 = 6;
/// Wait after failed attempt `n` (1-based) before attempt `n + 1`: about 2.6 hours in total.
pub(crate) const BACKOFF_SECONDS: [i64; 5] = [10, 60, 300, 1800, 7200];
/// A sender holds a leased delivery this long; longer than any hook timeout.
const LEASE_SECONDS: i64 = 60;
const BATCH: i64 = 20;
/// Delivered and dead-lettered rows are kept this long for history and manual retry.
const RETENTION_DAYS: i32 = 30;

/// Claims a hook may never set: protocol, binding and introspection members.
pub(crate) const RESERVED_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "nonce",
    "acr",
    "amr",
    "auth_time",
    "azp",
    "sid",
    "at_hash",
    "c_hash",
    "s_hash",
    "cnf",
    "scope",
    "client_id",
    "act",
    "may_act",
    "events",
    "active",
    "token_type",
    "token_kind",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Trigger {
    PreRegistration,
    PostRegistration,
    PostLogin,
    PostChangePassword,
    CredentialsExchange,
}

impl Trigger {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::PreRegistration => "pre_registration",
            Self::PostRegistration => "post_registration",
            Self::PostLogin => "post_login",
            Self::PostChangePassword => "post_change_password",
            Self::CredentialsExchange => "credentials_exchange",
        }
    }
    /// Decision triggers block the flow and fail closed.
    pub(crate) fn decides(self) -> bool {
        matches!(
            self,
            Self::PreRegistration | Self::PostLogin | Self::CredentialsExchange
        )
    }
    fn adds_claims(self) -> bool {
        matches!(self, Self::PostLogin | Self::CredentialsExchange)
    }
}

/// `t=<timestamp>,v1=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`.
pub(crate) fn signature(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!(
        "t={timestamp},v1={}",
        hex::encode(mac.finalize().into_bytes())
    )
}

/// Receiver-side check (reference for hook authors and tests): the timestamp is within the
/// replay window of `now` and the MAC matches in constant time.
#[cfg(test)]
fn verify(secret: &[u8], header: &str, body: &[u8], now: i64) -> bool {
    let mut timestamp = None;
    let mut mac_hex = None;
    for part in header.split(',') {
        match part.split_once('=') {
            Some(("t", v)) => timestamp = v.parse::<i64>().ok(),
            Some(("v1", v)) => mac_hex = Some(v),
            _ => return false,
        }
    }
    let (Some(timestamp), Some(Ok(expected))) = (timestamp, mac_hex.map(hex::decode)) else {
        return false;
    };
    if (now - timestamp).abs() > REPLAY_WINDOW_SECONDS {
        return false;
    }
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

/// Reads a decision answer. `Ok(claims)` allows; `Err(outcome)` denies with an audit label.
pub(crate) fn decision(trigger: Trigger, body: &Value) -> Result<Claims, &'static str> {
    let answer = body.as_object().ok_or("invalid_response")?;
    if answer
        .keys()
        .any(|k| !matches!(k.as_str(), "allow" | "claims" | "reason"))
    {
        return Err("invalid_response");
    }
    match answer.get("allow") {
        Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => return Err("denied"),
        _ => return Err("invalid_response"),
    }
    let Some(claims) = answer.get("claims") else {
        return Ok(Claims::new());
    };
    if !trigger.adds_claims() {
        return Err("invalid_response");
    }
    let claims = claims.as_object().ok_or("invalid_response")?;
    if claims.len() > MAX_CLAIMS
        || serde_json::to_vec(claims).map_or(usize::MAX, |b| b.len()) > MAX_CLAIMS_BYTES
    {
        return Err("claims_too_large");
    }
    for key in claims.keys() {
        if key.is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
            return Err("invalid_response");
        }
        if RESERVED_CLAIMS.contains(&key.as_str()) {
            return Err("reserved_claim");
        }
    }
    Ok(claims.clone())
}

struct Hook {
    id: Uuid,
    realm: Uuid,
    url: String,
    encrypted_secret: Vec<u8>,
    timeout_ms: i32,
}

fn secret_aad(realm: Uuid, hook: Uuid) -> String {
    format!("identity-hook-signing-secret:v1:{realm}:{hook}")
}

/// Enabled hooks for `trigger` in enabled realms of `tenant`; one realm, or all of them.
async fn hooks(
    pool: &DbPool,
    tenant: Uuid,
    realm: Option<Uuid>,
    trigger: Trigger,
) -> Result<Vec<Hook>, ApiError> {
    let rows = db::raw("SELECT h.id,h.realm_id,h.url,h.encrypted_secret,h.timeout_ms FROM realm_hooks h JOIN realms r ON r.id=h.realm_id AND r.tenant_id=h.tenant_id AND r.enabled WHERE h.tenant_id=$1 AND h.trigger=$2 AND h.enabled AND ($3::uuid IS NULL OR h.realm_id=$3) ORDER BY h.created_at")
        .bind(tenant).bind(trigger.as_str()).bind(realm)
        .fetch_all(pool).await.map_err(db_error)?;
    rows.iter()
        .map(|r| {
            Ok(Hook {
                id: r.col("id").map_err(db_error)?,
                realm: r.col("realm_id").map_err(db_error)?,
                url: r.col("url").map_err(db_error)?,
                encrypted_secret: r.col("encrypted_secret").map_err(db_error)?,
                timeout_ms: r.col("timeout_ms").map_err(db_error)?,
            })
        })
        .collect()
}

/// One delivery's identity: stable across retries, so receivers can deduplicate on `id`.
struct Envelope {
    id: Uuid,
    created_at: i64,
    attempt: i32,
}

/// One signed POST within the hook's timeout. Decision triggers return the parsed answer.
async fn deliver(
    s: &AppState,
    tenant: Uuid,
    hook: &Hook,
    trigger: Trigger,
    event: &Value,
    envelope: &Envelope,
) -> (Result<Option<Value>, &'static str>, Option<u16>) {
    let Ok(secret) = s
        .oidc
        .open_bound(&secret_aad(hook.realm, hook.id), &hook.encrypted_secret)
    else {
        return (Err("secret_unavailable"), None);
    };
    let Ok(url) = federation_net::remote_url(&hook.url) else {
        return (Err("insecure_url"), None);
    };
    let Ok(client) = federation_net::client() else {
        return (Err("client_unavailable"), None);
    };
    // The signature timestamp is the send time, so a retried event still verifies within the
    // receiver's replay window; `created_at` is when the event happened.
    let timestamp = chrono::Utc::now().timestamp();
    let body = json!({
        "id": envelope.id, "trigger": trigger.as_str(), "created_at": envelope.created_at,
        "tenant_id": tenant, "realm_id": hook.realm, "hook_id": hook.id, "event": event,
    })
    .to_string()
    .into_bytes();
    let request = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .header("Identity-Hook-Id", hook.id.to_string())
        .header("Identity-Delivery-Id", envelope.id.to_string())
        .header("Identity-Delivery-Attempt", envelope.attempt.to_string())
        .header("Identity-Signature", signature(&secret, timestamp, &body))
        .body(body);
    let limit = Duration::from_millis(u64::try_from(hook.timeout_ms).unwrap_or(0));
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
        if !trigger.decides() {
            return Ok((None, status));
        }
        federation_net::bounded_json::<Value>(response, "hook")
            .await
            .map(|v| (Some(v), status))
            .map_err(|_| ("invalid_response", Some(status)))
    };
    match tokio::time::timeout(limit, exchange).await {
        Err(_) => (Err("timeout"), None),
        Ok(Err((outcome, status))) => (Err(outcome), status),
        Ok(Ok((answer, status))) => (Ok(answer), Some(status)),
    }
}

/// One delivery's result, for the hook's audit log.
struct Attempt<'a> {
    outcome: &'a str,
    status: Option<u16>,
    started: Instant,
}

async fn record(
    pool: &DbPool,
    tenant: Uuid,
    hook: &Hook,
    trigger: Trigger,
    user: Option<Uuid>,
    envelope: &Envelope,
    attempt: Attempt<'_>,
) -> Result<(), ApiError> {
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("system".to_owned()),
        action: Set("hook.delivered".to_owned()),
        resource_id: Set(Some(hook.id)),
        details: Set(json!({
            "realm_id": hook.realm, "trigger": trigger.as_str(), "outcome": attempt.outcome,
            "http_status": attempt.status,
            "duration_ms": attempt.started.elapsed().as_millis() as u64,
            "user_id": user, "delivery_id": envelope.id, "attempt": envelope.attempt,
        })),
        ..Default::default()
    })
    .exec_without_returning(pool)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// Runs the realm's decision hook. `Some(claims)` allows (no hook configured allows with no
/// claims); `None` denies. A delivery that cannot be audited is an error, so it also denies.
/// Decisions are never retried: the caller is waiting, and any failure denies.
pub(crate) async fn decide(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
    trigger: Trigger,
    user: Option<Uuid>,
    event: Value,
) -> Result<Option<Claims>, ApiError> {
    debug_assert!(trigger.decides());
    // A published code action runs first; if it denies, the webhook is not called.
    let Some(mut claims) = actions::decide(s, tenant, realm, trigger, user, &event).await? else {
        return Ok(None);
    };
    let Some(hook) = hooks(&s.pool, tenant, Some(realm), trigger)
        .await?
        .into_iter()
        .next()
    else {
        return Ok(Some(claims));
    };
    let started = Instant::now();
    let envelope = Envelope {
        id: Uuid::new_v4(),
        created_at: chrono::Utc::now().timestamp(),
        attempt: 1,
    };
    let (answer, status) = deliver(s, tenant, &hook, trigger, &event, &envelope).await;
    let verdict = answer
        .and_then(|body| decision(trigger, &body.unwrap_or(Value::Null)))
        // The webhook may add claims but never replace one the code action set.
        .and_then(|added| {
            if added.keys().any(|k| claims.contains_key(k)) {
                return Err("claim_conflict");
            }
            claims.extend(added);
            Ok(())
        });
    let outcome = match &verdict {
        Ok(_) => "allowed",
        Err(outcome) => outcome,
    };
    let attempt = Attempt {
        outcome,
        status,
        started,
    };
    record(&s.pool, tenant, &hook, trigger, user, &envelope, attempt).await?;
    Ok(verdict.ok().map(|()| claims))
}

/// Queues a lifecycle notification for every enabled hook for `trigger` in `realm` (or, for
/// tenant-wide user events, in any realm of the tenant). Paused hooks still queue, so nothing is
/// lost while an owner investigates. Delivery happens in [`spawn_worker`] and never reaches the
/// caller.
pub(crate) fn notify(
    s: Shared,
    tenant: Uuid,
    realm: Option<Uuid>,
    trigger: Trigger,
    user: Uuid,
    event: Value,
) {
    debug_assert!(!trigger.decides());
    tokio::spawn(async move {
        if let Err(e) = enqueue(&s.pool, tenant, realm, trigger, user, &event).await {
            eprintln!("hook enqueue failed for {}: {}", trigger.as_str(), e.1);
        }
    });
}

async fn enqueue(
    pool: &DbPool,
    tenant: Uuid,
    realm: Option<Uuid>,
    trigger: Trigger,
    user: Uuid,
    event: &Value,
) -> Result<(), ApiError> {
    for hook in hooks(pool, tenant, realm, trigger).await? {
        hook_deliveries::Entity::insert(hook_deliveries::ActiveModel {
            id: Set(Uuid::new_v4()),
            tenant_id: Set(tenant),
            hook_id: Set(hook.id),
            trigger: Set(trigger.as_str().to_owned()),
            user_id: Set(Some(user)),
            payload: Set(Some(event.clone())),
            ..Default::default()
        })
        .exec_without_returning(pool)
        .await
        .map_err(db_error)?;
    }
    Ok(())
}

/// Delay before the next attempt after `attempts` failed ones, or `None` when they are used up.
fn backoff(attempts: i32) -> Option<i64> {
    if attempts >= MAX_ATTEMPTS {
        return None;
    }
    usize::try_from(attempts - 1)
        .ok()
        .and_then(|i| BACKOFF_SECONDS.get(i).copied())
}

/// Sends due notifications once per second until the process exits.
pub(crate) fn spawn_worker(s: Shared) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut rounds: u64 = 0;
        loop {
            tick.tick().await;
            if rounds.is_multiple_of(60) {
                let sweep_res = sweep(&s.pool).await;
                telemetry::record_background_job("hooks_sweep", sweep_res.is_ok());
                if let Err(e) = sweep_res {
                    eprintln!("hook delivery sweep failed: {}", e.1);
                }
            }
            rounds = rounds.wrapping_add(1);
            let drain_res = drain(&s).await;
            telemetry::record_background_job("hooks_drain", drain_res.is_ok());
            if let Err(e) = drain_res {
                eprintln!("hook delivery round failed: {}", e.1);
            }
        }
    });
}

/// Dead-letters rows whose last lease expired with no attempts left (the sender crashed) and
/// drops history past retention.
async fn sweep(pool: &DbPool) -> Result<(), ApiError> {
    db::raw("UPDATE hook_deliveries SET status='dead',lease_until=NULL,last_outcome='lease_expired',updated_at=now() WHERE status='pending' AND attempts>=$1 AND lease_until<now()")
        .bind(MAX_ATTEMPTS).execute(pool).await.map_err(db_error)?;
    db::raw("DELETE FROM hook_deliveries WHERE status IN ('delivered','dead') AND updated_at < now() - make_interval(days => $1)")
        .bind(RETENTION_DAYS).execute(pool).await.map_err(db_error)?;
    Ok(())
}

/// Leases due rows (SKIP LOCKED, so instances never share an attempt) and sends them.
async fn drain(s: &AppState) -> Result<(), ApiError> {
    let rows = db::raw(
        "UPDATE hook_deliveries d SET lease_until=now()+make_interval(secs => $1),attempts=d.attempts+1,updated_at=now() \
         FROM realm_hooks h WHERE h.id=d.hook_id AND h.tenant_id=d.tenant_id AND d.id IN ( \
           SELECT q.id FROM hook_deliveries q \
           JOIN realm_hooks qh ON qh.id=q.hook_id AND qh.tenant_id=q.tenant_id \
           JOIN realms r ON r.id=qh.realm_id AND r.tenant_id=qh.tenant_id \
           WHERE q.status='pending' AND q.next_attempt_at<=now() AND q.attempts<$2 \
             AND (q.lease_until IS NULL OR q.lease_until<now()) \
             AND qh.enabled AND qh.paused_at IS NULL AND r.enabled \
           ORDER BY q.next_attempt_at LIMIT $3 FOR UPDATE OF q SKIP LOCKED) \
         RETURNING d.id,d.tenant_id,d.trigger,d.user_id,d.payload,d.attempts,extract(epoch FROM d.created_at)::bigint AS created_at, \
           h.id AS hook_id,h.realm_id,h.url,h.encrypted_secret,h.timeout_ms",
    )
    .bind(LEASE_SECONDS as f64)
    .bind(MAX_ATTEMPTS)
    .bind(BATCH)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    for row in rows {
        let trigger = match row.col::<String>("trigger").map_err(db_error)?.as_str() {
            "post_registration" => Trigger::PostRegistration,
            "post_change_password" => Trigger::PostChangePassword,
            _ => continue,
        };
        let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
        let user: Option<Uuid> = row.col("user_id").map_err(db_error)?;
        let event: Value = row.col("payload").map_err(db_error)?;
        let envelope = Envelope {
            id: row.col("id").map_err(db_error)?,
            created_at: row.col("created_at").map_err(db_error)?,
            attempt: row.col("attempts").map_err(db_error)?,
        };
        let hook = Hook {
            id: row.col("hook_id").map_err(db_error)?,
            realm: row.col("realm_id").map_err(db_error)?,
            url: row.col("url").map_err(db_error)?,
            encrypted_secret: row.col("encrypted_secret").map_err(db_error)?,
            timeout_ms: row.col("timeout_ms").map_err(db_error)?,
        };
        let started = Instant::now();
        let (result, status) = deliver(s, tenant, &hook, trigger, &event, &envelope).await;
        let outcome = match result {
            Ok(_) => "delivered",
            Err(outcome) => outcome,
        };
        settle(&s.pool, tenant, &hook, &envelope, outcome, status).await?;
        let attempt = Attempt {
            outcome,
            status,
            started,
        };
        record(&s.pool, tenant, &hook, trigger, user, &envelope, attempt).await?;
    }
    Ok(())
}

/// Stores an attempt's result: delivered, scheduled for retry, or dead-lettered (which pauses
/// the hook so an owner looks at the endpoint before more events pile onto it).
async fn settle(
    pool: &DbPool,
    tenant: Uuid,
    hook: &Hook,
    envelope: &Envelope,
    outcome: &str,
    status: Option<u16>,
) -> Result<(), ApiError> {
    let status = status.map(i32::from);
    if outcome == "delivered" {
        db::raw("UPDATE hook_deliveries SET status='delivered',payload=NULL,delivered_at=now(),lease_until=NULL,last_outcome=$2,last_http_status=$3,updated_at=now() WHERE id=$1")
            .bind(envelope.id).bind(outcome).bind(status).execute(pool).await.map_err(db_error)?;
        return Ok(());
    }
    if let Some(wait) = backoff(envelope.attempt) {
        db::raw("UPDATE hook_deliveries SET next_attempt_at=now()+make_interval(secs => $2),lease_until=NULL,last_outcome=$3,last_http_status=$4,updated_at=now() WHERE id=$1")
            .bind(envelope.id).bind(wait as f64).bind(outcome).bind(status).execute(pool).await.map_err(db_error)?;
        return Ok(());
    }
    let tx = pool.begin().await.map_err(db_error)?;
    db::raw("UPDATE hook_deliveries SET status='dead',lease_until=NULL,last_outcome=$2,last_http_status=$3,updated_at=now() WHERE id=$1")
        .bind(envelope.id).bind(outcome).bind(status).execute(&tx).await.map_err(db_error)?;
    let paused = db::raw("UPDATE realm_hooks SET paused_at=now(),paused_reason='failures',updated_at=now() WHERE id=$1 AND tenant_id=$2 AND paused_at IS NULL")
        .bind(hook.id).bind(tenant).execute(&tx).await.map_err(db_error)?;
    if paused == 1 {
        audit_events::Entity::insert(audit_events::ActiveModel {
            tenant_id: Set(tenant),
            actor_kind: Set("system".to_owned()),
            action: Set("hook.paused".to_owned()),
            resource_id: Set(Some(hook.id)),
            details: Set(
                json!({ "realm_id": hook.realm, "reason": "failures", "delivery_id": envelope.id, "outcome": outcome }),
            ),
            ..Default::default()
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(())
}

/// The user fields hooks receive. No credentials, hashes or tokens.
pub(crate) async fn user_summary(
    pool: &DbPool,
    tenant: Uuid,
    user: Uuid,
) -> Result<Value, ApiError> {
    user_summary_for_session(pool, tenant, user, None).await
}

pub(crate) async fn user_summary_for_session(
    pool: &DbPool,
    tenant: Uuid,
    user: Uuid,
    session_hash: Option<&[u8]>,
) -> Result<Value, ApiError> {
    if let Some(sh) = session_hash
        && let Some((sub, tc)) = crate::transient::session_claims(pool, sh).await?
    {
        return Ok(json!({
            "id": sub,
            "username": tc["username"].as_str().unwrap_or_default(),
            "email": tc["email"],
            "email_verified": false,
            "transient": true,
            "user_metadata": {},
            "app_metadata": {},
        }));
    }
    let row = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.id.eq(user))
        .one(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("user".into())))?;
    Ok(json!({
        "id": user,
        "username": row.username,
        "email": row.email,
        "email_verified": row.email_verified,
        // GAP-USER-META: bounded JSON objects (16 KiB each); see `user_metadata`.
        "user_metadata": row.user_metadata,
        "app_metadata": row.app_metadata,
    }))
}

// ---------------------------------------------------------------- management API

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct HookView {
    id: Uuid,
    trigger: String,
    url: String,
    timeout_ms: i32,
    enabled: bool,
    /// Asynchronous hooks only: deliveries queue but are not sent until resumed.
    paused: bool,
    /// `manual`, or `failures` when a delivery was dead-lettered.
    paused_reason: Option<String>,
    created_at: String,
    updated_at: String,
}

const COLUMNS: &str = "id,trigger,url,timeout_ms,enabled,paused_at IS NOT NULL AS paused,paused_reason,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS updated_at";

fn hook_url(raw: &str) -> Result<String, ApiError> {
    if raw.len() > 2048 {
        return Err(invalid("hook URL is too long"));
    }
    Ok(federation_net::remote_url(raw)
        .map_err(|_| {
            invalid("hook URL must be a public HTTPS URL without credentials or fragment")
        })?
        .to_string())
}

fn host(url: &str) -> Option<String> {
    url::Url::parse(url).ok()?.host_str().map(str::to_owned)
}

fn timeout(value: Option<i32>) -> Result<Option<i32>, ApiError> {
    match value {
        Some(ms) if !(100..=5000).contains(&ms) => {
            Err(invalid("timeout_ms must be between 100 and 5000"))
        }
        other => Ok(other),
    }
}

fn new_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    format!("whsec_{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn not_found() -> ApiError {
    (StatusCode::NOT_FOUND, "hook not found".into())
}

fn write_error(e: DbErr) -> ApiError {
    match db::db_constraint(&e) {
        Some("realm_hooks_realm_id_trigger_key") => (
            StatusCode::CONFLICT,
            "this environment already has a hook for that trigger".into(),
        ),
        Some("realm_hooks_pause_async_only") => {
            invalid("only asynchronous triggers can be paused; disable a blocking trigger instead")
        }
        _ => db_error(e),
    }
}

pub(crate) async fn list(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<HookView>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let hooks = db::raw(&format!(
        "SELECT {COLUMNS} FROM realm_hooks WHERE realm_id=$1 AND tenant_id=$2 ORDER BY trigger"
    ))
    .bind(realm)
    .bind(c.tenant)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(hooks))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateHook {
    trigger: Trigger,
    url: String,
    timeout_ms: Option<i32>,
}

#[derive(Serialize)]
pub(crate) struct HookWithSecret {
    hook: HookView,
    /// Shown once; only an encrypted copy is kept to sign deliveries.
    secret: String,
}

pub(crate) async fn create(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateHook>,
) -> Result<(StatusCode, Json<HookWithSecret>), ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let url = hook_url(&req.url)?;
    let timeout_ms = timeout(req.timeout_ms)?.unwrap_or(DEFAULT_TIMEOUT_MS);
    let id = Uuid::new_v4();
    let secret = new_secret();
    let encrypted = s
        .oidc
        .seal_bound(&secret_aad(realm, id), secret.as_bytes())?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let hook: HookView = db::raw(&format!(
        "INSERT INTO realm_hooks(id,tenant_id,realm_id,trigger,url,encrypted_secret,timeout_ms) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(c.tenant)
    .bind(realm)
    .bind(req.trigger.as_str())
    .bind(&url)
    .bind(encrypted)
    .bind(timeout_ms)
    .fetch_model_one(&tx)
    .await
    .map_err(write_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "hook.created",
        id,
        json!({ "realm_id": realm, "trigger": hook.trigger, "host": host(&url), "timeout_ms": timeout_ms }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(HookWithSecret { hook, secret })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateHook {
    url: Option<String>,
    timeout_ms: Option<i32>,
    enabled: Option<bool>,
    /// Pause (true) or resume (false) delivery of queued notifications.
    paused: Option<bool>,
}

pub(crate) async fn update(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateHook>,
) -> Result<Json<HookView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let url = req.url.as_deref().map(hook_url).transpose()?;
    let timeout_ms = timeout(req.timeout_ms)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let hook: HookView = db::raw(&format!(
        "UPDATE realm_hooks SET url=COALESCE($4,url),timeout_ms=COALESCE($5,timeout_ms),enabled=COALESCE($6,enabled),\
         paused_at=CASE WHEN $7::boolean IS NULL THEN paused_at WHEN $7 THEN COALESCE(paused_at,now()) END,\
         paused_reason=CASE WHEN $7::boolean IS NULL THEN paused_reason WHEN $7 THEN COALESCE(paused_reason,'manual') END,\
         updated_at=now() WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(realm)
    .bind(c.tenant)
    .bind(&url)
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
        "hook.updated",
        id,
        json!({
            "realm_id": realm, "trigger": hook.trigger, "host": host(&hook.url),
            "url_changed": url.is_some(), "timeout_ms": hook.timeout_ms, "enabled": hook.enabled,
            "paused": hook.paused, "pause_changed": req.paused.is_some(),
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(hook))
}

pub(crate) async fn rotate_secret(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<HookWithSecret>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let secret = new_secret();
    let encrypted = s
        .oidc
        .seal_bound(&secret_aad(realm, id), secret.as_bytes())?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let hook: HookView = db::raw(&format!(
        "UPDATE realm_hooks SET encrypted_secret=$4,updated_at=now() WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING {COLUMNS}"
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
        "hook.secret_rotated",
        id,
        json!({ "realm_id": realm, "trigger": hook.trigger }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(HookWithSecret { hook, secret }))
}

pub(crate) async fn delete(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let trigger: String = db::raw(
        "DELETE FROM realm_hooks WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING trigger",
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
        "hook.deleted",
        id,
        json!({ "realm_id": realm, "trigger": trigger }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct Delivery {
    recorded_at: String,
    trigger: Option<String>,
    outcome: Option<String>,
    http_status: Option<i32>,
    duration_ms: Option<i64>,
}

/// The hook's own audit log: the latest 50 deliveries.
pub(crate) async fn deliveries(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<Delivery>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    db::raw("SELECT 1 FROM realm_hooks WHERE id=$1 AND realm_id=$2 AND tenant_id=$3")
        .bind(id)
        .bind(realm)
        .bind(c.tenant)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(not_found)?;
    let rows = db::raw(
        "SELECT to_char(recorded_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS recorded_at, details->>'trigger' AS trigger, details->>'outcome' AS outcome, (details->>'http_status')::int AS http_status, (details->>'duration_ms')::bigint AS duration_ms FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='hook.delivered' ORDER BY recorded_at DESC, id DESC LIMIT 50",
    )
    .bind(c.tenant)
    .bind(id)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct QueuedDelivery {
    id: Uuid,
    trigger: String,
    status: String,
    attempts: i32,
    next_attempt_at: Option<String>,
    last_outcome: Option<String>,
    last_http_status: Option<i32>,
    created_at: String,
    delivered_at: Option<String>,
}

async fn owned_hook(s: &AppState, tenant: Uuid, realm: Uuid, id: Uuid) -> Result<(), ApiError> {
    db::raw("SELECT 1 FROM realm_hooks WHERE id=$1 AND realm_id=$2 AND tenant_id=$3")
        .bind(id)
        .bind(realm)
        .bind(tenant)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .map(|_| ())
        .ok_or_else(not_found)
}

/// The asynchronous delivery queue for one hook: the latest 50 events with their state. Event
/// bodies are never returned.
pub(crate) async fn queue(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<QueuedDelivery>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    owned_hook(&s, c.tenant, realm, id).await?;
    const TS: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";
    let rows = db::raw(&format!(
        "SELECT id,trigger,status,attempts,CASE WHEN status='pending' THEN to_char(next_attempt_at AT TIME ZONE 'UTC',{TS}) END AS next_attempt_at,\
         last_outcome,last_http_status,to_char(created_at AT TIME ZONE 'UTC',{TS}) AS created_at,to_char(delivered_at AT TIME ZONE 'UTC',{TS}) AS delivered_at \
         FROM hook_deliveries WHERE hook_id=$1 AND tenant_id=$2 ORDER BY created_at DESC, id DESC LIMIT 50"
    ))
    .bind(id)
    .bind(c.tenant)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

/// Requeues a dead-lettered event with a fresh attempt budget. The delivery id is unchanged, so a
/// receiver that already processed it can still deduplicate. Delivered or pending events are
/// refused.
pub(crate) async fn retry(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id, delivery)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    owned_hook(&s, c.tenant, realm, id).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let state: Option<String> = db::raw(
        "SELECT status FROM hook_deliveries WHERE id=$1 AND hook_id=$2 AND tenant_id=$3 FOR UPDATE",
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
    db::raw("UPDATE hook_deliveries SET status='pending',attempts=0,next_attempt_at=now(),lease_until=NULL,updated_at=now() WHERE id=$1")
        .bind(delivery)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "hook.delivery_retried",
        id,
        json!({ "realm_id": realm, "delivery_id": delivery }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::ACCEPTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_verify_only_within_the_replay_window() {
        let secret = b"whsec_test-secret";
        let body = br#"{"id":"d1","trigger":"post_login"}"#;
        let header = signature(secret, 1_700_000_000, body);
        assert!(header.starts_with("t=1700000000,v1="));
        assert!(verify(secret, &header, body, 1_700_000_000));
        assert!(verify(
            secret,
            &header,
            body,
            1_700_000_000 + REPLAY_WINDOW_SECONDS
        ));
        assert!(!verify(
            secret,
            &header,
            body,
            1_700_000_000 + REPLAY_WINDOW_SECONDS + 1
        ));
        assert!(!verify(
            secret,
            &header,
            body,
            1_700_000_000 - REPLAY_WINDOW_SECONDS - 1
        ));
        assert!(!verify(b"other-secret", &header, body, 1_700_000_000));
        assert!(!verify(secret, &header, br#"{"id":"d2"}"#, 1_700_000_000));
        // A replayed MAC under a fresh timestamp does not verify.
        let mac = header.split_once(",v1=").unwrap().1;
        assert!(!verify(
            secret,
            &format!("t=1700000100,v1={mac}"),
            body,
            1_700_000_100
        ));
        for malformed in [
            "",
            "t=1700000000",
            "v1=00",
            "t=x,v1=00",
            "t=1700000000,v1=zz",
            "t=1,v1=00,x=1",
        ] {
            assert!(
                !verify(secret, malformed, body, 1_700_000_000),
                "{malformed}"
            );
        }
    }

    #[test]
    fn decisions_fail_closed() {
        let allow = json!({"allow": true});
        assert_eq!(
            decision(Trigger::PreRegistration, &allow),
            Ok(Claims::new())
        );
        assert_eq!(
            decision(
                Trigger::PostLogin,
                &json!({"allow": false, "reason": "blocked"})
            ),
            Err("denied")
        );
        for bad in [
            Value::Null,
            json!([]),
            json!({}),
            json!({"allow": "true"}),
            json!({"allow": 1}),
            json!({"allow": true, "extra": 1}),
            json!({"allow": true, "claims": []}),
        ] {
            assert!(decision(Trigger::PostLogin, &bad).is_err(), "{bad}");
        }
        // Registration hooks cannot add claims.
        assert_eq!(
            decision(
                Trigger::PreRegistration,
                &json!({"allow": true, "claims": {"x": 1}})
            ),
            Err("invalid_response")
        );
    }

    #[test]
    fn custom_claims_cannot_override_reserved_claims() {
        let ok = json!({"allow": true, "claims": {"https://example.com/roles": ["admin"], "plan": "gold"}});
        let claims = decision(Trigger::PostLogin, &ok).unwrap();
        assert_eq!(claims["plan"], json!("gold"));
        for reserved in [
            "iss",
            "sub",
            "aud",
            "exp",
            "nonce",
            "acr",
            "amr",
            "sid",
            "cnf",
            "scope",
            "client_id",
        ] {
            let answer = json!({"allow": true, "claims": {reserved: "attacker"}});
            assert_eq!(
                decision(Trigger::PostLogin, &answer),
                Err("reserved_claim"),
                "{reserved}"
            );
            assert_eq!(
                decision(Trigger::CredentialsExchange, &answer),
                Err("reserved_claim")
            );
        }
        let many: Map<String, Value> = (0..=MAX_CLAIMS)
            .map(|i| (format!("c{i}"), json!(i)))
            .collect();
        assert_eq!(
            decision(Trigger::PostLogin, &json!({"allow": true, "claims": many})),
            Err("claims_too_large")
        );
        let big = json!({"allow": true, "claims": {"blob": "x".repeat(MAX_CLAIMS_BYTES)}});
        assert_eq!(decision(Trigger::PostLogin, &big), Err("claims_too_large"));
        for key in ["", "bad\nkey"] {
            let answer = json!({"allow": true, "claims": {key: 1}});
            assert_eq!(
                decision(Trigger::PostLogin, &answer),
                Err("invalid_response")
            );
        }
    }

    #[test]
    fn hook_targets_must_be_public_https() {
        for bad in [
            "http://hooks.example.com/x",
            "https://127.0.0.1/x",
            "https://169.254.169.254/latest",
            "https://10.0.0.1/x",
            "https://user:pw@hooks.example.com/x",
            "https://hooks.example.com/x#frag",
            "ftp://hooks.example.com/x",
        ] {
            assert!(hook_url(bad).is_err(), "{bad}");
        }
        assert!(hook_url(&format!("https://hooks.example.com/{}", "a".repeat(2048))).is_err());
        assert_eq!(
            hook_url("https://hooks.example.com/login?team=1").unwrap(),
            "https://hooks.example.com/login?team=1"
        );
        assert!(timeout(Some(99)).is_err() && timeout(Some(5001)).is_err());
        assert_eq!(timeout(Some(100)).unwrap(), Some(100));
    }

    #[test]
    fn retries_are_bounded_with_growing_backoff() {
        let waits: Vec<_> = (1..=MAX_ATTEMPTS).map(backoff).collect();
        assert_eq!(
            waits,
            vec![Some(10), Some(60), Some(300), Some(1800), Some(7200), None]
        );
        assert_eq!(backoff(MAX_ATTEMPTS + 1), None);
        assert_eq!(backoff(0), None);
        assert!(BACKOFF_SECONDS.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(BACKOFF_SECONDS.len() as i32, MAX_ATTEMPTS - 1);
    }

    #[test]
    fn secrets_are_random_and_prefixed() {
        let (a, b) = (new_secret(), new_secret());
        assert!(a.starts_with("whsec_") && a.len() == 49 && a != b);
    }
}
