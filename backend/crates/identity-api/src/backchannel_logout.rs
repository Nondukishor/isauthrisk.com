//! OpenID Connect Back-Channel Logout 1.0 (`logout_token` signing, URI policy, and delivery worker).
use crate::db::{self, DbPool, RowExt};
use crate::*;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use serde_json::{Value, json};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const BACKCHANNEL_LOGOUT_EVENT: &str =
    "http://schemas.openid.net/event/backchannel-logout";
#[cfg(test)]
const MAX_ATTEMPTS: i32 = 4;
pub(crate) const BACKOFF_SECONDS: [i64; 3] = [1, 5, 30];
const LEASE_SECONDS: i64 = 30;
const BATCH: i64 = 16;
const TIMEOUT_MS: u64 = 4000;
const RETENTION_DAYS: i32 = 14;

fn invalid(msg: &'static str) -> ApiError {
    (StatusCode::BAD_REQUEST, msg.into())
}

/// Validates a Relying Party back-channel logout endpoint: HTTPS, public/SSRF-safe host,
/// no userinfo credentials, no `#` fragment, no wildcards or control characters, max 2048 chars.
pub(crate) fn validate_uri(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.len() < 9
        || trimmed.len() > 2048
        || trimmed.contains('*')
        || trimmed.chars().any(char::is_control)
    {
        return Err(invalid("invalid backchannel_logout_uri"));
    }
    let parsed = federation_net::remote_url(trimmed)
        .map_err(|_| invalid("invalid backchannel_logout_uri"))?;
    Ok(parsed.to_string())
}

pub(crate) fn validate_optional_uri(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => validate_uri(value).map(Some),
    }
}

pub(crate) fn retry_delay_seconds(attempts: i32, max_attempts: i32) -> Option<i64> {
    if attempts <= 0 || attempts >= max_attempts {
        return None;
    }
    usize::try_from(attempts - 1)
        .ok()
        .and_then(|idx| BACKOFF_SECONDS.get(idx).copied())
}

/// Builds and signs a Back-Channel Logout 1.0 `logout_token` JWT (`typ = "logout+jwt"`, `alg = "RS256"`).
/// Per OIDC Back-Channel Logout 1.0 §2.4, `nonce` is prohibited and never emitted.
pub(crate) fn encode_logout_token(
    issuer: &str,
    kid: &str,
    rsa_der: &[u8],
    client_id: &str,
    user_id: Uuid,
    sid: Option<&str>,
    now: u64,
) -> Result<String, ApiError> {
    if client_id.trim().is_empty() {
        return Err(invalid("invalid client_id for logout_token"));
    }
    let mut events = serde_json::Map::with_capacity(1);
    events.insert(BACKCHANNEL_LOGOUT_EVENT.to_owned(), json!({}));
    let mut claims = json!({
        "iss": issuer,
        "sub": user_id.to_string(),
        "aud": client_id,
        "iat": now,
        "exp": now + 120,
        "jti": Uuid::new_v4().to_string(),
        "events": Value::Object(events),
    });
    if let Some(sid_value) = sid.map(str::trim).filter(|s| !s.is_empty()) {
        claims["sid"] = json!(sid_value);
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.typ = Some("logout+jwt".into());
    header.kid = Some(kid.to_owned());
    jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_der(rsa_der),
    )
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "logout_token signing failed".into(),
        )
    })
}

pub(crate) async fn sign_logout_token(
    s: &AppState,
    realm: Uuid,
    client_id: &str,
    user_id: Uuid,
    sid: Option<&str>,
) -> Result<String, ApiError> {
    let (kid, seed) = oidc::active_signing_key(&s.pool, &s.oidc, realm).await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid system clock".into(),
            )
        })?;
    let issuer = s.oidc.issuer(realm);
    encode_logout_token(&issuer, &kid, &seed, client_id, user_id, sid, now)
}

struct LeasedDelivery {
    id: Uuid,
    tenant_id: Uuid,
    realm_id: Uuid,
    client_pk: Uuid,
    user_id: Uuid,
    session_hash: Vec<u8>,
    sid: String,
    initiator: String,
    attempt_count: i32,
    max_attempts: i32,
}

struct ClientTarget {
    client_id: String,
    uri: String,
    session_required: bool,
}

enum AttemptOutcome {
    Delivered(u16),
    Retryable {
        reason: &'static str,
        status: Option<u16>,
    },
    Permanent {
        reason: &'static str,
        status: Option<u16>,
    },
}

async fn load_target(pool: &DbPool, d: &LeasedDelivery) -> Result<Option<ClientTarget>, ApiError> {
    let row = db::raw(
        "SELECT c.client_id, c.enabled, c.buyer_deleted_at IS NULL AS live, \
                c.backchannel_logout_uri, c.backchannel_logout_session_required, \
                r.enabled AS realm_enabled \
         FROM oauth_clients c \
         JOIN realms r ON r.id = c.realm_id AND r.tenant_id = $1 \
         WHERE c.realm_id = $2 AND c.id = $3",
    )
    .bind(d.tenant_id)
    .bind(d.realm_id)
    .bind(d.client_pk)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;

    let Some(row) = row else {
        return Ok(None);
    };
    let enabled: bool = row.col("enabled").map_err(db_error)?;
    let live: bool = row.col("live").map_err(db_error)?;
    let realm_enabled: bool = row.col("realm_enabled").map_err(db_error)?;
    let uri: Option<String> = row.col("backchannel_logout_uri").map_err(db_error)?;
    if !enabled || !live || !realm_enabled {
        return Ok(None);
    }
    let Some(uri) = uri.filter(|u| !u.trim().is_empty()) else {
        return Ok(None);
    };
    Ok(Some(ClientTarget {
        client_id: row.col("client_id").map_err(db_error)?,
        uri,
        session_required: row
            .col("backchannel_logout_session_required")
            .map_err(db_error)?,
    }))
}

async fn deliver_one(s: &AppState, d: &LeasedDelivery, target: &ClientTarget) -> AttemptOutcome {
    let Ok(url) = federation_net::remote_url(&target.uri) else {
        return AttemptOutcome::Permanent {
            reason: "insecure_url",
            status: None,
        };
    };
    let Ok(client) = federation_net::client() else {
        return AttemptOutcome::Retryable {
            reason: "client_unavailable",
            status: None,
        };
    };
    let computed_sid = rp_logout::sid(&d.session_hash);
    let sid_claim = if target.session_required || !d.sid.is_empty() {
        Some(computed_sid.as_str())
    } else {
        None
    };
    let Ok(logout_token) =
        sign_logout_token(s, d.realm_id, &target.client_id, d.user_id, sid_claim).await
    else {
        return AttemptOutcome::Retryable {
            reason: "signing_error",
            status: None,
        };
    };
    let body = format!("logout_token={logout_token}");
    let request = client
        .post(url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(CACHE_CONTROL, "no-store")
        .header(PRAGMA, "no-cache")
        .body(body);
    let exchange = async {
        let response = request.send().await.map_err(|e| {
            if e.is_timeout() {
                ("timeout", None)
            } else {
                ("unreachable", None)
            }
        })?;
        let code = response.status().as_u16();
        if response.status().is_success() {
            Ok(code)
        } else if code == 400 {
            Err(("http_400", Some(code)))
        } else {
            Err(("http_error", Some(code)))
        }
    };
    match tokio::time::timeout(Duration::from_millis(TIMEOUT_MS), exchange).await {
        Err(_) => AttemptOutcome::Retryable {
            reason: "timeout",
            status: None,
        },
        Ok(Ok(code)) => AttemptOutcome::Delivered(code),
        Ok(Err(("http_400", code))) => AttemptOutcome::Permanent {
            reason: "http_400",
            status: code,
        },
        Ok(Err((reason, code))) => AttemptOutcome::Retryable {
            reason,
            status: code,
        },
    }
}

async fn settle_delivery(
    pool: &DbPool,
    d: &LeasedDelivery,
    client_id: Option<&str>,
    outcome: AttemptOutcome,
    started: Instant,
) -> Result<(), ApiError> {
    let duration_ms = started.elapsed().as_millis() as u64;
    let (final_state, reason, http_status) = match outcome {
        AttemptOutcome::Delivered(code) => {
            db::raw(
                "UPDATE backchannel_logout_deliveries \
                 SET status = 'delivered', last_status = $2, last_error = NULL, \
                     leased_until = NULL, completed_at = now() \
                 WHERE id = $1",
            )
            .bind(d.id)
            .bind(i32::from(code))
            .execute(pool)
            .await
            .map_err(db_error)?;
            ("delivered", "delivered", Some(code))
        }
        AttemptOutcome::Retryable { reason, status } => {
            let code_i32 = status.map(i32::from);
            if let Some(wait_secs) = retry_delay_seconds(d.attempt_count, d.max_attempts) {
                db::raw(
                    "UPDATE backchannel_logout_deliveries \
                     SET next_attempt_at = now() + make_interval(secs => $2), \
                         leased_until = NULL, last_status = $3, last_error = $4 \
                     WHERE id = $1",
                )
                .bind(d.id)
                .bind(wait_secs as f64)
                .bind(code_i32)
                .bind(reason)
                .execute(pool)
                .await
                .map_err(db_error)?;
                ("retrying", reason, status)
            } else {
                db::raw(
                    "UPDATE backchannel_logout_deliveries \
                     SET status = 'failed', leased_until = NULL, completed_at = now(), \
                         last_status = $2, last_error = $3 \
                     WHERE id = $1",
                )
                .bind(d.id)
                .bind(code_i32)
                .bind(reason)
                .execute(pool)
                .await
                .map_err(db_error)?;
                ("failed", reason, status)
            }
        }
        AttemptOutcome::Permanent { reason, status } => {
            db::raw(
                "UPDATE backchannel_logout_deliveries \
                 SET status = 'failed', leased_until = NULL, completed_at = now(), \
                     last_status = $2, last_error = $3 \
                 WHERE id = $1",
            )
            .bind(d.id)
            .bind(status.map(i32::from))
            .bind(reason)
            .execute(pool)
            .await
            .map_err(db_error)?;
            ("failed", reason, status)
        }
    };

    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(d.tenant_id),
        actor_kind: Set("system".to_owned()),
        action: Set("backchannel_logout.delivered".to_owned()),
        resource_id: Set(Some(d.client_pk)),
        details: Set(json!({
            "delivery_id": d.id,
            "realm_id": d.realm_id,
            "client_id": client_id,
            "user_id": d.user_id,
            "sid": d.sid,
            "initiator": d.initiator,
            "attempt": d.attempt_count,
            "status": final_state,
            "outcome": reason,
            "http_status": http_status,
            "duration_ms": duration_ms,
        })),
        ..Default::default()
    })
    .exec_without_returning(pool)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn sweep(pool: &DbPool) -> Result<(), ApiError> {
    db::raw(
        "UPDATE backchannel_logout_deliveries \
         SET status = 'failed', leased_until = NULL, last_error = 'lease_expired', completed_at = now() \
         WHERE status = 'pending' AND attempt_count >= max_attempts AND leased_until < now()",
    )
    .execute(pool)
    .await
    .map_err(db_error)?;
    db::raw(
        "DELETE FROM backchannel_logout_deliveries \
         WHERE status IN ('delivered', 'failed') \
           AND completed_at < now() - make_interval(days => $1)",
    )
    .bind(RETENTION_DAYS)
    .execute(pool)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn drain(s: &AppState) -> Result<(), ApiError> {
    let rows = db::raw(
        "UPDATE backchannel_logout_deliveries d \
         SET leased_until = now() + make_interval(secs => $1), \
             attempt_count = d.attempt_count + 1 \
         WHERE d.id IN ( \
           SELECT q.id \
           FROM backchannel_logout_deliveries q \
           WHERE q.status = 'pending' \
             AND q.next_attempt_at <= now() \
             AND q.attempt_count < q.max_attempts \
             AND (q.leased_until IS NULL OR q.leased_until < now()) \
           ORDER BY q.next_attempt_at ASC, q.created_at ASC \
           LIMIT $2 \
           FOR UPDATE SKIP LOCKED \
         ) \
         RETURNING d.id, d.tenant_id, d.realm_id, d.client_pk, d.user_id, \
                   d.session_hash, d.sid, d.initiator, d.attempt_count, d.max_attempts",
    )
    .bind(LEASE_SECONDS as f64)
    .bind(BATCH)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;

    for row in rows {
        let leased = LeasedDelivery {
            id: row.col("id").map_err(db_error)?,
            tenant_id: row.col("tenant_id").map_err(db_error)?,
            realm_id: row.col("realm_id").map_err(db_error)?,
            client_pk: row.col("client_pk").map_err(db_error)?,
            user_id: row.col("user_id").map_err(db_error)?,
            session_hash: row.col("session_hash").map_err(db_error)?,
            sid: row.col("sid").map_err(db_error)?,
            initiator: row.col("initiator").map_err(db_error)?,
            attempt_count: row.col("attempt_count").map_err(db_error)?,
            max_attempts: row.col("max_attempts").map_err(db_error)?,
        };
        let started = Instant::now();
        let target = load_target(&s.pool, &leased).await?;
        let (client_id, outcome) = match target {
            Some(ref t) => (Some(t.client_id.as_str()), deliver_one(s, &leased, t).await),
            None => (
                None,
                AttemptOutcome::Permanent {
                    reason: "inactive_client",
                    status: None,
                },
            ),
        };
        settle_delivery(&s.pool, &leased, client_id, outcome, started).await?;
    }
    Ok(())
}

pub(crate) fn spawn_worker(s: Shared) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(400));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut rounds: u64 = 0;
        loop {
            tick.tick().await;
            if rounds.is_multiple_of(120) {
                let sweep_res = sweep(&s.pool).await;
                telemetry::record_background_job("bcl_sweep", sweep_res.is_ok());
                if let Err(e) = sweep_res {
                    eprintln!("backchannel logout sweep failed: {}", e.1);
                }
            }
            rounds = rounds.wrapping_add(1);
            let drain_res = drain(&s).await;
            telemetry::record_background_job("bcl_drain", drain_res.is_ok());
            if let Err(e) = drain_res {
                eprintln!("backchannel logout worker failed: {}", e.1);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backchannel_logout_token_has_required_claims_and_forbids_nonce() {
        let rsa = openssl::rsa::Rsa::generate(2048).expect("generate 2048-bit RSA key");
        let private_der = rsa.private_key_to_der().expect("private key DER");
        let public_pem = rsa.public_key_to_pem().expect("public key PEM");

        let realm_id = Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
        let user_id = Uuid::from_u128(0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0001);
        let issuer = format!("https://idp.example.com/realms/{realm_id}");
        let session_hash = Sha256::digest(b"session-material-123");
        let sid = rp_logout::sid(&session_hash);
        let now = 1_760_000_000_u64;

        let token = encode_logout_token(
            &issuer,
            "kid-test-1",
            &private_der,
            "portal-web",
            user_id,
            Some(&sid),
            now,
        )
        .expect("encode logout_token");

        let header = jsonwebtoken::decode_header(&token).expect("decode JWT header");
        assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
        assert_eq!(header.typ.as_deref(), Some("logout+jwt"));
        assert_eq!(header.kid.as_deref(), Some("kid-test-1"));

        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.validate_exp = false;
        validation.set_audience(&["portal-web"]);
        validation.set_issuer(&[&issuer]);

        let decoded = jsonwebtoken::decode::<Value>(
            &token,
            &jsonwebtoken::DecodingKey::from_rsa_pem(&public_pem).expect("decoding key"),
            &validation,
        )
        .expect("verify logout_token signature and claims");

        let claims = decoded.claims.as_object().expect("claims object");
        assert_eq!(
            claims.get("iss").and_then(Value::as_str),
            Some(issuer.as_str())
        );
        assert_eq!(
            claims.get("sub").and_then(Value::as_str),
            Some(user_id.to_string().as_str())
        );
        assert_eq!(
            claims.get("aud").and_then(Value::as_str),
            Some("portal-web")
        );
        assert_eq!(claims.get("iat").and_then(Value::as_u64), Some(now));
        assert_eq!(claims.get("exp").and_then(Value::as_u64), Some(now + 120));
        assert_eq!(
            claims.get("sid").and_then(Value::as_str),
            Some(sid.as_str())
        );
        assert!(
            claims
                .get("jti")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
                .is_some(),
            "jti must be a valid UUID"
        );
        assert_eq!(
            claims.get("events"),
            Some(&json!({ BACKCHANNEL_LOGOUT_EVENT: {} }))
        );
        assert!(
            !claims.contains_key("nonce"),
            "OIDC Back-Channel Logout 1.0 §2.4 forbids nonce in logout_token"
        );
    }

    #[test]
    fn backchannel_logout_uri_validation_enforces_https_and_ssrf_guards() {
        assert_eq!(
            validate_uri("https://rp.example.com/oidc/backchannel-logout").unwrap(),
            "https://rp.example.com/oidc/backchannel-logout"
        );
        assert_eq!(validate_optional_uri(None).unwrap(), None);
        assert_eq!(validate_optional_uri(Some("   ")).unwrap(), None);

        for bad in [
            "",
            "http://rp.example.com/oidc/backchannel-logout",
            "https://rp.example.com/oidc/backchannel-logout#frag",
            "https://user:pass@rp.example.com/oidc/backchannel-logout",
            "https://*.example.com/oidc/backchannel-logout",
            "https://127.0.0.1/oidc/backchannel-logout",
            "https://10.0.0.1/oidc/backchannel-logout",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/oidc/backchannel-logout",
            "https://rp.example.com/oidc/\nlogout",
        ] {
            assert!(
                validate_uri(bad).is_err(),
                "expected backchannel_logout_uri '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn backchannel_logout_retry_backoff_is_bounded() {
        assert_eq!(retry_delay_seconds(1, MAX_ATTEMPTS), Some(1));
        assert_eq!(retry_delay_seconds(2, MAX_ATTEMPTS), Some(5));
        assert_eq!(retry_delay_seconds(3, MAX_ATTEMPTS), Some(30));
        assert_eq!(retry_delay_seconds(4, MAX_ATTEMPTS), None);
        assert_eq!(retry_delay_seconds(5, MAX_ATTEMPTS), None);
    }
}
