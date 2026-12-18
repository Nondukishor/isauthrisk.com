//! Rotating browser session cookies.
//!
//! `user_sessions.token_hash` is the stable internal key that OAuth grants, CSRF, step-up and
//! federated logout are bound to. The browser cookie is a separate secret (`cookie_hash`) that is
//! replaced on every refresh, so a copied cookie stops working after the next rotation and is
//! detected (and the session revoked) if it is presented again.
use super::*;
use crate::db::{self, RowExt};
use axum::{
    http::{
        HeaderValue,
        header::{CACHE_CONTROL, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use identity_entity::user_session_retired_cookies;
use rand::{RngCore, rngs::OsRng};

/// Browser cookie name shared by every sign-in path.
pub(super) const COOKIE: &str = "identity_session";
/// Longest a browser session can be kept alive by refreshing (matches migration 0059).
pub(super) const REFRESH_WINDOW_SECONDS: i64 = 7 * 24 * 60 * 60;
/// How long the replaced cookie still works, so requests already in flight do not fail.
const ROTATION_GRACE_SECONDS: f64 = 30.0;

/// Session secrets are 96 lowercase/uppercase hex characters.
pub(super) fn valid_token(token: &str) -> bool {
    token.len() == 96 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn new_token() -> String {
    let mut bytes = [0u8; 48];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn unauthorized(message: &str) -> ApiError {
    (StatusCode::UNAUTHORIZED, message.into())
}

/// Resolve a presented session secret (cookie or bearer) to the stable session key.
///
/// With `require_access`, the short access window must still be open; logout and refresh pass
/// `false` so they work on a session that is idle but still refreshable. A retired secret means the
/// cookie was copied: the whole session is revoked and `None` is returned.
pub(super) async fn binding_hash(
    s: &AppState,
    token: &str,
    require_access: bool,
) -> Result<Option<Vec<u8>>, ApiError> {
    if !valid_token(token) {
        return Ok(None);
    }
    let presented = Sha256::digest(token.as_bytes()).to_vec();
    let found: Option<Vec<u8>> = db::raw(
        "SELECT token_hash FROM user_sessions
         WHERE (cookie_hash=$1 OR (previous_cookie_hash=$1 AND previous_valid_until>now()))
           AND refresh_expires_at>now()
           AND (NOT $2 OR expires_at>now())",
    )
    .bind(&presented)
    .bind(require_access)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?;
    if found.is_some() {
        return Ok(found);
    }
    revoke_if_retired(s, &presented).await?;
    Ok(None)
}

/// Resolve the browser cookie on a request to the stable session key.
pub(super) async fn cookie_binding(
    s: &AppState,
    headers: &HeaderMap,
    require_access: bool,
) -> Result<Option<Vec<u8>>, ApiError> {
    match browser::cookie_value(headers, COOKIE) {
        Some(token) => binding_hash(s, &token, require_access).await,
        None => Ok(None),
    }
}

/// A replaced cookie was presented again: revoke the session it belonged to.
async fn revoke_if_retired(s: &AppState, presented: &[u8]) -> Result<(), ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    let revoked = db::raw(
        "DELETE FROM user_sessions ss USING user_session_retired_cookies r
         WHERE r.cookie_hash=$1 AND ss.token_hash=r.session_token_hash
         RETURNING ss.tenant_id, COALESCE(ss.user_id, ss.transient_subject) AS user_id",
    )
    .bind(presented)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    if let Some(row) = revoked {
        let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
        let user: Uuid = row.col("user_id").map_err(db_error)?;
        audit_user(
            &tx,
            tenant,
            user,
            "session.revoked_cookie_reuse",
            user,
            serde_json::json!({"reason": "a replaced session cookie was presented again"}),
        )
        .await?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(())
}

/// `POST /browser/session/refresh`: replace the session cookie and reopen the access window.
///
/// Same-origin only. Returns 204 with a new `identity_session` cookie, 204 without a cookie when
/// another tab already rotated it moments ago, or 401 when the user must sign in again.
pub(super) async fn refresh(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid origin".into()));
    }
    let token = browser::cookie_value(&headers, COOKIE)
        .filter(|token| valid_token(token))
        .ok_or_else(|| unauthorized("browser login required"))?;
    let presented = Sha256::digest(token.as_bytes()).to_vec();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = db::raw(
        "SELECT ss.token_hash, ss.tenant_id, ss.cookie_hash=$1 AS current
         FROM user_sessions ss
         LEFT JOIN users u ON u.tenant_id=ss.tenant_id AND u.id=ss.user_id
         WHERE (ss.cookie_hash=$1 OR (ss.previous_cookie_hash=$1 AND ss.previous_valid_until>now()))
           AND ss.refresh_expires_at>now()
           AND (ss.transient_subject IS NOT NULL OR COALESCE(u.enabled, false))
         FOR UPDATE OF ss",
    )
    .bind(&presented)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        tx.rollback().await.map_err(db_error)?;
        revoke_if_retired(&s, &presented).await?;
        telemetry::record_session_event("expired");
        return Err(unauthorized("session ended; sign in again"));
    };
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if !row.col::<bool>("current").map_err(db_error)? {
        // Another request already rotated this session; the browser holds the new cookie.
        tx.rollback().await.map_err(db_error)?;
        return Ok(response);
    }
    let binding: Vec<u8> = row.col("token_hash").map_err(db_error)?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let lifetime = security_policy::session_lifetime_seconds(&s.pool, tenant).await?;
    let next = new_token();
    user_session_retired_cookies::Entity::insert(user_session_retired_cookies::ActiveModel {
        cookie_hash: Set(presented.clone()),
        session_token_hash: Set(binding.clone()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    let remaining: i64 = db::raw(
        "UPDATE user_sessions
         SET previous_cookie_hash=cookie_hash,
             previous_valid_until=now()+make_interval(secs=>$4),
             cookie_hash=$2,
             expires_at=LEAST(now()+make_interval(secs=>$3), refresh_expires_at)
         WHERE token_hash=$1
         RETURNING GREATEST(1, floor(extract(epoch FROM refresh_expires_at-now())))::bigint",
    )
    .bind(&binding)
    .bind(Sha256::digest(next.as_bytes()).to_vec())
    .bind(lifetime as f64)
    .bind(ROTATION_GRACE_SECONDS)
    .fetch_scalar_one(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{COOKIE}={next}; Path=/; HttpOnly; SameSite=Lax; Max-Age={remaining}{secure}"
        ))
        .map_err(|_| invalid("cookie"))?,
    );
    telemetry::record_session_event("refreshed");
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotated_tokens_match_the_session_token_format() {
        let token = new_token();
        assert!(valid_token(&token));
        assert_ne!(token, new_token());
    }

    #[test]
    fn malformed_tokens_are_rejected_before_any_lookup() {
        assert!(!valid_token(""));
        assert!(!valid_token(&"a".repeat(95)));
        assert!(!valid_token(&"g".repeat(96)));
        assert!(!valid_token(&format!("{};x", "a".repeat(94))));
    }
}
