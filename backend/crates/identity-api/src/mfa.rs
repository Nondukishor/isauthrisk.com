use super::*;
use crate::db::{self, DbTx, RowExt};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, OsRng as AeadRng, rand_core::RngCore},
};
use axum::{
    extract::Form,
    http::header::SET_COOKIE,
    response::{Html, IntoResponse, Redirect},
};
use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;
static ROOT_KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
pub(super) fn set_key(key: [u8; 32]) -> Result<(), &'static str> {
    ROOT_KEY
        .set(key)
        .map_err(|_| "MFA root already initialized")
}
fn key() -> Result<[u8; 32], ApiError> {
    if let Some(key) = ROOT_KEY.get() {
        return Ok(*key);
    }
    let val = env::var("MFA_ENCRYPTION_KEY_HEX").map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "MFA key not configured".into(),
        )
    })?;
    let bytes = hex::decode(val)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "invalid MFA key".into()))?;
    bytes.try_into().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "MFA key must be 32 bytes".into(),
        )
    })
}
pub(super) fn seal(seed: &[u8]) -> Result<Vec<u8>, ApiError> {
    let cipher =
        Aes256Gcm::new_from_slice(&key()?).map_err(|_| invalid("invalid encryption key"))?;
    let mut nonce = [0u8; 12];
    AeadRng.fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce), seed)
        .map_err(|_| invalid("encryption failed"))?;
    Ok([nonce.to_vec(), encrypted].concat())
}
pub(super) fn unseal(data: &[u8]) -> Result<Vec<u8>, ApiError> {
    if data.len() < 28 {
        return Err(invalid("invalid encrypted MFA secret"));
    }
    let cipher =
        Aes256Gcm::new_from_slice(&key()?).map_err(|_| invalid("invalid encryption key"))?;
    cipher
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "MFA decryption failed".into(),
            )
        })
}
fn hotp(seed: &[u8], count: u64) -> u32 {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(seed).expect("HMAC accepts key");
    mac.update(&count.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = (h[19] & 0xf) as usize;
    (u32::from_be_bytes([h[offset], h[offset + 1], h[offset + 2], h[offset + 3]]) & 0x7fffffff)
        % 1_000_000
}
pub(super) fn matching_counter(seed: &[u8], code: &str, last: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs()
        / 30;
    for c in [now.saturating_sub(1), now, now + 1] {
        if c as i64 > last && format!("{:06}", hotp(seed, c)) == code {
            return Some(c as i64);
        }
    }
    None
}
/// Rows when the user has any second factor (authenticator app or email codes) and must pass MFA.
pub(super) fn has_totp_query() -> &'static str {
    "SELECT 1 WHERE EXISTS(SELECT 1 FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND enabled) \
     OR EXISTS(SELECT 1 FROM user_email_mfa e WHERE e.tenant_id=$1 AND e.user_id=$2)"
}

#[derive(Serialize)]
pub(super) struct TotpSetup {
    secret_base32: String,
    message: &'static str,
}
pub(super) async fn totp_setup(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<TotpSetup>, ApiError> {
    let (tenant, user, session) = session_identity(&s, &headers).await?;
    crate::impersonation::reject_impersonated(&s, &session).await?;
    let existing = user_totp::Entity::find_by_id((tenant, user))
        .filter(user_totp::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?;
    if existing.is_some() {
        return Err((
            StatusCode::CONFLICT,
            "MFA is already enabled; administrative recovery required".into(),
        ));
    }
    let mut secret = [0u8; 20];
    AeadRng.fill_bytes(&mut secret);
    let encoded = data_encoding::BASE32_NOPAD.encode(&secret);
    let encrypted = seal(&secret)?;
    db::raw("INSERT INTO user_totp(tenant_id,user_id,seed_encrypted,enabled,last_counter,setup_attempts) VALUES($1,$2,$3,false,-1,0) ON CONFLICT(tenant_id,user_id) DO UPDATE SET seed_encrypted=$3,enabled=false,last_counter=-1,setup_attempts=0")
 .bind(tenant).bind(user).bind(encrypted).execute(&s.pool).await.map_err(db_error)?;
    // Existing sessions should be invalidated upon completion of enrollment.
    Ok(Json(TotpSetup {
        secret_base32: encoded,
        message: "Add the secret to an authenticator app, then POST a current code to /v1/mfa/totp/confirm. Do not save the secret in logs.",
    }))
}
#[derive(Deserialize)]
pub(super) struct TotpCode {
    code: String,
}
pub(super) const MAX_TOTP_ENROLLMENT_ATTEMPTS: i32 = 5;

/// Verifies a pending (`enabled = false`) TOTP enrollment code inside `tx`.
/// On invalid codes, persists the incremented `setup_attempts` (deleting the pending enrollment
/// once `MAX_TOTP_ENROLLMENT_ATTEMPTS` is reached) before returning an error so rollbacks cannot
/// reset the attempt counter.
pub(super) async fn confirm_pending_totp(
    tx: DbTx,
    tenant: Uuid,
    user: Uuid,
    code: &str,
) -> Result<DbTx, ApiError> {
    let row = db::raw(
        "SELECT seed_encrypted,last_counter,setup_attempts FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND NOT enabled FOR UPDATE",
    )
    .bind(tenant)
    .bind(user)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or(invalid("TOTP enrollment not pending"))?;
    let encrypted: Vec<u8> = row.col("seed_encrypted").map_err(db_error)?;
    let last: i64 = row.col("last_counter").map_err(db_error)?;
    let attempts: i32 = row.col("setup_attempts").map_err(db_error)?;
    if attempts >= MAX_TOTP_ENROLLMENT_ATTEMPTS {
        db::raw("DELETE FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND NOT enabled")
            .bind(tenant)
            .bind(user)
            .execute(&tx)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many invalid attempts; restart authenticator setup".into(),
        ));
    }
    let Some(counter) = matching_counter(&unseal(&encrypted)?, code, last) else {
        let next_attempts = attempts + 1;
        let locked = next_attempts >= MAX_TOTP_ENROLLMENT_ATTEMPTS;
        if locked {
            db::raw("DELETE FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND NOT enabled")
                .bind(tenant)
                .bind(user)
                .execute(&tx)
                .await
                .map_err(db_error)?;
        } else {
            db::raw(
                "UPDATE user_totp SET setup_attempts=$3 WHERE tenant_id=$1 AND user_id=$2 AND NOT enabled",
            )
            .bind(tenant)
            .bind(user)
            .bind(next_attempts)
            .execute(&tx)
            .await
            .map_err(db_error)?;
        }
        audit_user(
            &tx,
            tenant,
            user,
            if locked {
                "mfa.totp_enrollment_locked"
            } else {
                "mfa.totp_enrollment_failed"
            },
            user,
            serde_json::json!({ "attempts": next_attempts, "locked": locked }),
        )
        .await?;
        tx.commit().await.map_err(db_error)?;
        return Err(if locked {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "too many invalid attempts; restart authenticator setup".into(),
            )
        } else {
            (StatusCode::UNAUTHORIZED, "invalid code".into())
        });
    };
    user_totp::Entity::update_many()
        .col_expr(user_totp::Column::Enabled, Expr::value(true))
        .col_expr(user_totp::Column::LastCounter, Expr::value(counter))
        .col_expr(user_totp::Column::SetupAttempts, Expr::value(0))
        .filter(user_totp::COLUMN.tenant_id.eq(tenant))
        .filter(user_totp::COLUMN.user_id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    Ok(tx)
}

pub(super) async fn totp_confirm(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(q): Json<TotpCode>,
) -> Result<StatusCode, ApiError> {
    let (tenant, user, session) = session_identity(&s, &headers).await?;
    crate::impersonation::reject_impersonated(&s, &session).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let tx = confirm_pending_totp(tx, tenant, user, &q.code).await?;
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.tenant_id.eq(tenant))
        .filter(user_sessions::COLUMN.user_id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    audit_user(
        &tx,
        tenant,
        user,
        "mfa.totp_confirmed",
        user,
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn pending(
    s: &AppState,
    tenant: Uuid,
    user: Uuid,
    return_to: Option<&str>,
    auth_version: i64,
) -> Result<String, ApiError> {
    pending_factor(s, tenant, user, return_to, "pwd", auth_version, None).await
}
/// `first_factor` is `pwd`, `kerberos` or `email` (passwordless). The completed session keeps that factor instead of
/// relabeling every authenticator prompt as a password login.
pub(super) async fn pending_factor(
    s: &AppState,
    tenant: Uuid,
    user: Uuid,
    return_to: Option<&str>,
    first_factor: &str,
    auth_version: i64,
    source: Option<&[u8]>,
) -> Result<String, ApiError> {
    if !matches!(first_factor, "pwd" | "kerberos" | "email") {
        return Err(invalid("invalid first factor"));
    }
    let token = format!(
        "{}{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let result = db::raw(
        "INSERT INTO mfa_pending(token_hash,tenant_id,user_id,return_to,first_factor,auth_version,source_session_hash) SELECT $1,$2,$3,$4,$5,$6,$7 FROM users WHERE tenant_id=$2 AND id=$3 AND enabled AND auth_version=$6",
    )
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .bind(tenant)
    .bind(user)
    .bind(return_to)
    .bind(first_factor)
    .bind(auth_version)
    .bind(source)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    if result != 1 {
        return Err((
            StatusCode::UNAUTHORIZED,
            "authentication state changed; sign in again".into(),
        ));
    }
    Ok(token)
}
async fn verify(
    s: &AppState,
    token: &str,
    code: &str,
    source: Option<&[u8]>,
) -> Result<(Uuid, Uuid, Option<String>, String, i64, bool), ApiError> {
    if token.len() != 96 {
        return Err((StatusCode::UNAUTHORIZED, "invalid challenge".into()));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row=db::raw("SELECT p.tenant_id,p.user_id,p.return_to,p.attempts,p.first_factor,p.auth_version,p.source_session_hash IS NOT NULL AS step_up FROM mfa_pending p JOIN users u ON u.tenant_id=p.tenant_id AND u.id=p.user_id AND u.enabled AND u.auth_version=p.auth_version WHERE p.token_hash=$1 AND p.expires_at>now() AND (p.source_session_hash IS NULL OR (p.source_session_hash=$2 AND EXISTS (SELECT 1 FROM user_sessions ss WHERE ss.token_hash=$2 AND ss.tenant_id=p.tenant_id AND ss.user_id=p.user_id AND ss.expires_at>now()))) FOR UPDATE OF p")
 .bind(Sha256::digest(token.as_bytes()).to_vec()).bind(source).fetch_optional(&tx).await.map_err(db_error)?.ok_or((StatusCode::UNAUTHORIZED,"challenge expired".into()))?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let user: Uuid = row.col("user_id").map_err(db_error)?;
    let attempts: i32 = row.col("attempts").map_err(db_error)?;
    let first_factor: String = row.col("first_factor").map_err(db_error)?;
    if attempts >= 5 {
        return Err((StatusCode::TOO_MANY_REQUESTS, "challenge locked".into()));
    }
    // Users with only email codes have no authenticator row.
    let totp=db::raw("SELECT seed_encrypted,last_counter FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND enabled FOR UPDATE")
 .bind(tenant).bind(user).fetch_optional(&tx).await.map_err(db_error)?;
    let matching = match totp {
        Some(totp) => {
            let encrypted: Vec<u8> = totp.col("seed_encrypted").map_err(db_error)?;
            let last: i64 = totp.col("last_counter").map_err(db_error)?;
            matching_counter(&unseal(&encrypted)?, code, last)
        }
        None => None,
    };
    let challenge_hash = Sha256::digest(token.as_bytes()).to_vec();
    // An emailed code for this challenge, or a recovery code for a lost authenticator; either is
    // spent in this transaction.
    let accepted_other = matching.is_none()
        // After a passwordless email sign-in only the authenticator or a recovery code counts.
        && ((first_factor != "email" && email_mfa::redeem(&tx, &challenge_hash, code).await?)
            || recovery_codes::redeem(&tx, tenant, user, code)
                .await?
                .is_some());
    if matching.is_none() && !accepted_other {
        db::raw("UPDATE mfa_pending SET attempts=attempts+1 WHERE token_hash=$1")
            .bind(Sha256::digest(token.as_bytes()).to_vec())
            .execute(&tx)
            .await
            .map_err(db_error)?;
        let next_attempts = attempts + 1;
        audit_user(
            &tx,
            tenant,
            user,
            "mfa.challenge_failed",
            user,
            serde_json::json!({
                "attempts": next_attempts,
                "locked": next_attempts >= 5,
            }),
        )
        .await?;
        tx.commit().await.map_err(db_error)?;
        telemetry::record_mfa("totp", "failure");
        return Err((StatusCode::UNAUTHORIZED, "invalid code".into()));
    }
    if let Some(counter) = matching {
        user_totp::Entity::update_many()
            .col_expr(user_totp::Column::LastCounter, Expr::value(counter))
            .filter(user_totp::COLUMN.tenant_id.eq(tenant))
            .filter(user_totp::COLUMN.user_id.eq(user))
            .exec(&tx)
            .await
            .map_err(db_error)?;
    }
    mfa_pending::Entity::delete_by_id(Sha256::digest(token.as_bytes()).to_vec())
        .exec(&tx)
        .await
        .map_err(db_error)?;
    let ret: Option<String> = row.col("return_to").map_err(db_error)?;
    let factor: String = row.col("first_factor").map_err(db_error)?;
    let auth_version: i64 = row.col("auth_version").map_err(db_error)?;
    let step_up: bool = row.col("step_up").map_err(db_error)?;
    let method = if matching.is_some() {
        "totp"
    } else {
        "email_or_recovery"
    };
    audit_user(
        &tx,
        tenant,
        user,
        "mfa.challenge_verified",
        user,
        serde_json::json!({ "method": method, "step_up": step_up }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    telemetry::record_mfa("totp", "success");
    Ok((tenant, user, ret, factor, auth_version, step_up))
}
fn completed_assurance(first_factor: &str) -> assurance::Assurance {
    if first_factor == "kerberos" {
        assurance::Assurance::kerberos_totp()
    } else if first_factor == "email" {
        assurance::Assurance::email_totp()
    } else {
        assurance::Assurance::password_totp()
    }
}
#[derive(Deserialize)]
pub(super) struct VerifyMfa {
    challenge: String,
    code: String,
}
pub(super) async fn login_mfa(
    State(s): State<Shared>,
    Json(q): Json<VerifyMfa>,
) -> Result<Json<LoginResult>, ApiError> {
    let (tenant, user, _, factor, auth_version, _) =
        verify(&s, &q.challenge, &q.code, None).await?;
    let token = issue_session(
        &s,
        tenant,
        user,
        &completed_assurance(&factor),
        auth_version,
    )
    .await?;
    let expires_in = security_policy::session_lifetime_seconds(&s.pool, tenant).await?;
    Ok(Json(LoginResult {
        access_token: token,
        token_type: "Bearer",
        expires_in: expires_in as u64,
    }))
}
pub(super) async fn mfa_page() -> Html<&'static str> {
    Html(
        "<!doctype html><html><head><meta charset='utf-8'></head><body><h1>Verification code</h1><form method='post' action='/browser/mfa'><label for='code'>Authenticator or recovery code</label> <input id='code' name='code' autocomplete='one-time-code' maxlength='19' required><button>Verify</button></form></body></html>",
    )
}
#[derive(Deserialize)]
pub(super) struct BrowserMfa {
    code: String,
}
pub(super) async fn browser_mfa(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<BrowserMfa>,
) -> Result<impl IntoResponse, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let challenge = browser::cookie_value(&headers, "identity_mfa")
        .ok_or((StatusCode::UNAUTHORIZED, "missing challenge".into()))?;
    let source = session_refresh::cookie_binding(&s, &headers, true).await?;
    let (tenant, user, return_to, factor, auth_version, step_up) =
        verify(&s, &challenge, &q.code, source.as_deref()).await?;
    let ret = return_to.ok_or(invalid("browser challenge missing redirect"))?;
    if !browser::valid_return(&ret) {
        return Err(invalid("unsafe return URL"));
    }
    let token = issue_browser_session_with_source(
        &s,
        tenant,
        user,
        &completed_assurance(&factor),
        auth_version,
        source.as_deref().filter(|_| step_up),
        &headers,
    )
    .await?;
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let mut response = Redirect::to(&ret).into_response();
    response.headers_mut().append(
        SET_COOKIE,
        format!(
            "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{secure}"
        )
        .parse()
        .map_err(|_| invalid("cookie"))?,
    );
    response.headers_mut().append(
        SET_COOKIE,
        format!("identity_mfa=; Path=/browser/mfa; HttpOnly; SameSite=Strict; Max-Age=0{secure}")
            .parse()
            .map_err(|_| invalid("cookie"))?,
    );
    Ok(response)
}
/// Step-up supersedes the browser's lower-assurance session for the same user: upstream
/// logout bindings move to the new session and the old one stops working immediately.
pub(super) async fn retire_stepped_up(
    tx: &DbTx,
    tenant: Uuid,
    user: Uuid,
    old: &[u8],
    current: &str,
) -> Result<(), ApiError> {
    let new: Vec<u8> = Sha256::digest(current.as_bytes()).to_vec();
    let owned = db::raw(
        "SELECT 1 FROM user_sessions WHERE token_hash=$1 AND tenant_id=$2 AND user_id=$3 AND expires_at>clock_timestamp() FOR UPDATE",
    )
    .bind(old)
    .bind(tenant)
    .bind(user)
    .fetch_optional(tx)
    .await
    .map_err(db_error)?
    .is_some();
    if !owned {
        return Err((
            StatusCode::UNAUTHORIZED,
            "step-up session expired or revoked".into(),
        ));
    }
    for statement in [
        "UPDATE federation_oidc_sessions SET session_hash=$2 WHERE session_hash=$1",
        "UPDATE federation_saml_sessions SET session_hash=$2 WHERE session_hash=$1",
    ] {
        db::raw(statement)
            .bind(old)
            .bind(&new)
            .execute(tx)
            .await
            .map_err(db_error)?;
    }
    db::raw("SELECT set_config('identity.bcl_initiator','step_up',true)")
        .execute(tx)
        .await
        .map_err(db_error)?;
    db::raw("DELETE FROM user_sessions WHERE token_hash=$1")
        .bind(old)
        .execute(tx)
        .await
        .map_err(db_error)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc4226_test_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(hotp(secret, 0), 755224);
        assert_eq!(hotp(secret, 1), 287082);
        assert_eq!(hotp(secret, 2), 359152);
    }
}
