//! Email one-time codes as a second factor.
//!
//! A user turns the factor on from the account console; the verified address at that moment is
//! where codes go. During an MFA challenge the user can ask for a 6-digit code, which is bound to
//! that challenge, expires with it (5 minutes at most), works once, and can be resent at most three
//! times, 30 seconds apart. Wrong codes count toward the challenge's existing 5-attempt lockout.
use super::*;
use crate::db::RowExt;
use axum::{
    extract::Path,
    http::{Method, StatusCode},
};
use rand::{Rng, rngs::OsRng};

/// SQL fragment: the user has the email factor turned on.
pub(super) const FACTOR_EXISTS: &str =
    "EXISTS(SELECT 1 FROM user_email_mfa e WHERE e.tenant_id=$1 AND e.user_id=$2)";
const MFA_ACR: &str = "urn:identity:loa:2";
const CODE_SECONDS: f64 = 300.0;
const RESEND_SECONDS: f64 = 30.0;
const MAX_SENDS: i32 = 3;

fn new_code() -> String {
    format!("{:06}", OsRng.gen_range(0..1_000_000u32))
}

fn code_hash(challenge_hash: &[u8], code: &str) -> Vec<u8> {
    let mut digest = Sha256::new();
    digest.update(b"identity-email-otp:");
    digest.update(challenge_hash);
    digest.update(code.as_bytes());
    digest.finalize().to_vec()
}

fn is_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

/// Spend the challenge's email code inside the MFA verification transaction.
pub(super) async fn redeem(
    tx: &crate::db::DbTx,
    challenge_hash: &[u8],
    code: &str,
) -> Result<bool, ApiError> {
    if !is_code(code) {
        return Ok(false);
    }
    let used = crate::db::raw(
        "DELETE FROM mfa_email_codes WHERE challenge_hash=$1 AND code_hash=$2 AND expires_at>now()",
    )
    .bind(challenge_hash)
    .bind(code_hash(challenge_hash, code))
    .execute(tx)
    .await
    .map_err(db_error)?;
    Ok(used == 1)
}

/// Create or replace the challenge's code and mail it. Callers have already checked the origin.
async fn send(s: &AppState, challenge: &str) -> Result<StatusCode, ApiError> {
    if challenge.len() != 96 {
        return Err((StatusCode::UNAUTHORIZED, "invalid challenge".into()));
    }
    let challenge_hash = Sha256::digest(challenge.as_bytes()).to_vec();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = crate::db::raw(
        "SELECT p.tenant_id, p.user_id, e.address,
                c.sends, (c.last_sent_at > now()-make_interval(secs=>$2)) AS too_soon
         FROM mfa_pending p
         JOIN users u ON u.tenant_id=p.tenant_id AND u.id=p.user_id AND u.enabled AND u.auth_version=p.auth_version
         JOIN user_email_mfa e ON e.tenant_id=p.tenant_id AND e.user_id=p.user_id
         LEFT JOIN mfa_email_codes c ON c.challenge_hash=p.token_hash
         WHERE p.token_hash=$1 AND p.expires_at>now() AND p.attempts<5
           -- An emailed first factor cannot also be the second one.
           AND p.first_factor<>'email'
         FOR UPDATE OF p",
    )
    .bind(&challenge_hash)
    .bind(RESEND_SECONDS)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::UNAUTHORIZED,
        "no email code is available for this sign-in".into(),
    ))?;
    let sends: Option<i32> = row.col("sends").map_err(db_error)?;
    let too_soon: Option<bool> = row.col("too_soon").map_err(db_error)?;
    if sends.is_some_and(|n| n >= MAX_SENDS) || too_soon == Some(true) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "wait before requesting another code".into(),
        ));
    }
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let user: Uuid = row.col("user_id").map_err(db_error)?;
    let address: String = row.col("address").map_err(db_error)?;
    crate::email::require_tenant_delivery(s, tenant).await?;
    let code = new_code();
    crate::db::raw(
        "INSERT INTO mfa_email_codes(challenge_hash, code_hash, expires_at)
         SELECT $1, $2, LEAST(now()+make_interval(secs=>$3), p.expires_at) FROM mfa_pending p WHERE p.token_hash=$1
         ON CONFLICT (challenge_hash) DO UPDATE
           SET code_hash=EXCLUDED.code_hash, expires_at=EXCLUDED.expires_at,
               sends=mfa_email_codes.sends+1, last_sent_at=now()",
    )
    .bind(&challenge_hash)
    .bind(code_hash(&challenge_hash, &code))
    .bind(CODE_SECONDS)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        tenant,
        user,
        "mfa.email_code_sent",
        user,
        serde_json::json!({"send": sends.unwrap_or(0) + 1}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    recovery::deliver_code(s, tenant, &address, &code).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct SendForChallenge {
    challenge: String,
}

/// `POST /v1/mfa/email/send` for API sign-in (challenge from `/v1/login`).
pub(super) async fn api_send(
    State(s): State<Shared>,
    Json(q): Json<SendForChallenge>,
) -> Result<StatusCode, ApiError> {
    send(&s, &q.challenge).await
}

/// `POST /browser/mfa/email` for the browser MFA page (challenge from the `identity_mfa` cookie).
pub(super) async fn browser_send(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let challenge = browser::cookie_value(&headers, "identity_mfa")
        .ok_or((StatusCode::UNAUTHORIZED, "missing challenge".into()))?;
    send(&s, &challenge).await
}

async fn session_acr(tx: &crate::db::DbTx, session: &[u8]) -> Result<Option<String>, ApiError> {
    crate::db::raw("SELECT acr FROM user_sessions WHERE token_hash=$1")
        .bind(session)
        .fetch_scalar_optional(tx)
        .await
        .map_err(db_error)
}

/// `POST /realms/{realm}/account-api/email-mfa`: send sign-in codes to the verified address.
///
/// A user who already has a second factor must be in an MFA-completed session to add this one.
pub(crate) async fn enable(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let c = console::caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = crate::db::raw(&format!(
        "SELECT u.email, u.email_verified,
                EXISTS(SELECT 1 FROM user_totp t WHERE t.tenant_id=$1 AND t.user_id=$2 AND t.enabled) AS totp,
                {FACTOR_EXISTS} AS email_factor
         FROM users u WHERE u.tenant_id=$1 AND u.id=$2 FOR UPDATE OF u"
    ))
    .bind(c.tenant)
    .bind(c.user)
    .fetch_one(&tx)
    .await
    .map_err(db_error)?;
    if row.col::<bool>("email_factor").map_err(db_error)? {
        return Err((StatusCode::CONFLICT, "email codes are already on".into()));
    }
    let email: Option<String> = row.col("email").map_err(db_error)?;
    let verified: bool = row.col("email_verified").map_err(db_error)?;
    let Some(address) = email.filter(|_| verified) else {
        return Err((
            StatusCode::CONFLICT,
            "verify your email address before turning on email codes".into(),
        ));
    };
    if row.col::<bool>("totp").map_err(db_error)?
        && session_acr(&tx, &c.session).await?.as_deref() != Some(MFA_ACR)
    {
        return Err((StatusCode::FORBIDDEN, "step_up_required".into()));
    }
    crate::db::raw("INSERT INTO user_email_mfa(tenant_id,user_id,address) VALUES($1,$2,$3)")
        .bind(c.tenant)
        .bind(c.user)
        .bind(&address)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "mfa.email_enabled",
        c.user,
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /realms/{realm}/account-api/email-mfa`: requires an MFA-completed session.
pub(crate) async fn disable(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let c = console::caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    if session_acr(&tx, &c.session).await?.as_deref() != Some(MFA_ACR) {
        return Err((StatusCode::FORBIDDEN, "step_up_required".into()));
    }
    let removed = crate::db::raw("DELETE FROM user_email_mfa WHERE tenant_id=$1 AND user_id=$2")
        .bind(c.tenant)
        .bind(c.user)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    if removed != 1 {
        return Err((StatusCode::NOT_FOUND, "email codes are not on".into()));
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "mfa.email_disabled",
        c.user,
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Whether the email factor is on, for the account page.
pub(super) async fn enabled(s: &AppState, tenant: Uuid, user: Uuid) -> Result<bool, ApiError> {
    crate::db::raw(&format!("SELECT {FACTOR_EXISTS}"))
        .bind(tenant)
        .bind(user)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_six_digits_and_bound_to_their_challenge() {
        let code = new_code();
        assert!(is_code(&code));
        assert_ne!(
            code_hash(b"challenge-a", &code),
            code_hash(b"challenge-b", &code)
        );
        assert!(!is_code("12345"));
        assert!(!is_code("12345a"));
        assert!(!is_code("ABCD-EFGH-IJKL-MNOP"));
    }
}
