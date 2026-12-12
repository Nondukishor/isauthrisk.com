//! One-time MFA recovery codes for users who lose their authenticator app.
//!
//! Codes are 80 random bits (16 base32 characters, shown as four groups). Only SHA-256 hashes are
//! stored, so a database copy does not reveal usable codes. A set is generated only from a session
//! that already completed MFA, replaces any earlier set, and is shown once. Each code works once,
//! in place of an authenticator code, at the MFA challenge.
use super::*;
use crate::db::{self, DbTx};
use axum::{
    extract::Path,
    http::{HeaderValue, Method, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use rand::{RngCore, rngs::OsRng};

const CODES_PER_SET: usize = 10;
const CODE_LEN: usize = 16;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const MFA_ACR: &str = "urn:identity:loa:2";

fn new_code() -> String {
    let mut bytes = [0u8; CODE_LEN];
    OsRng.fill_bytes(&mut bytes);
    // 32 symbols divide 256 evenly, so taking the low five bits keeps every symbol equally likely.
    bytes
        .iter()
        .map(|b| ALPHABET[usize::from(b & 31)] as char)
        .collect()
}

fn display(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

/// Accept the code as shown (`ABCD-EFGH-...`), lower case, or with spaces. Anything else is not a
/// recovery code, so a six-digit authenticator code never reaches the recovery lookup.
pub(super) fn normalize(input: &str) -> Option<String> {
    let code: String = input
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == CODE_LEN && code.bytes().all(|b| ALPHABET.contains(&b))).then_some(code)
}

fn hash(code: &str) -> Vec<u8> {
    let mut digest = Sha256::new();
    digest.update(b"identity-recovery-code:");
    digest.update(code.as_bytes());
    digest.finalize().to_vec()
}

/// Spend one unused code inside the MFA challenge transaction. Returns the codes left, or `None`
/// when the code is not a valid unused code for this user.
pub(super) async fn redeem(
    tx: &DbTx,
    tenant: Uuid,
    user: Uuid,
    input: &str,
) -> Result<Option<i64>, ApiError> {
    let Some(code) = normalize(input) else {
        return Ok(None);
    };
    let used = db::raw(
        "UPDATE user_recovery_codes SET used_at=now()
         WHERE tenant_id=$1 AND user_id=$2 AND code_hash=$3 AND used_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(hash(&code))
    .execute(tx)
    .await
    .map_err(db_error)?;
    if used != 1 {
        return Ok(None);
    }
    let remaining = remaining_in(tx, tenant, user).await?;
    audit_user(
        tx,
        tenant,
        user,
        "mfa.recovery_code_used",
        user,
        serde_json::json!({"remaining": remaining}),
    )
    .await?;
    Ok(Some(remaining))
}

async fn remaining_in<C: sea_orm::ConnectionTrait>(
    executor: &C,
    tenant: Uuid,
    user: Uuid,
) -> Result<i64, ApiError> {
    db::raw(
        "SELECT count(*) FROM user_recovery_codes WHERE tenant_id=$1 AND user_id=$2 AND used_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .fetch_scalar_one(executor)
    .await
    .map_err(db_error)
}

/// Unused codes left, for the account page.
pub(super) async fn remaining(s: &AppState, tenant: Uuid, user: Uuid) -> Result<i64, ApiError> {
    remaining_in(&s.pool, tenant, user).await
}

#[derive(Serialize)]
pub(crate) struct GeneratedCodes {
    codes: Vec<String>,
}

/// `POST /realms/{realm}/account-api/recovery-codes`: replace the user's codes and show them once.
///
/// Requires an authenticator to be set up and a session that completed MFA.
pub(crate) async fn generate(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Response, ApiError> {
    let c = console::caller(&s, &headers, &method, realm).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let totp =
        db::raw("SELECT 1 FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND enabled FOR UPDATE")
            .bind(c.tenant)
            .bind(c.user)
            .fetch_optional(&tx)
            .await
            .map_err(db_error)?;
    if totp.is_none() {
        return Err((
            StatusCode::CONFLICT,
            "set up an authenticator app before creating recovery codes".into(),
        ));
    }
    let acr: Option<String> = db::raw("SELECT acr FROM user_sessions WHERE token_hash=$1")
        .bind(&c.session)
        .fetch_scalar_optional(&tx)
        .await
        .map_err(db_error)?;
    if acr.as_deref() != Some(MFA_ACR) {
        return Err((StatusCode::FORBIDDEN, "step_up_required".into()));
    }
    db::raw("DELETE FROM user_recovery_codes WHERE tenant_id=$1 AND user_id=$2")
        .bind(c.tenant)
        .bind(c.user)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let codes: Vec<String> = (0..CODES_PER_SET).map(|_| new_code()).collect();
    for code in &codes {
        db::raw("INSERT INTO user_recovery_codes(tenant_id,user_id,code_hash) VALUES($1,$2,$3)")
            .bind(c.tenant)
            .bind(c.user)
            .bind(hash(code))
            .execute(&tx)
            .await
            .map_err(db_error)?;
    }
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "mfa.recovery_codes_generated",
        c.user,
        serde_json::json!({"count": CODES_PER_SET}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    let mut response = Json(GeneratedCodes {
        codes: codes.iter().map(|code| display(code)).collect(),
    })
    .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_round_trip_through_normalize() {
        let code = new_code();
        assert_eq!(code.len(), CODE_LEN);
        let shown = display(&code);
        assert_eq!(shown.len(), 19);
        assert_eq!(normalize(&shown).as_deref(), Some(code.as_str()));
        assert_eq!(
            normalize(&shown.to_lowercase()).as_deref(),
            Some(code.as_str())
        );
        assert_eq!(
            normalize(&shown.replace('-', " ")).as_deref(),
            Some(code.as_str())
        );
        assert_ne!(code, new_code());
    }

    #[test]
    fn authenticator_codes_and_junk_are_not_recovery_codes() {
        assert_eq!(normalize("123456"), None);
        assert_eq!(normalize(""), None);
        assert_eq!(normalize("ABCD-EFGH-IJKL-MNO1"), None);
        assert_eq!(normalize("ABCD-EFGH-IJKL-MNOPQ"), None);
    }

    #[test]
    fn hashes_are_domain_separated() {
        let code = "ABCDEFGHIJKLMNOP";
        assert_ne!(hash(code), Sha256::digest(code.as_bytes()).to_vec());
    }
}
