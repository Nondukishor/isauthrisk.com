//! Session-only transient brokered users (`KC-TRANSIENT-USERS`).
//!
//! When an OIDC or SAML identity provider sets `configuration.transient_users = true`,
//! upstream authentication issues a short-lived session carrying an ephemeral UUID
//! (`transient_subject`) and sanitized profile attributes (`transient_claims`) directly
//! on `user_sessions`. No `users` row, `external_identity_links` row, or durable consent
//! row is created, upstream email addresses are never marked verified or matched to local
//! accounts, and ending the session removes all transient codes, tokens, consents, and
//! broker session bindings.
use crate::db::{self, DbPool, RowExt};
use crate::*;
use rand::{RngCore, rngs::OsRng};
use serde_json::{Value, json};

pub(crate) struct TransientLogin<'a> {
    pub tenant: Uuid,
    pub realm: Uuid,
    pub provider_id: Uuid,
    pub provider_alias: &'a str,
    pub protocol: &'static str,
    pub username: Option<&'a str>,
    pub email: Option<&'a str>,
    pub first_name: Option<&'a str>,
    pub last_name: Option<&'a str>,
}

fn clean_username(raw: Option<&str>, fallback_id: Uuid) -> String {
    if let Some(u) = raw
        .map(str::trim)
        .filter(|u| !u.is_empty() && u.chars().count() <= 160 && !u.chars().any(char::is_control))
    {
        return u.to_owned();
    }
    let short = fallback_id.simple().to_string();
    format!("transient-{}", &short[..12])
}

pub(crate) fn build_transient_claims(subject: Uuid, input: &TransientLogin<'_>) -> Value {
    let username = clean_username(input.username, subject);
    let email = input
        .email
        .map(str::trim)
        .filter(|e| !e.is_empty() && flows::valid_email(e))
        .map(str::to_owned);
    let first_name = flows::clean_name(input.first_name).ok().flatten();
    let last_name = flows::clean_name(input.last_name).ok().flatten();
    json!({
        "provider_id": input.provider_id,
        "provider_alias": input.provider_alias,
        "protocol": input.protocol,
        "username": username,
        "email": email,
        "email_verified": false,
        "first_name": first_name,
        "last_name": last_name,
    })
}

pub(crate) async fn issue_broker_session(
    s: &AppState,
    input: TransientLogin<'_>,
) -> Result<(Uuid, String), ApiError> {
    let transient_subject = Uuid::new_v4();
    let mut bytes = [0u8; 48];
    OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    let token_hash = Sha256::digest(token.as_bytes()).to_vec();
    let claims = build_transient_claims(transient_subject, &input);
    let lifetime = security_policy::session_lifetime_seconds(&s.pool, input.tenant).await? as f64;
    let amr = json!(["federated", "transient"]);
    let acr = "urn:identity:loa:1";

    let tx = s.pool.begin().await.map_err(db_error)?;
    // Transient sessions are bounded to a single session lifetime (no multi-day rolling window).
    db::raw(
        "INSERT INTO user_sessions(
           tenant_id, realm_id, user_id, transient_subject, transient_claims,
           token_hash, expires_at, refresh_expires_at, amr, acr
         )
         VALUES (
           $1, $2, NULL, $3, $4,
           $5, now() + make_interval(secs => $6), now() + make_interval(secs => $6), $7, $8
         )",
    )
    .bind(input.tenant)
    .bind(input.realm)
    .bind(transient_subject)
    .bind(&claims)
    .bind(&token_hash)
    .bind(lifetime)
    .bind(&amr)
    .bind(acr)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(input.tenant),
        actor_kind: Set("user".into()),
        actor_id: Set(Some(transient_subject)),
        action: Set("broker.transient_login".into()),
        resource_id: Set(Some(input.provider_id)),
        details: Set(json!({
            "realm_id": input.realm,
            "provider_id": input.provider_id,
            "provider_alias": input.provider_alias,
            "protocol": input.protocol,
            "acr": acr,
        })),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;

    tx.commit().await.map_err(db_error)?;
    telemetry::record_session_event("created");
    Ok((transient_subject, token))
}

pub(crate) async fn session_claims(
    pool: &DbPool,
    session_hash: &[u8],
) -> Result<Option<(Uuid, Value)>, ApiError> {
    let row = db::raw(
        "SELECT transient_subject, transient_claims FROM user_sessions
         WHERE token_hash = $1 AND transient_subject IS NOT NULL AND expires_at > now()",
    )
    .bind(session_hash)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some((
        row.col("transient_subject").map_err(db_error)?,
        row.col("transient_claims").map_err(db_error)?,
    )))
}

pub(crate) async fn reject_transient(pool: &DbPool, session_hash: &[u8]) -> Result<(), ApiError> {
    let is_transient = user_sessions::Entity::find()
        .filter(user_sessions::COLUMN.token_hash.eq(session_hash.to_vec()))
        .filter(user_sessions::COLUMN.transient_subject.is_not_null())
        .one(pool)
        .await
        .map_err(db_error)?
        .is_some();
    if is_transient {
        return Err((
            StatusCode::FORBIDDEN,
            "transient broker sessions have no stored account".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_claims_sanitize_inputs_and_never_mark_email_verified() {
        let sub = Uuid::new_v4();
        let claims = build_transient_claims(
            sub,
            &TransientLogin {
                tenant: Uuid::nil(),
                realm: Uuid::nil(),
                provider_id: Uuid::nil(),
                provider_alias: "corp-oidc",
                protocol: "oidc",
                username: Some("  alice.partner  "),
                email: Some("alice@partner.example"),
                first_name: Some("Alice"),
                last_name: Some("Partner"),
            },
        );
        assert_eq!(claims["username"], "alice.partner");
        assert_eq!(claims["email"], "alice@partner.example");
        assert_eq!(claims["email_verified"], false);
        assert_eq!(claims["first_name"], "Alice");
        assert_eq!(claims["last_name"], "Partner");

        // Control chars / invalid emails fall back safely without panicking or trusting bad data.
        let fallback = build_transient_claims(
            sub,
            &TransientLogin {
                tenant: Uuid::nil(),
                realm: Uuid::nil(),
                provider_id: Uuid::nil(),
                provider_alias: "corp-saml",
                protocol: "saml",
                username: Some("bad\nuser"),
                email: Some("not-an-email"),
                first_name: Some("bad\x00name"),
                last_name: None,
            },
        );
        assert!(
            fallback["username"]
                .as_str()
                .unwrap()
                .starts_with("transient-")
        );
        assert!(fallback["email"].is_null());
        assert_eq!(fallback["email_verified"], false);
        assert!(fallback["first_name"].is_null());
    }
}
