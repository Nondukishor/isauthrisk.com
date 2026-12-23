//! RFC 9449 ES256 profile with optional server-issued `DPoP-Nonce` (Section 8).
//! The configured issuer fixes htu; only a trusted proxy can add the backchannel URL as a second
//! accepted htu (see `hostname`).
use crate::db;
use crate::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};

type HmacSha256 = Hmac<Sha256>;
const NONCE_WINDOW_SECONDS: i64 = 300;

fn error() -> ApiError {
    (StatusCode::BAD_REQUEST, "invalid_dpop_proof".into())
}

fn require_nonce_from_env() -> bool {
    env::var("DPOP_REQUIRE_NONCE")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn nonce_mac(secret: &[u8; 32], realm: Uuid, window: i64) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(b"dpop-nonce:");
    mac.update(realm.as_bytes());
    mac.update(b":");
    mac.update(&window.to_be_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// Issues a stateless, realm-bound, time-windowed RFC 9449 Section 8 `DPoP-Nonce`.
pub(super) fn issue_nonce(secret: &[u8; 32], realm: Uuid, now: i64) -> String {
    let window = now.div_euclid(NONCE_WINDOW_SECONDS);
    let tag = nonce_mac(secret, realm, window);
    format!("{window}.{tag}")
}

/// Verifies a `DPoP-Nonce` against the current or immediately preceding 5-minute window
/// using constant-time HMAC comparison.
pub(super) fn verify_nonce(secret: &[u8; 32], realm: Uuid, nonce: &str, now: i64) -> bool {
    let Some((window_str, provided_tag)) = nonce.split_once('.') else {
        return false;
    };
    if provided_tag.is_empty() || provided_tag.len() > 64 {
        return false;
    }
    let Ok(window) = window_str.parse::<i64>() else {
        return false;
    };
    let current = now.div_euclid(NONCE_WINDOW_SECONDS);
    if window != current && window != current - 1 {
        return false;
    }
    let expected = nonce_mac(secret, realm, window);
    bool::from(expected.as_bytes().ct_eq(provided_tag.as_bytes()))
}

#[derive(Deserialize)]
struct Proof {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    ath: Option<String>,
    nonce: Option<String>,
}

pub(super) async fn check(
    s: &AppState,
    realm: Uuid,
    headers: &HeaderMap,
    method: &str,
    endpoint: &str,
    access: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let Some(header) = headers.get("dpop") else {
        // A realm client policy can make proof-of-possession mandatory at the token endpoint.
        if endpoint == "token"
            && crate::client_policy::load(&s.pool, realm)
                .await?
                .require_dpop
        {
            return Err(error());
        }
        return Ok(None);
    };
    if headers.get_all("dpop").iter().count() != 1 {
        return Err(error());
    }
    let token = header.to_str().map_err(|_| error())?;
    if token.len() > 4096 {
        return Err(error());
    }
    let encoded = token.split('.').next().ok_or_else(error)?;
    let h: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).map_err(|_| error())?)
        .map_err(|_| error())?;
    if h["typ"] != "dpop+jwt"
        || h["alg"] != "ES256"
        || h.get("crit").is_some()
        || h.get("jku").is_some()
        || h.get("x5u").is_some()
    {
        return Err(error());
    }
    let jwk = &h["jwk"];
    if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk.get("d").is_some() {
        return Err(error());
    }
    let x = jwk["x"].as_str().ok_or_else(error)?;
    let y = jwk["y"].as_str().ok_or_else(error)?;
    for v in [x, y] {
        if URL_SAFE_NO_PAD.decode(v).map_err(|_| error())?.len() != 32 {
            return Err(error());
        }
    }
    let key: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk.clone()).map_err(|_| error())?;
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    let p = jsonwebtoken::decode::<Proof>(
        token,
        &jsonwebtoken::DecodingKey::from_jwk(&key).map_err(|_| error())?,
        &validation,
    )
    .map_err(|_| error())?
    .claims;
    let now = chrono::Utc::now().timestamp();
    if p.jti.len() < 16
        || p.jti.len() > 128
        || !p.jti.is_ascii()
        || p.htm != method
        || ![
            s.oidc.issuer(realm),
            s.oidc.backchannel_issuer(realm, headers),
        ]
        .iter()
        .any(|base| p.htu == format!("{base}/protocol/openid-connect/{endpoint}"))
        || now.abs_diff(p.iat) > 60
    {
        return Err(error());
    }
    // RFC 9449 Section 8: validate `nonce` whenever provided, or enforce when DPOP_REQUIRE_NONCE=true.
    let require_nonce = require_nonce_from_env();
    match p.nonce.as_deref() {
        Some(n) => {
            if !verify_nonce(&s.admin_token_hash, realm, n, now) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "use_dpop_nonce:{}",
                        issue_nonce(&s.admin_token_hash, realm, now)
                    ),
                ));
            }
        }
        None if require_nonce => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "use_dpop_nonce:{}",
                    issue_nonce(&s.admin_token_hash, realm, now)
                ),
            ));
        }
        None => {}
    }
    if let Some(access) = access {
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(access.as_bytes()));
        if p.ath.as_deref() != Some(&expected) {
            return Err(error());
        }
    } else if p.ath.is_some() {
        return Err(error());
    }
    let canonical = json!({"crv":"P-256","kty":"EC","x":x,"y":y}).to_string();
    let jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    let inserted=db::raw("INSERT INTO oauth_dpop_replays(realm_id,jkt,jti_hash) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind(realm).bind(&jkt).bind(oauth::digest(&p.jti)).execute(&s.pool).await.map_err(db_error)?;
    if inserted != 1 {
        return Err(error());
    }
    Ok(Some(jkt))
}

pub(super) fn require(saved: Option<&str>, proof: Option<&str>) -> Result<(), ApiError> {
    if saved.is_some_and(|key| Some(key) != proof) {
        return Err(error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpop_nonce_accepts_current_and_previous_window_and_rejects_expired_or_tampered() {
        let secret = [0x42u8; 32];
        let realm_a = Uuid::new_v4();
        let realm_b = Uuid::new_v4();
        let t0 = 1_700_000_100i64;

        let nonce = issue_nonce(&secret, realm_a, t0);
        // Valid in same window
        assert!(verify_nonce(&secret, realm_a, &nonce, t0 + 10));
        // Valid in immediately following window
        assert!(verify_nonce(
            &secret,
            realm_a,
            &nonce,
            t0 + NONCE_WINDOW_SECONDS
        ));
        // Expired two windows later
        assert!(!verify_nonce(
            &secret,
            realm_a,
            &nonce,
            t0 + 2 * NONCE_WINDOW_SECONDS + 10
        ));
        // Cross-realm rejected
        assert!(!verify_nonce(&secret, realm_b, &nonce, t0));
        // Tampered tag rejected
        let tampered = format!("{nonce}x");
        assert!(!verify_nonce(&secret, realm_a, &tampered, t0));
        // Malformed rejected
        assert!(!verify_nonce(&secret, realm_a, "not-a-nonce", t0));
    }
}
