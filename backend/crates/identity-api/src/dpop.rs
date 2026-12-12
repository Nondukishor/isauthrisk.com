//! RFC 9449 ES256 profile. The configured issuer fixes htu; only a trusted proxy can add the
//! backchannel URL as a second accepted htu (see `hostname`).
use crate::db;
use crate::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

fn error() -> ApiError {
    (StatusCode::BAD_REQUEST, "invalid_dpop_proof".into())
}
#[derive(Deserialize)]
struct Proof {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    ath: Option<String>,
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
