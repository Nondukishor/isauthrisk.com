//! RFC 7523 / OpenID Connect Core 1.0 section 9 client assertions.
//!
//! - `private_key_jwt`: the client registers a public JWK set, inline or as an HTTPS
//!   `jwks_uri`. A `jwks_uri` is fetched only through [`federation_net`] (HTTPS, public
//!   addresses, no redirects, bounded body), cached, and refetched at most every
//!   `JWKS_REFRESH_SECONDS`, or after `JWKS_RETRY_SECONDS` when an assertion's key is unknown.
//! - `client_secret_jwt`: an HS256 assertion keyed by the client secret, which the server
//!   then has to keep encrypted (AES-256-GCM, bound to the client) next to its hash.
use super::*;
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet},
};
use serde::Deserialize;
use serde_json::Value;

pub(super) const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub(super) const SIGNING_ALGS: [&str; 4] = ["RS256", "PS256", "ES256", "HS256"];
pub(super) const JWKS_REFRESH_SECONDS: i64 = 300;
pub(super) const JWKS_RETRY_SECONDS: i64 = 30;
/// A cached remote key set older than this is not used when the client's URL cannot be reached.
pub(super) const JWKS_STALE_SECONDS: i64 = 86_400;
/// Assertions may not be valid for longer than this, which also bounds the replay store.
const MAX_LIFETIME_SECONDS: i64 = 300;
/// Kubernetes `TokenRequest` enforces a 600 s (10-minute) minimum duration; bound projected
/// service-account tokens to 900 s (15 minutes) so standard `10m` tokens succeed while
/// long-lived tokens are rejected.
const MAX_K8S_LIFETIME_SECONDS: i64 = 900;
const LEEWAY_SECONDS: u64 = 30;
const MAX_ASSERTION_BYTES: usize = 8192;
const MIN_RSA_BITS: usize = 2048;

fn invalid_client() -> ApiError {
    (StatusCode::UNAUTHORIZED, "invalid_client".into())
}

/// Checks a client-registered JWK set: 1-10 public RSA (>= 2048 bits) or P-256 keys, unique kids.
pub(super) fn validate_jwks(jwks: &Value) -> Result<(), ApiError> {
    let bad = |m: &str| -> ApiError { (StatusCode::BAD_REQUEST, format!("invalid jwks: {m}")) };
    if serde_json::to_vec(jwks)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
        > 32768
    {
        return Err(bad("too large"));
    }
    let raw = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("keys array required"))?;
    if raw.is_empty() || raw.len() > 10 {
        return Err(bad("1 to 10 keys required"));
    }
    let mut kids = std::collections::HashSet::new();
    for key in raw {
        let object = key
            .as_object()
            .ok_or_else(|| bad("key must be an object"))?;
        // Private or symmetric material must never be registered.
        for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
            if object.contains_key(private) {
                return Err(bad("private or symmetric key material is not accepted"));
            }
        }
        if object.get("use").is_some_and(|u| u.as_str() != Some("sig")) {
            return Err(bad("key use must be sig"));
        }
        let jwk: Jwk = serde_json::from_value(key.clone()).map_err(|_| bad("unparseable key"))?;
        match &jwk.algorithm {
            AlgorithmParameters::RSA(rsa) => {
                use base64::Engine;
                let n = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(&rsa.n)
                    .map_err(|_| bad("invalid RSA modulus"))?;
                let bits = n.iter().skip_while(|b| **b == 0).count() * 8;
                if bits < MIN_RSA_BITS {
                    return Err(bad("RSA keys must be at least 2048 bits"));
                }
            }
            AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256 => {}
            _ => return Err(bad("only RSA and EC P-256 keys are accepted")),
        }
        if let Some(alg) = object.get("alg")
            && !alg
                .as_str()
                .is_some_and(|a| ["RS256", "PS256", "ES256"].contains(&a))
        {
            return Err(bad("key alg must be RS256, PS256 or ES256"));
        }
        DecodingKey::from_jwk(&jwk).map_err(|_| bad("unusable key"))?;
        if let Some(kid) = &jwk.common.key_id
            && (kid.is_empty() || kid.len() > 128 || !kids.insert(kid.clone()))
        {
            return Err(bad("kid must be 1-128 characters and unique"));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    exp: i64,
    #[serde(default)]
    iat: Option<i64>,
    jti: String,
}

#[derive(Deserialize)]
struct SpiffeClaims {
    sub: String,
    exp: i64,
    #[serde(default)]
    iat: Option<i64>,
    #[serde(default)]
    jti: Option<String>,
}

#[derive(Deserialize)]
struct KubernetesClaims {
    sub: String,
    exp: i64,
    iat: i64,
    jti: String,
    #[serde(rename = "kubernetes.io", default)]
    kubernetes_io: Option<Value>,
}

fn jwk_has_private_material(raw: &Value) -> bool {
    raw.get("keys")
        .and_then(Value::as_array)
        .is_none_or(|keys| {
            keys.iter().any(|key| {
                key.as_object().is_none_or(|obj| {
                    ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
                        .iter()
                        .any(|f| obj.contains_key(*f))
                })
            })
        })
}

fn jwk_signing_strength_ok(jwk: &Jwk) -> bool {
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|u| !matches!(u, jsonwebtoken::jwk::PublicKeyUse::Signature))
    {
        return false;
    }
    match &jwk.algorithm {
        AlgorithmParameters::RSA(rsa) => {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&rsa.n)
                .map(|n| n.iter().skip_while(|b| **b == 0).count() * 8 >= MIN_RSA_BITS)
                .unwrap_or(false)
        }
        AlgorithmParameters::EllipticCurve(ec) => ec.curve == EllipticCurve::P256,
        _ => false,
    }
}

fn key_matches(jwk: &Jwk, alg: Algorithm) -> bool {
    if !jwk_signing_strength_ok(jwk) {
        return false;
    }
    let family = match (&jwk.algorithm, alg) {
        (AlgorithmParameters::RSA(_), Algorithm::RS256 | Algorithm::PS256) => true,
        (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES256) => {
            ec.curve == EllipticCurve::P256
        }
        _ => false,
    };
    let declared = jwk
        .common
        .key_algorithm
        .map(|k| format!("{k:?}") == format!("{alg:?}"))
        .unwrap_or(true);
    family && declared
}

/// Associated data binding an encrypted `client_secret_jwt` secret to its client.
pub(super) fn secret_aad(client_pk: Uuid) -> String {
    format!("identity-client-secret-jwt:v1:{client_pk}")
}

/// What verifies an assertion: the client's public keys, or its shared secret (HS256 only).
#[derive(Clone, Copy)]
pub(super) enum Keys<'a> {
    Jwks(&'a Value),
    Secret(&'a [u8]),
}

/// Selects a single asymmetric public verification key (`RS256`, `PS256`, `ES256`) from `jwks`,
/// rejecting any key set carrying private or symmetric key material or ambiguous `kid` matches.
pub(super) fn select_asymmetric_key(
    jwks: &Value,
    alg: Algorithm,
    kid: Option<&str>,
) -> Result<DecodingKey, ApiError> {
    if !matches!(alg, Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256)
        || jwk_has_private_material(jwks)
    {
        return Err(invalid_client());
    }
    let set: JwkSet = serde_json::from_value(jwks.clone()).map_err(|_| invalid_client())?;
    let mut candidates = set
        .keys
        .iter()
        .filter(|k| key_matches(k, alg))
        .filter(|k| kid.is_none_or(|id| k.common.key_id.as_deref() == Some(id)));
    // Without a kid the choice must be unambiguous.
    let jwk = candidates.next().ok_or_else(invalid_client)?;
    if kid.is_none() && candidates.next().is_some() {
        return Err(invalid_client());
    }
    DecodingKey::from_jwk(jwk).map_err(|_| invalid_client())
}

/// Verifies the signature and claims of a client assertion against an expected `iss` and `sub`.
fn verify_signed_for(
    keys: Keys<'_>,
    expected_issuer: &str,
    expected_subject: &str,
    audiences: &[String],
    require_iat: bool,
    assertion: &str,
    now: i64,
) -> Result<(String, i64), ApiError> {
    if assertion.len() > MAX_ASSERTION_BYTES {
        return Err(invalid_client());
    }
    let header = decode_header(assertion).map_err(|_| invalid_client())?;
    let key = match keys {
        // A shared secret never verifies an asymmetric algorithm, and a key set never HS256.
        Keys::Secret(secret) if header.alg == Algorithm::HS256 => DecodingKey::from_secret(secret),
        Keys::Jwks(jwks) => select_asymmetric_key(jwks, header.alg, header.kid.as_deref())?,
        _ => return Err(invalid_client()),
    };
    let mut validation = Validation::new(header.alg);
    validation.leeway = LEEWAY_SECONDS;
    validation.validate_nbf = true;
    validation.set_issuer(&[expected_issuer]);
    validation.set_audience(audiences);
    if require_iat {
        validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);
    } else {
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
    }
    let claims = decode::<Claims>(assertion, &key, &validation)
        .map_err(|_| invalid_client())?
        .claims;
    if claims.sub != expected_subject
        || claims.jti.is_empty()
        || claims.jti.len() > 256
        || claims.exp > now + MAX_LIFETIME_SECONDS
        || (require_iat
            && claims
                .iat
                .is_none_or(|iat| iat > now + LEEWAY_SECONDS as i64))
    {
        return Err(invalid_client());
    }
    Ok((claims.jti, claims.exp))
}

/// Verifies the signature and claims of a self-issued client assertion (`iss == sub == client_id`).
fn verify_signed(
    keys: Keys<'_>,
    client_id: &str,
    audiences: &[String],
    assertion: &str,
    now: i64,
) -> Result<(String, i64), ApiError> {
    verify_signed_for(keys, client_id, client_id, audiences, false, assertion, now)
}

/// Verifies a SPIFFE JWT-SVID (`KC-SPIFFE`) against a SPIFFE trust bundle. Per the SPIFFE
/// JWT-SVID specification, `sub`, `aud`, and `exp` are mandatory while `iss` and `jti` are
/// optional; JWT-SVID signing keys carry `use: "jwt-svid"` (or `"sig"` / omitted), while
/// `x509-svid` and `enc` keys in the bundle are skipped.
pub(super) fn verify_spiffe_svid(
    bundle: &Value,
    expected_spiffe_id: &str,
    audiences: &[String],
    assertion: &str,
    now: i64,
) -> Result<(Option<String>, i64), ApiError> {
    if assertion.len() > MAX_ASSERTION_BYTES || jwk_has_private_material(bundle) {
        return Err(invalid_client());
    }
    let header = decode_header(assertion).map_err(|_| invalid_client())?;
    if !matches!(
        header.alg,
        Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256
    ) {
        return Err(invalid_client());
    }
    // Pre-filter out non-JWT keys (e.g. SPIRE's x509-svid CA entries) before JwkSet parsing.
    let raw_keys = bundle
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(invalid_client)?;
    let mut parsed_keys = Vec::new();
    for raw_key in raw_keys {
        if matches!(
            raw_key.get("use").and_then(Value::as_str),
            Some("x509-svid" | "enc")
        ) {
            continue;
        }
        let jwk: Jwk = serde_json::from_value(raw_key.clone()).map_err(|_| invalid_client())?;
        if !spiffe::is_jwt_svid_key_use(jwk.common.public_key_use.as_ref()) {
            continue;
        }
        let strength_ok = match &jwk.algorithm {
            AlgorithmParameters::RSA(rsa) => {
                use base64::Engine;
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(&rsa.n)
                    .map(|n| n.iter().skip_while(|b| **b == 0).count() * 8 >= MIN_RSA_BITS)
                    .unwrap_or(false)
            }
            AlgorithmParameters::EllipticCurve(ec) => ec.curve == EllipticCurve::P256,
            _ => false,
        };
        let family_ok = match (&jwk.algorithm, header.alg) {
            (AlgorithmParameters::RSA(_), Algorithm::RS256 | Algorithm::PS256) => true,
            (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES256) => {
                ec.curve == EllipticCurve::P256
            }
            _ => false,
        };
        let declared_ok = jwk
            .common
            .key_algorithm
            .map(|k| format!("{k:?}") == format!("{:?}", header.alg))
            .unwrap_or(true);
        if strength_ok
            && family_ok
            && declared_ok
            && header
                .kid
                .as_deref()
                .is_none_or(|kid| jwk.common.key_id.as_deref() == Some(kid))
        {
            parsed_keys.push(jwk);
        }
    }
    if parsed_keys.is_empty() || (header.kid.is_none() && parsed_keys.len() > 1) {
        return Err(invalid_client());
    }
    let key = DecodingKey::from_jwk(&parsed_keys[0]).map_err(|_| invalid_client())?;
    let mut validation = Validation::new(header.alg);
    validation.leeway = LEEWAY_SECONDS;
    validation.validate_nbf = true;
    validation.set_audience(audiences);
    validation.set_required_spec_claims(&["exp", "sub", "aud"]);
    let claims = decode::<SpiffeClaims>(assertion, &key, &validation)
        .map_err(|_| invalid_client())?
        .claims;
    if claims.sub != expected_spiffe_id
        || claims.exp > now + MAX_LIFETIME_SECONDS
        || claims
            .iat
            .is_some_and(|iat| iat > now + LEEWAY_SECONDS as i64)
        || claims
            .jti
            .as_ref()
            .is_some_and(|jti| jti.is_empty() || jti.len() > 256)
    {
        return Err(invalid_client());
    }
    Ok((claims.jti, claims.exp))
}

/// Verifies a projected Kubernetes service-account JWT (`KC-KUBERNETES-SERVICE-ACCOUNTS`)
/// against a registered cluster's JWKS and `issuer`, binding `sub` to
/// `system:serviceaccount:<namespace>:<service_account>` and enforcing the structured
/// `"kubernetes.io"` `namespace` and `serviceaccount.name` claims when present.
pub(super) fn verify_kubernetes_jwt(
    jwks: &Value,
    expected_issuer: &str,
    expected_namespace: &str,
    expected_sa: &str,
    audiences: &[String],
    assertion: &str,
    now: i64,
) -> Result<(String, i64), ApiError> {
    if assertion.len() > MAX_ASSERTION_BYTES || jwk_has_private_material(jwks) {
        return Err(invalid_client());
    }
    let header = decode_header(assertion).map_err(|_| invalid_client())?;
    if !matches!(
        header.alg,
        Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256
    ) {
        return Err(invalid_client());
    }
    let set: JwkSet = serde_json::from_value(jwks.clone()).map_err(|_| invalid_client())?;
    let mut candidates = set
        .keys
        .iter()
        .filter(|k| key_matches(k, header.alg))
        .filter(|k| {
            header
                .kid
                .as_deref()
                .is_none_or(|kid| k.common.key_id.as_deref() == Some(kid))
        });
    let jwk = candidates.next().ok_or_else(invalid_client)?;
    if header.kid.is_none() && candidates.next().is_some() {
        return Err(invalid_client());
    }
    let key = DecodingKey::from_jwk(jwk).map_err(|_| invalid_client())?;
    let mut validation = Validation::new(header.alg);
    validation.leeway = LEEWAY_SECONDS;
    validation.validate_nbf = true;
    validation.set_issuer(&[expected_issuer]);
    validation.set_audience(audiences);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);
    let claims = decode::<KubernetesClaims>(assertion, &key, &validation)
        .map_err(|_| invalid_client())?
        .claims;
    let expected_sub = kubernetes::expected_subject(expected_namespace, expected_sa);
    if claims.sub != expected_sub
        || claims.jti.is_empty()
        || claims.jti.len() > 256
        || claims.exp > now + MAX_K8S_LIFETIME_SECONDS
        || claims.iat > now + LEEWAY_SECONDS as i64
    {
        return Err(invalid_client());
    }
    if let Some(k8s) = &claims.kubernetes_io {
        let obj = k8s.as_object().ok_or_else(invalid_client)?;
        if obj.get("namespace").and_then(Value::as_str) != Some(expected_namespace) {
            return Err(invalid_client());
        }
        let sa_name = obj
            .get("serviceaccount")
            .and_then(Value::as_object)
            .and_then(|sa| sa.get("name"))
            .and_then(Value::as_str);
        if sa_name != Some(expected_sa) {
            return Err(invalid_client());
        }
    }
    Ok((claims.jti, claims.exp))
}

/// Fetches and validates a client's remote JWK set through the guarded outbound client.
pub(super) async fn fetch_jwks(uri: &str) -> Result<Value, ApiError> {
    let url = federation_net::remote_url(uri)
        .map_err(|_| invalid("jwks_uri must be a public HTTPS URL"))?;
    let response = federation_net::client()?
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "jwks_uri unreachable".into()))?;
    let jwks: Value = federation_net::bounded_json(response, "jwks").await?;
    validate_jwks(&jwks)?;
    Ok(jwks)
}

pub(super) async fn refresh_remote(s: &AppState, client_pk: Uuid, uri: &str) -> Option<Value> {
    let jwks = fetch_jwks(uri).await.ok()?;
    sqlx::query(
        "UPDATE oauth_clients SET jwks=$2, jwks_fetched_at=now() WHERE id=$1 AND jwks_uri=$3",
    )
    .bind(client_pk)
    .bind(&jwks)
    .bind(uri)
    .execute(&s.pool)
    .await
    .ok()?;
    Some(jwks)
}

/// The key material of a client that authenticates with assertions.
pub(super) struct ClientKeys {
    pub jwks: Option<Value>,
    pub jwks_uri: Option<String>,
    /// Seconds since the remote key set was fetched.
    pub jwks_age: Option<i64>,
    pub secret: Option<Vec<u8>>,
    /// `(provider_id, expected_subject)` for `federated_jwt` (`KC-CLIENT-AUTH-FEDERATED`).
    pub federated: Option<(Uuid, String)>,
    /// `(trust_domain_id, expected_spiffe_id)` for `spiffe_jwt` (`KC-SPIFFE`).
    pub spiffe: Option<(Uuid, String)>,
    /// `(cluster_id, namespace, service_account)` for `kubernetes_jwt` (`KC-KUBERNETES-SERVICE-ACCOUNTS`).
    pub kubernetes: Option<(Uuid, String, String)>,
}

/// Authenticates `client_pk` with an assertion and consumes its `jti` once (when present).
/// Returns the method used: `private_key_jwt`, `client_secret_jwt`, `federated_jwt`,
/// `spiffe_jwt`, or `kubernetes_jwt`.
pub(super) async fn verify(
    s: &AppState,
    realm: Uuid,
    client_pk: Uuid,
    client_id: &str,
    keys: ClientKeys,
    assertion: &str,
    headers: &HeaderMap,
) -> Result<&'static str, ApiError> {
    let issuer = s.oidc.issuer(realm);
    let back = s.oidc.backchannel_issuer(realm, headers);
    // The issuer stays the frontend URL; the token endpoint may also be the backchannel one.
    let audiences = [
        issuer.clone(),
        format!("{issuer}/protocol/openid-connect/token"),
        format!("{back}/protocol/openid-connect/token"),
    ];
    let now = sqlx::types::chrono::Utc::now().timestamp();
    if let Some((td_id, expected_spiffe_id)) = &keys.spiffe {
        let loaded = spiffe::load_bundle_for_auth(s, realm, *td_id).await?;
        let (maybe_jti, exp) = match verify_spiffe_svid(
            &loaded.bundle,
            expected_spiffe_id,
            &audiences,
            assertion,
            now,
        ) {
            Err(_) => match spiffe::retry_bundle_refresh(s, *td_id, &loaded).await {
                Some(fresh) => {
                    verify_spiffe_svid(&fresh, expected_spiffe_id, &audiences, assertion, now)?
                }
                None => return Err(invalid_client()),
            },
            Ok(ok) => ok,
        };
        if let Some(jti) = maybe_jti {
            let inserted = sqlx::query(
                "INSERT INTO oauth_client_assertion_replays(client_pk,jti_hash,expires_at)
                 VALUES($1,$2,to_timestamp($3) + make_interval(secs=>$4)) ON CONFLICT DO NOTHING",
            )
            .bind(client_pk)
            .bind(oauth::digest(&jti))
            .bind(exp as f64)
            .bind(LEEWAY_SECONDS as f64)
            .execute(&s.pool)
            .await
            .map_err(db_error)?
            .rows_affected();
            if inserted != 1 {
                telemetry::record_oauth_error("client_auth", "assertion_replay");
                return Err(invalid_client());
            }
        }
        return Ok("spiffe_jwt");
    }
    let (method, (jti, exp)) = if let Some((cluster_id, ns, sa)) = &keys.kubernetes {
        let loaded = kubernetes::load_cluster_for_auth(s, realm, *cluster_id).await?;
        let verified = match verify_kubernetes_jwt(
            &loaded.jwks,
            &loaded.issuer,
            ns,
            sa,
            &audiences,
            assertion,
            now,
        ) {
            Err(_) => match kubernetes::retry_cluster_refresh(s, *cluster_id, &loaded).await {
                Some(fresh) => verify_kubernetes_jwt(
                    &fresh,
                    &loaded.issuer,
                    ns,
                    sa,
                    &audiences,
                    assertion,
                    now,
                )?,
                None => return Err(invalid_client()),
            },
            Ok(ok) => ok,
        };
        ("kubernetes_jwt", verified)
    } else if let Some((provider_id, expected_subject)) = &keys.federated {
        let (idp_issuer, jwks) =
            federation_oidc::provider_issuer_and_jwks(s, realm, *provider_id).await?;
        (
            "federated_jwt",
            verify_signed_for(
                Keys::Jwks(&jwks),
                &idp_issuer,
                expected_subject,
                &audiences,
                true,
                assertion,
                now,
            )?,
        )
    } else if let Some(secret) = &keys.secret {
        (
            "client_secret_jwt",
            verify_signed(Keys::Secret(secret), client_id, &audiences, assertion, now)?,
        )
    } else {
        let mut jwks = keys.jwks.ok_or_else(invalid_client)?;
        let mut age = keys.jwks_age.unwrap_or(0);
        if let Some(uri) = &keys.jwks_uri
            && age >= JWKS_REFRESH_SECONDS
            && let Some(fresh) = refresh_remote(s, client_pk, uri).await
        {
            (jwks, age) = (fresh, 0);
        }
        if keys.jwks_uri.is_some() && age >= JWKS_STALE_SECONDS {
            return Err(invalid_client());
        }
        let result = match verify_signed(Keys::Jwks(&jwks), client_id, &audiences, assertion, now) {
            // The client may have rotated keys since the cache was filled.
            Err(_) if age >= JWKS_RETRY_SECONDS => match &keys.jwks_uri {
                Some(uri) => match refresh_remote(s, client_pk, uri).await {
                    Some(fresh) => {
                        verify_signed(Keys::Jwks(&fresh), client_id, &audiences, assertion, now)
                    }
                    None => Err(invalid_client()),
                },
                None => Err(invalid_client()),
            },
            other => other,
        };
        ("private_key_jwt", result?)
    };
    let inserted = sqlx::query(
        "INSERT INTO oauth_client_assertion_replays(client_pk,jti_hash,expires_at)
         VALUES($1,$2,to_timestamp($3) + make_interval(secs=>$4)) ON CONFLICT DO NOTHING",
    )
    .bind(client_pk)
    .bind(oauth::digest(&jti))
    .bind(exp as f64)
    .bind(LEEWAY_SECONDS as f64)
    .execute(&s.pool)
    .await
    .map_err(db_error)?
    .rows_affected();
    if inserted != 1 {
        telemetry::record_oauth_error("client_auth", "assertion_replay");
        return Err(invalid_client());
    }
    Ok(method)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use openssl::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey},
        nid::Nid,
    };

    /// A fresh P-256 key per run: (private PKCS#8 PEM, public JWK set).
    fn key() -> (Vec<u8>, Value) {
        use base64::Engine;
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let (mut x, mut y) = (
            openssl::bn::BigNum::new().unwrap(),
            openssl::bn::BigNum::new().unwrap(),
        );
        ec.public_key()
            .affine_coordinates(&group, &mut x, &mut y, &mut BigNumContext::new().unwrap())
            .unwrap();
        let enc = |n: &openssl::bn::BigNum| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(n.to_vec_padded(32).unwrap())
        };
        let pem = openssl::pkey::PKey::from_ec_key(ec)
            .unwrap()
            .private_key_to_pem_pkcs8()
            .unwrap();
        let jwks = serde_json::json!({"keys":[{"kty":"EC","crv":"P-256","x":enc(&x),"y":enc(&y),"kid":"k1","use":"sig","alg":"ES256"}]});
        (pem, jwks)
    }
    fn sign(pem: &[u8], claims: &Value, kid: Option<&str>) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = kid.map(str::to_string);
        encode(&header, claims, &EncodingKey::from_ec_pem(pem).unwrap()).unwrap()
    }

    #[test]
    fn accepts_valid_assertion_and_rejects_tampering() {
        let (pem, jwks) = key();
        validate_jwks(&jwks).unwrap();
        let auds = vec!["https://id.example/realms/r".to_string()];
        let now = sqlx::types::chrono::Utc::now().timestamp();
        let live =
            serde_json::json!({"iss":"app","sub":"app","aud":auds[0],"exp":now+60,"jti":"j1"});
        let token = sign(&pem, &live, Some("k1"));
        assert_eq!(
            verify_signed(Keys::Jwks(&jwks), "app", &auds, &token, now)
                .unwrap()
                .0,
            "j1"
        );
        assert!(
            verify_signed(
                Keys::Jwks(&jwks),
                "app",
                &auds,
                &sign(&pem, &live, None),
                now
            )
            .is_ok()
        );
        // Wrong client, audience, kid, lifetime, sub, expiry, signature and algorithm all fail.
        assert!(verify_signed(Keys::Jwks(&jwks), "other", &auds, &token, now).is_err());
        assert!(
            verify_signed(
                Keys::Jwks(&jwks),
                "app",
                &["https://evil".into()],
                &token,
                now
            )
            .is_err()
        );
        assert!(
            verify_signed(
                Keys::Jwks(&jwks),
                "app",
                &auds,
                &sign(&pem, &live, Some("k2")),
                now
            )
            .is_err()
        );
        let with = |field: &str, v: Value| {
            let mut c = live.clone();
            c[field] = v;
            sign(&pem, &c, None)
        };
        assert!(
            verify_signed(
                Keys::Jwks(&jwks),
                "app",
                &auds,
                &with("exp", (now + 3600).into()),
                now
            )
            .is_err()
        );
        assert!(
            verify_signed(
                Keys::Jwks(&jwks),
                "app",
                &auds,
                &with("sub", "victim".into()),
                now
            )
            .is_err()
        );
        assert!(
            verify_signed(
                Keys::Jwks(&jwks),
                "app",
                &auds,
                &with("exp", (now - 120).into()),
                now
            )
            .is_err()
        );
        assert!(
            verify_signed(
                Keys::Jwks(&jwks),
                "app",
                &auds,
                &with("jti", "".into()),
                now
            )
            .is_err()
        );
        let (other_pem, _) = key();
        assert!(
            verify_signed(
                Keys::Jwks(&jwks),
                "app",
                &auds,
                &sign(&other_pem, &live, Some("k1")),
                now
            )
            .is_err()
        );
        let x = jwks["keys"][0]["x"].as_str().unwrap();
        let hs = encode(
            &Header::new(Algorithm::HS256),
            &live,
            &EncodingKey::from_secret(x.as_bytes()),
        )
        .unwrap();
        assert!(verify_signed(Keys::Jwks(&jwks), "app", &auds, &hs, now).is_err());
        // client_secret_jwt: HS256 with the right secret only; never an asymmetric token.
        let secret = b"a-client-secret-of-at-least-thirty-two-bytes";
        let hs_ok = encode(
            &Header::new(Algorithm::HS256),
            &live,
            &EncodingKey::from_secret(secret),
        )
        .unwrap();
        assert!(verify_signed(Keys::Secret(secret), "app", &auds, &hs_ok, now).is_ok());
        assert!(
            verify_signed(
                Keys::Secret(b"another-secret-of-thirty-two-bytes!!"),
                "app",
                &auds,
                &hs_ok,
                now
            )
            .is_err()
        );
        assert!(verify_signed(Keys::Secret(secret), "app", &auds, &token, now).is_err());
        assert!(verify_signed(Keys::Jwks(&jwks), "app", &auds, &hs_ok, now).is_err());

        // Federated IdP assertions: issuer is the external IdP, sub is the mapped workload subject,
        // iat is mandatory and bounded, and non-sig keys in the IdP JWKS are skipped safely.
        let mut idp_jwks = jwks.clone();
        let mut enc_key = jwks["keys"][0].clone();
        enc_key["kid"] = "enc-1".into();
        enc_key["use"] = "enc".into();
        idp_jwks["keys"] = serde_json::json!([enc_key, jwks["keys"][0]]);
        let fed_ok = serde_json::json!({
            "iss": "https://idp.example/oidc",
            "sub": "spiffe-or-workload-sub",
            "aud": auds[0],
            "iat": now,
            "exp": now + 60,
            "jti": "fed-j1"
        });
        assert_eq!(
            verify_signed_for(
                Keys::Jwks(&idp_jwks),
                "https://idp.example/oidc",
                "spiffe-or-workload-sub",
                &auds,
                true,
                &sign(&pem, &fed_ok, None),
                now,
            )
            .unwrap()
            .0,
            "fed-j1"
        );
        // Wrong issuer, wrong mapped subject, missing iat, or future iat fail.
        assert!(
            verify_signed_for(
                Keys::Jwks(&idp_jwks),
                "https://other-idp.example",
                "spiffe-or-workload-sub",
                &auds,
                true,
                &sign(&pem, &fed_ok, Some("k1")),
                now,
            )
            .is_err()
        );
        assert!(
            verify_signed_for(
                Keys::Jwks(&idp_jwks),
                "https://idp.example/oidc",
                "wrong-subject",
                &auds,
                true,
                &sign(&pem, &fed_ok, Some("k1")),
                now,
            )
            .is_err()
        );
        let mut no_iat = fed_ok.clone();
        no_iat.as_object_mut().unwrap().remove("iat");
        assert!(
            verify_signed_for(
                Keys::Jwks(&idp_jwks),
                "https://idp.example/oidc",
                "spiffe-or-workload-sub",
                &auds,
                true,
                &sign(&pem, &no_iat, Some("k1")),
                now,
            )
            .is_err()
        );
        let mut future_iat = fed_ok;
        future_iat["iat"] = (now + 120).into();
        assert!(
            verify_signed_for(
                Keys::Jwks(&idp_jwks),
                "https://idp.example/oidc",
                "spiffe-or-workload-sub",
                &auds,
                true,
                &sign(&pem, &future_iat, Some("k1")),
                now,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_private_symmetric_and_weak_keys() {
        let (_, jwks) = key();
        let mut private = jwks.clone();
        private["keys"][0]["d"] = "secret".into();
        assert!(validate_jwks(&private).is_err());
        assert!(validate_jwks(&serde_json::json!({"keys":[{"kty":"oct","k":"AAAA"}]})).is_err());
        assert!(validate_jwks(&serde_json::json!({"keys":[]})).is_err());
        assert!(
            validate_jwks(&serde_json::json!({"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}))
                .is_err()
        );
        let mut enc = jwks.clone();
        enc["keys"][0]["use"] = "enc".into();
        assert!(validate_jwks(&enc).is_err());
        let mut dup = jwks.clone();
        dup["keys"] = serde_json::json!([jwks["keys"][0], jwks["keys"][0]]);
        assert!(validate_jwks(&dup).is_err());
    }

    #[test]
    fn verifies_kubernetes_service_account_jwt_and_rejects_mismatches() {
        let (pem, jwks) = key();
        let auds = vec!["https://id.example/realms/r".to_string()];
        let now = sqlx::types::chrono::Utc::now().timestamp();
        let k8s_ok = serde_json::json!({
            "iss": "https://kubernetes.default.svc.cluster.local",
            "sub": "system:serviceaccount:payments:billing-worker",
            "aud": [auds[0]],
            "iat": now,
            "nbf": now,
            "exp": now + 600,
            "jti": "k8s-jti-1",
            "kubernetes.io": {
                "namespace": "payments",
                "serviceaccount": {
                    "name": "billing-worker",
                    "uid": "11111111-2222-3333-4444-555555555555"
                }
            }
        });
        assert_eq!(
            verify_kubernetes_jwt(
                &jwks,
                "https://kubernetes.default.svc.cluster.local",
                "payments",
                "billing-worker",
                &auds,
                &sign(&pem, &k8s_ok, Some("k1")),
                now,
            )
            .unwrap()
            .0,
            "k8s-jti-1"
        );
        // Wrong namespace, service account, issuer, structured claim mismatch, or excessive lifetime fail.
        assert!(
            verify_kubernetes_jwt(
                &jwks,
                "https://kubernetes.default.svc.cluster.local",
                "other-ns",
                "billing-worker",
                &auds,
                &sign(&pem, &k8s_ok, Some("k1")),
                now,
            )
            .is_err()
        );
        assert!(
            verify_kubernetes_jwt(
                &jwks,
                "https://kubernetes.default.svc.cluster.local",
                "payments",
                "other-sa",
                &auds,
                &sign(&pem, &k8s_ok, Some("k1")),
                now,
            )
            .is_err()
        );
        let mut tampered_k8s_claim = k8s_ok.clone();
        tampered_k8s_claim["kubernetes.io"]["namespace"] = "kube-system".into();
        assert!(
            verify_kubernetes_jwt(
                &jwks,
                "https://kubernetes.default.svc.cluster.local",
                "payments",
                "billing-worker",
                &auds,
                &sign(&pem, &tampered_k8s_claim, Some("k1")),
                now,
            )
            .is_err()
        );
        let mut long_lived = k8s_ok;
        long_lived["exp"] = (now + 3600).into();
        assert!(
            verify_kubernetes_jwt(
                &jwks,
                "https://kubernetes.default.svc.cluster.local",
                "payments",
                "billing-worker",
                &auds,
                &sign(&pem, &long_lived, Some("k1")),
                now,
            )
            .is_err()
        );
    }
}
