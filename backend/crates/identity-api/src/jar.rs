//! OAuth 2.0 JWT-Secured Authorization Requests (JAR, RFC 9101).
//!
//! Security invariants:
//! - Only asymmetric public-key JWS algorithms (`RS256`, `PS256`, `ES256`) are accepted against
//!   the client's registered `jwks` or SSRF-guarded `jwks_uri`. `alg=none`, symmetric HMAC,
//!   JWE, and embedded/remote header keys (`jwk`, `jku`, `x5u`, `x5c`) are always rejected.
//! - If `typ` is present, only `oauth-authz-req+jwt` or `jwt` (case-insensitive) are accepted,
//!   preventing cross-JWT confusion with access tokens, DPoP proofs, or logout tokens.
//! - `iss` must equal `client_id`; `aud` must equal the realm's canonical issuer; `exp` is
//!   required and bounded to `MAX_LIFETIME_SECONDS` (300s); `nbf` and `iat` are validated.
//! - Nested `request` and `request_uri` claims inside the Request Object are rejected.
//! - Authorization parameters come strictly from the signed Request Object; any outer query/form
//!   parameter other than `client_id` and `request` must be a known authorize parameter whose
//!   value matches the signed claim verbatim (no outer override or injection).
//! - When `jti` is present, replays are checked before login/consent and atomically consumed in
//!   `oauth_jar_replays` upon authorization-code issuance or PAR acceptance.
use super::*;
use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
use serde_json::{Map, Value};

pub(crate) const SIGNING_ALGS: [&str; 3] = ["RS256", "PS256", "ES256"];
const MAX_REQUEST_OBJECT_BYTES: usize = 8192;
const MAX_LIFETIME_SECONDS: i64 = 300;
const LEEWAY_SECONDS: u64 = 30;

fn invalid_request_object() -> ApiError {
    (StatusCode::BAD_REQUEST, "invalid_request_object".into())
}

#[derive(Clone, Debug)]
pub(crate) struct JarReplay {
    pub client_pk: Uuid,
    pub jti_hash: Vec<u8>,
    pub expires_at: i64,
}

#[derive(Clone)]
pub(crate) struct VerifiedJar {
    pub authorize: oauth::Authorize,
    pub replay: Option<JarReplay>,
}

fn header_typ_ok(typ: Option<&str>) -> bool {
    match typ {
        None => true,
        Some(v) => v.eq_ignore_ascii_case("oauth-authz-req+jwt") || v.eq_ignore_ascii_case("jwt"),
    }
}

fn string_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<String>, ApiError> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(invalid_request_object()),
    }
}

fn required_string_claim(claims: &Map<String, Value>, name: &str) -> Result<String, ApiError> {
    string_claim(claims, name)?.ok_or_else(invalid_request_object)
}

fn u64_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<u64>, ApiError> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().ok_or_else(invalid_request_object).map(Some),
        _ => Err(invalid_request_object()),
    }
}

fn i64_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, ApiError> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_i64().ok_or_else(invalid_request_object).map(Some),
        _ => Err(invalid_request_object()),
    }
}

/// Ensures outer query/form parameters cannot inject, widen, or override signed Request Object claims.
fn check_outer_consistency(
    outer: &oauth::Parameters,
    q: &oauth::Authorize,
) -> Result<(), ApiError> {
    for (key, value) in outer {
        match key.as_str() {
            "client_id" => {
                if value != &q.client_id {
                    return Err(invalid_request_object());
                }
            }
            "request" => {}
            "response_type" => {
                if value != &q.response_type {
                    return Err(invalid_request_object());
                }
            }
            "redirect_uri" => {
                if value != &q.redirect_uri {
                    return Err(invalid_request_object());
                }
            }
            "code_challenge" => {
                if value != &q.code_challenge {
                    return Err(invalid_request_object());
                }
            }
            "code_challenge_method" => {
                if value != &q.code_challenge_method {
                    return Err(invalid_request_object());
                }
            }
            "scope" => {
                if q.scope.as_deref() != Some(value.as_str()) {
                    return Err(invalid_request_object());
                }
            }
            "state" => {
                if q.state.as_deref() != Some(value.as_str()) {
                    return Err(invalid_request_object());
                }
            }
            "nonce" => {
                if q.nonce.as_deref() != Some(value.as_str()) {
                    return Err(invalid_request_object());
                }
            }
            "acr_values" => {
                if q.acr_values.as_deref() != Some(value.as_str()) {
                    return Err(invalid_request_object());
                }
            }
            "max_age" => {
                let parsed = value.parse::<u64>().map_err(|_| invalid_request_object())?;
                if q.max_age != Some(parsed) {
                    return Err(invalid_request_object());
                }
            }
            "dpop_jkt" => {
                if q.dpop_jkt.as_deref() != Some(value.as_str()) {
                    return Err(invalid_request_object());
                }
            }
            _ => return Err((StatusCode::BAD_REQUEST, "invalid_request".into())),
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedReplay {
    pub jti_hash: Vec<u8>,
    pub expires_at: i64,
}

#[derive(Clone)]
pub(crate) struct ParsedJar {
    pub authorize: oauth::Authorize,
    pub replay: Option<ParsedReplay>,
}

/// Verifies a signed RFC 9101 Request Object against `jwks` and extracts validated authorization
/// parameters plus optional `jti` replay metadata.
pub(crate) fn verify_request_object(
    jwks: &Value,
    expected_client_id: &str,
    expected_issuer: &str,
    request_jwt: &str,
    outer: &oauth::Parameters,
    now: i64,
) -> Result<ParsedJar, ApiError> {
    if request_jwt.is_empty()
        || request_jwt.len() > MAX_REQUEST_OBJECT_BYTES
        || request_jwt.split('.').count() != 3
    {
        return Err(invalid_request_object());
    }
    let header = decode_header(request_jwt).map_err(|_| invalid_request_object())?;
    if !matches!(
        header.alg,
        Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256
    ) {
        return Err(invalid_request_object());
    }
    if header.jwk.is_some()
        || header.jku.is_some()
        || header.x5u.is_some()
        || header.x5c.is_some()
        || !header_typ_ok(header.typ.as_deref())
    {
        return Err(invalid_request_object());
    }
    let key = client_assertion::select_asymmetric_key(jwks, header.alg, header.kid.as_deref())
        .map_err(|_| invalid_request_object())?;
    let mut validation = Validation::new(header.alg);
    validation.leeway = LEEWAY_SECONDS;
    validation.validate_nbf = true;
    validation.set_issuer(&[expected_client_id]);
    validation.set_audience(&[expected_issuer]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);

    let claims = decode::<Map<String, Value>>(request_jwt, &key, &validation)
        .map_err(|_| invalid_request_object())?
        .claims;

    // RFC 9101 section 4: nested `request` and `request_uri` claims are forbidden.
    if claims.contains_key("request") || claims.contains_key("request_uri") {
        return Err(invalid_request_object());
    }
    let exp = i64_claim(&claims, "exp")?.ok_or_else(invalid_request_object)?;
    if exp > now + MAX_LIFETIME_SECONDS {
        return Err(invalid_request_object());
    }
    if let Some(iat) = i64_claim(&claims, "iat")?
        && iat > now + LEEWAY_SECONDS as i64
    {
        return Err(invalid_request_object());
    }
    if let Some(nbf) = i64_claim(&claims, "nbf")?
        && nbf > exp
    {
        return Err(invalid_request_object());
    }
    let replay = match string_claim(&claims, "jti")? {
        None => None,
        Some(jti) => {
            if jti.is_empty()
                || jti.len() > 256
                || !jti.is_ascii()
                || jti.bytes().any(|b| b.is_ascii_control())
            {
                return Err(invalid_request_object());
            }
            Some(ParsedReplay {
                jti_hash: oauth::digest(&jti),
                expires_at: exp,
            })
        }
    };
    let client_id = required_string_claim(&claims, "client_id")?;
    if client_id != expected_client_id {
        return Err(invalid_request_object());
    }
    let authorize = oauth::Authorize {
        client_id,
        redirect_uri: required_string_claim(&claims, "redirect_uri")?,
        response_type: required_string_claim(&claims, "response_type")?,
        code_challenge: required_string_claim(&claims, "code_challenge")?,
        code_challenge_method: required_string_claim(&claims, "code_challenge_method")?,
        scope: string_claim(&claims, "scope")?,
        state: string_claim(&claims, "state")?,
        nonce: string_claim(&claims, "nonce")?,
        acr_values: string_claim(&claims, "acr_values")?,
        max_age: u64_claim(&claims, "max_age")?,
        dpop_jkt: string_claim(&claims, "dpop_jkt")?,
    };
    oauth::validate_authorize(&authorize)?;
    check_outer_consistency(outer, &authorize)?;
    Ok(ParsedJar { authorize, replay })
}

/// Resolves the client's public key set (refreshing `jwks_uri` if stale or rotated), verifies the
/// signed Request Object, and rejects already-consumed `jti` values before login/consent.
pub(crate) async fn resolve_and_verify(
    s: &AppState,
    realm: Uuid,
    outer: &oauth::Parameters,
) -> Result<VerifiedJar, ApiError> {
    if outer.contains_key("request_uri") {
        return Err((StatusCode::BAD_REQUEST, "invalid_request".into()));
    }
    let client_id = outer
        .get("client_id")
        .filter(|v| !v.is_empty())
        .ok_or((StatusCode::BAD_REQUEST, "invalid_request".into()))?;
    let request_jwt = outer
        .get("request")
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid_request_object)?;

    let row = sqlx::query(
        "SELECT c.id, c.jwks, c.jwks_uri,
                floor(extract(epoch FROM now() - c.jwks_fetched_at))::bigint AS jwks_age
         FROM oauth_clients c
         JOIN realms r ON r.id = c.realm_id
         WHERE c.realm_id = $1 AND c.client_id = $2 AND c.enabled AND r.enabled",
    )
    .bind(realm)
    .bind(client_id)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::BAD_REQUEST, "invalid_client".into()))?;

    let client_pk: Uuid = row.try_get("id").map_err(db_error)?;
    let mut jwks: Value = row
        .try_get::<Option<Value>, _>("jwks")
        .map_err(db_error)?
        .ok_or_else(invalid_request_object)?;
    let jwks_uri: Option<String> = row.try_get("jwks_uri").map_err(db_error)?;
    let mut age: i64 = row
        .try_get::<Option<i64>, _>("jwks_age")
        .map_err(db_error)?
        .unwrap_or(0);

    if let Some(uri) = &jwks_uri
        && age >= client_assertion::JWKS_REFRESH_SECONDS
        && let Some(fresh) = client_assertion::refresh_remote(s, client_pk, uri).await
    {
        (jwks, age) = (fresh, 0);
    }
    if jwks_uri.is_some() && age >= client_assertion::JWKS_STALE_SECONDS {
        telemetry::record_oauth_error("jar", "stale_jwks");
        return Err(invalid_request_object());
    }

    let issuer = s.oidc.issuer(realm);
    let now = sqlx::types::chrono::Utc::now().timestamp();
    let ParsedJar {
        authorize,
        replay: maybe_replay,
    } = match verify_request_object(&jwks, client_id, &issuer, request_jwt, outer, now) {
        Err(_) if age >= client_assertion::JWKS_RETRY_SECONDS => match &jwks_uri {
            Some(uri) => match client_assertion::refresh_remote(s, client_pk, uri).await {
                Some(fresh) => {
                    verify_request_object(&fresh, client_id, &issuer, request_jwt, outer, now)?
                }
                None => {
                    telemetry::record_oauth_error("jar", "invalid_request_object");
                    return Err(invalid_request_object());
                }
            },
            None => {
                telemetry::record_oauth_error("jar", "invalid_request_object");
                return Err(invalid_request_object());
            }
        },
        Err(e) => {
            telemetry::record_oauth_error("jar", "invalid_request_object");
            return Err(e);
        }
        Ok(ok) => ok,
    };

    let replay = maybe_replay.map(|r| JarReplay {
        client_pk,
        jti_hash: r.jti_hash,
        expires_at: r.expires_at,
    });
    if let Some(ref r) = replay {
        let replayed: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM oauth_jar_replays
                WHERE realm_id = $1 AND client_pk = $2 AND jti_hash = $3 AND expires_at > now()
             )",
        )
        .bind(realm)
        .bind(r.client_pk)
        .bind(&r.jti_hash)
        .fetch_one(&s.pool)
        .await
        .map_err(db_error)?;
        if replayed {
            telemetry::record_oauth_error("jar", "replay");
            return Err(invalid_request_object());
        }
    }

    Ok(VerifiedJar { authorize, replay })
}

/// Atomically consumes a JAR `jti` inside the authorization-code or PAR commit transaction.
pub(crate) async fn consume_replay(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm: Uuid,
    replay: &JarReplay,
) -> Result<(), ApiError> {
    let inserted = sqlx::query(
        "INSERT INTO oauth_jar_replays(realm_id, client_pk, jti_hash, expires_at)
         VALUES ($1, $2, $3, to_timestamp($4 + $5))
         ON CONFLICT DO NOTHING",
    )
    .bind(realm)
    .bind(replay.client_pk)
    .bind(&replay.jti_hash)
    .bind(replay.expires_at as f64)
    .bind(LEEWAY_SECONDS as f64)
    .execute(&mut **tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    if inserted != 1 {
        telemetry::record_oauth_error("jar", "replay");
        return Err(invalid_request_object());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;

    const CLIENT: &str = "jar-client";
    const ISSUER: &str = "https://identity.example/realms/00000000-0000-0000-0000-000000000001";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const STATE: &str = "state-value-long-enough-1234";

    fn rsa_pair(kid: &str) -> (EncodingKey, Value) {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let pem = rsa.private_key_to_pem().unwrap();
        let enc = EncodingKey::from_rsa_pem(&pem).unwrap();
        let jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),
            "e": URL_SAFE_NO_PAD.encode(rsa.e().to_vec()),
        });
        (enc, json!({ "keys": [jwk] }))
    }

    fn base_claims(now: i64) -> Map<String, Value> {
        let val = json!({
            "iss": CLIENT,
            "aud": ISSUER,
            "iat": now,
            "exp": now + 120,
            "jti": "jar-jti-1",
            "client_id": CLIENT,
            "response_type": "code",
            "redirect_uri": "https://app.example/cb",
            "scope": "openid profile",
            "state": STATE,
            "nonce": "nonce-1234",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256"
        });
        val.as_object().unwrap().clone()
    }

    fn sign(
        enc: &EncodingKey,
        kid: &str,
        typ: Option<&str>,
        claims: &Map<String, Value>,
    ) -> String {
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some(kid.into());
        h.typ = typ.map(str::to_owned);
        encode(&h, claims, enc).unwrap()
    }

    fn outer_min(jwt: &str) -> oauth::Parameters {
        let mut p = oauth::Parameters::new();
        p.insert("client_id".into(), CLIENT.into());
        p.insert("request".into(), jwt.into());
        p
    }

    #[test]
    fn accepts_valid_signed_request_object_and_consistent_outer_params() {
        let now = sqlx::types::chrono::Utc::now().timestamp();
        let (enc, jwks) = rsa_pair("k1");
        let jwt = sign(&enc, "k1", Some("oauth-authz-req+jwt"), &base_claims(now));
        let mut outer = outer_min(&jwt);
        outer.insert("response_type".into(), "code".into());
        outer.insert("scope".into(), "openid profile".into());

        let parsed = verify_request_object(&jwks, CLIENT, ISSUER, &jwt, &outer, now).unwrap();
        assert_eq!(parsed.authorize.client_id, CLIENT);
        assert_eq!(parsed.authorize.redirect_uri, "https://app.example/cb");
        assert_eq!(parsed.authorize.scope.as_deref(), Some("openid profile"));
        assert_eq!(parsed.authorize.state.as_deref(), Some(STATE));
        assert!(parsed.replay.is_some());
    }

    #[test]
    fn rejects_unsigned_hs256_wrong_typ_and_embedded_header_keys() {
        let now = sqlx::types::chrono::Utc::now().timestamp();
        let (enc, jwks) = rsa_pair("k1");
        let claims = base_claims(now);

        // alg=none unsigned JWT must fail.
        let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"oauth-authz-req+jwt"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let unsigned = format!("{none_hdr}.{payload}.");
        assert!(
            verify_request_object(&jwks, CLIENT, ISSUER, &unsigned, &outer_min(&unsigned), now)
                .is_err()
        );

        // HS256 symmetric token must fail against JWKS.
        let hs = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"shared-secret"),
        )
        .unwrap();
        assert!(verify_request_object(&jwks, CLIENT, ISSUER, &hs, &outer_min(&hs), now).is_err());

        // Cross-JWT typ confusion (`at+jwt`, `dpop+jwt`) must fail.
        let bad_typ = sign(&enc, "k1", Some("at+jwt"), &claims);
        assert!(
            verify_request_object(&jwks, CLIENT, ISSUER, &bad_typ, &outer_min(&bad_typ), now)
                .is_err()
        );

        // Embedded jwk / jku header must fail.
        let mut h_jku = Header::new(Algorithm::RS256);
        h_jku.kid = Some("k1".into());
        h_jku.jku = Some("https://evil.example/jwks.json".into());
        let with_jku = encode(&h_jku, &claims, &enc).unwrap();
        assert!(
            verify_request_object(&jwks, CLIENT, ISSUER, &with_jku, &outer_min(&with_jku), now)
                .is_err()
        );
    }

    #[test]
    fn rejects_nested_request_claims_mismatched_outer_params_and_long_lifetime() {
        let now = sqlx::types::chrono::Utc::now().timestamp();
        let (enc, jwks) = rsa_pair("k1");

        // Nested request_uri claim is forbidden by RFC 9101 section 4.
        let mut nested = base_claims(now);
        nested.insert("request_uri".into(), json!("https://attacker.example/req"));
        let jwt_nested = sign(&enc, "k1", Some("oauth-authz-req+jwt"), &nested);
        assert!(
            verify_request_object(
                &jwks,
                CLIENT,
                ISSUER,
                &jwt_nested,
                &outer_min(&jwt_nested),
                now
            )
            .is_err()
        );

        // Outer query parameter mismatch (redirect_uri hijack attempt) must fail.
        let jwt_good = sign(&enc, "k1", Some("oauth-authz-req+jwt"), &base_claims(now));
        let mut tampered_outer = outer_min(&jwt_good);
        tampered_outer.insert("redirect_uri".into(), "https://attacker.example/cb".into());
        assert!(
            verify_request_object(&jwks, CLIENT, ISSUER, &jwt_good, &tampered_outer, now).is_err()
        );

        // Unknown outer parameter must fail.
        let mut unknown_outer = outer_min(&jwt_good);
        unknown_outer.insert("extra_param".into(), "1".into());
        assert!(
            verify_request_object(&jwks, CLIENT, ISSUER, &jwt_good, &unknown_outer, now).is_err()
        );

        // Excessive lifetime (> 300s) must fail.
        let mut long_exp = base_claims(now);
        long_exp.insert("exp".into(), json!(now + 3600));
        let jwt_long = sign(&enc, "k1", Some("oauth-authz-req+jwt"), &long_exp);
        assert!(
            verify_request_object(&jwks, CLIENT, ISSUER, &jwt_long, &outer_min(&jwt_long), now)
                .is_err()
        );

        // Wrong aud (another realm's issuer) must fail.
        let mut wrong_aud = base_claims(now);
        wrong_aud.insert("aud".into(), json!("https://identity.example/realms/other"));
        let jwt_aud = sign(&enc, "k1", Some("oauth-authz-req+jwt"), &wrong_aud);
        assert!(
            verify_request_object(&jwks, CLIENT, ISSUER, &jwt_aud, &outer_min(&jwt_aud), now)
                .is_err()
        );

        // Wrong signing key must fail.
        let (other_enc, _) = rsa_pair("k1");
        let jwt_other = sign(
            &other_enc,
            "k1",
            Some("oauth-authz-req+jwt"),
            &base_claims(now),
        );
        assert!(
            verify_request_object(
                &jwks,
                CLIENT,
                ISSUER,
                &jwt_other,
                &outer_min(&jwt_other),
                now
            )
            .is_err()
        );
    }
}
