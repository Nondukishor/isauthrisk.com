//! SPIFFE trust domain bundles and JWT-SVID validation (`KC-SPIFFE`).
//!
//! Operators configure SPIFFE trust domains per realm with either an inline SPIFFE bundle
//! (`spire-server bundle show -format spiffe`) or an SSRF-guarded HTTPS `bundle_endpoint`
//! cached in PostgreSQL. Confidential OAuth clients bind to an exact `spiffe://<trust-domain>/<path>`
//! identity and authenticate with short-lived SPIFFE JWT-SVIDs.
use crate::db::RowExt;
use crate::*;
use jsonwebtoken::{
    DecodingKey,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, PublicKeyUse},
};
use serde_json::Value;

pub(crate) const ASSERTION_TYPE_SPIFFE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
const BUNDLE_REFRESH_SECONDS: i64 = 300;
const BUNDLE_RETRY_SECONDS: i64 = 30;
const BUNDLE_STALE_SECONDS: i64 = 86_400;
const MIN_RSA_BITS: usize = 2048;

pub(crate) fn validate_trust_domain(raw: &str) -> Result<String, ApiError> {
    let td = raw.trim();
    let bytes = td.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 255
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
        && !td.contains("..");
    if !valid {
        return Err(invalid(
            "SPIFFE trust_domain must be 1-255 lowercase letters, digits, dots, dashes or underscores",
        ));
    }
    Ok(td.to_owned())
}

/// Validates a SPIFFE ID (`spiffe://<trust-domain>/<workload-path>`) per the SPIFFE ID spec
/// (section 2.2) and returns `(trust_domain, spiffe_id)`.
pub(crate) fn parse_spiffe_id(raw: &str) -> Result<(String, String), ApiError> {
    let id = raw.trim();
    if id.len() > 512
        || id.chars().any(char::is_control)
        || id.contains('?')
        || id.contains('#')
        || id.ends_with('/')
    {
        return Err(invalid(
            "spiffe_id must be spiffe://<trust-domain>/<path> without query, fragment or trailing slash",
        ));
    }
    let Some(rest) = id.strip_prefix("spiffe://") else {
        return Err(invalid("spiffe_id must start with spiffe://"));
    };
    let Some((td_raw, path)) = rest.split_once('/') else {
        return Err(invalid("spiffe_id must include a non-empty workload path"));
    };
    let td = validate_trust_domain(td_raw)?;
    if path.is_empty() {
        return Err(invalid("spiffe_id workload path cannot be empty"));
    }
    for segment in path.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(invalid(
                "spiffe_id path segments must be non-empty ASCII [A-Za-z0-9._-] without . or ..",
            ));
        }
    }
    Ok((td, id.to_owned()))
}

pub(crate) fn is_jwt_svid_key_use(u: Option<&PublicKeyUse>) -> bool {
    match u {
        None | Some(PublicKeyUse::Signature) => true,
        Some(PublicKeyUse::Other(s)) => s == "jwt-svid",
        Some(PublicKeyUse::Encryption) => false,
    }
}

/// Validates a SPIFFE trust bundle or JWK set: rejects any private/symmetric material and
/// requires at least one usable RSA (>= 2048-bit) or EC P-256 JWT-SVID signing key. Non-JWT
/// keys (such as `x509-svid` CA entries emitted by `spire-server bundle show -format spiffe`)
/// are permitted in the bundle and ignored during JWT-SVID verification.
pub(crate) fn validate_spiffe_bundle(bundle: &Value) -> Result<(), ApiError> {
    let bad = |m: &str| -> ApiError {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid SPIFFE bundle: {m}"),
        )
    };
    if serde_json::to_vec(bundle)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
        > 65_536
    {
        return Err(bad("bundle exceeds 65536 bytes"));
    }
    let keys = bundle
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("keys array required"))?;
    if keys.is_empty() || keys.len() > 32 {
        return Err(bad("1 to 32 keys required"));
    }
    let mut jwt_signing_keys = 0usize;
    let mut kids = std::collections::HashSet::new();
    for key in keys {
        let obj = key
            .as_object()
            .ok_or_else(|| bad("key must be an object"))?;
        for secret_field in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
            if obj.contains_key(secret_field) {
                return Err(bad("private or symmetric key material is not accepted"));
            }
        }
        let key_use = obj.get("use").and_then(Value::as_str);
        if matches!(key_use, Some("x509-svid" | "enc")) {
            continue;
        }
        if key_use.is_some_and(|u| u != "jwt-svid" && u != "sig") {
            return Err(bad("key use must be jwt-svid, sig, x509-svid or enc"));
        }
        let jwk: Jwk = serde_json::from_value(key.clone()).map_err(|_| bad("unparseable JWK"))?;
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
            _ => return Err(bad("JWT-SVID keys must be RSA (>= 2048 bits) or EC P-256")),
        }
        if let Some(alg) = obj.get("alg")
            && !alg
                .as_str()
                .is_some_and(|a| ["RS256", "PS256", "ES256"].contains(&a))
        {
            return Err(bad("key alg must be RS256, PS256 or ES256"));
        }
        DecodingKey::from_jwk(&jwk).map_err(|_| bad("unusable signing key"))?;
        if let Some(kid) = &jwk.common.key_id
            && (kid.is_empty() || kid.len() > 128 || !kids.insert(kid.clone()))
        {
            return Err(bad("kid must be 1-128 characters and unique"));
        }
        jwt_signing_keys += 1;
    }
    if jwt_signing_keys == 0 {
        return Err(bad("bundle contains no jwt-svid or sig signing keys"));
    }
    Ok(())
}

pub(crate) async fn fetch_spiffe_bundle(endpoint: &str) -> Result<Value, ApiError> {
    let url = federation_net::remote_url(endpoint)
        .map_err(|_| invalid("bundle_endpoint must be a public HTTPS URL"))?;
    let response = federation_net::client()?
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "SPIFFE bundle_endpoint unreachable".into(),
            )
        })?;
    let bundle: Value = federation_net::bounded_json(response, "spiffe_bundle").await?;
    validate_spiffe_bundle(&bundle)?;
    Ok(bundle)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateTrustDomain {
    trust_domain: String,
    #[serde(default)]
    bundle: Option<Value>,
    #[serde(default)]
    bundle_endpoint: Option<String>,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateTrustDomain {
    #[serde(default)]
    bundle: Option<Value>,
    #[serde(default)]
    bundle_endpoint: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Serialize)]
pub(crate) struct TrustDomainView {
    id: Uuid,
    realm_id: Uuid,
    trust_domain: String,
    bundle_endpoint: Option<String>,
    enabled: bool,
    jwt_signing_keys: usize,
}

fn count_jwt_keys(bundle: &Value) -> usize {
    bundle
        .get("keys")
        .and_then(Value::as_array)
        .map(|keys| {
            keys.iter()
                .filter(|k| {
                    !matches!(
                        k.get("use").and_then(Value::as_str),
                        Some("x509-svid" | "enc")
                    )
                })
                .count()
        })
        .unwrap_or(0)
}

pub(crate) async fn create(
    State(s): State<Shared>,
    Path(realm_id): Path<Uuid>,
    Json(req): Json<CreateTrustDomain>,
) -> Result<(StatusCode, Json<TrustDomainView>), ApiError> {
    let trust_domain = validate_trust_domain(&req.trust_domain)?;
    if req.bundle.is_some() == req.bundle_endpoint.is_some() {
        return Err(invalid(
            "provide exactly one of inline bundle or HTTPS bundle_endpoint",
        ));
    }
    let bundle = match (&req.bundle, &req.bundle_endpoint) {
        (Some(b), None) => {
            validate_spiffe_bundle(b)?;
            b.clone()
        }
        (None, Some(ep)) => fetch_spiffe_bundle(ep).await?,
        _ => unreachable!(),
    };
    let tenant_id: Uuid = crate::db::raw("SELECT tenant_id FROM realms WHERE id = $1 AND enabled")
        .bind(realm_id)
        .fetch_scalar_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    let id = Uuid::new_v4();
    let inserted = crate::db::raw(
        "INSERT INTO spiffe_trust_domains(id, realm_id, tenant_id, trust_domain, bundle, bundle_endpoint, bundle_fetched_at, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $6::text IS NULL THEN NULL ELSE now() END, $7)
         ON CONFLICT (realm_id, trust_domain) DO NOTHING",
    )
    .bind(id)
    .bind(realm_id)
    .bind(tenant_id)
    .bind(&trust_domain)
    .bind(&bundle)
    .bind(&req.bundle_endpoint)
    .bind(req.enabled)
    .execute(&s.pool)
    .await
    .map_err(db_error)?
    ;
    if inserted == 0 {
        return Err((
            StatusCode::CONFLICT,
            "SPIFFE trust domain already exists in realm".into(),
        ));
    }
    audit(&s.pool, tenant_id, "spiffe_trust_domain.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(TrustDomainView {
            id,
            realm_id,
            trust_domain,
            bundle_endpoint: req.bundle_endpoint,
            enabled: req.enabled,
            jwt_signing_keys: count_jwt_keys(&bundle),
        }),
    ))
}

pub(crate) async fn list(
    State(s): State<Shared>,
    Path(realm_id): Path<Uuid>,
) -> Result<Json<Vec<TrustDomainView>>, ApiError> {
    let exists: bool = crate::db::raw("SELECT EXISTS(SELECT 1 FROM realms WHERE id = $1)")
        .bind(realm_id)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let rows = crate::db::raw(
        "SELECT id, realm_id, trust_domain, bundle, bundle_endpoint, enabled
         FROM spiffe_trust_domains WHERE realm_id = $1 ORDER BY trust_domain",
    )
    .bind(realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let bundle: Value = r.col("bundle").map_err(db_error)?;
        out.push(TrustDomainView {
            id: r.col("id").map_err(db_error)?,
            realm_id: r.col("realm_id").map_err(db_error)?,
            trust_domain: r.col("trust_domain").map_err(db_error)?,
            bundle_endpoint: r.col("bundle_endpoint").map_err(db_error)?,
            enabled: r.col("enabled").map_err(db_error)?,
            jwt_signing_keys: count_jwt_keys(&bundle),
        });
    }
    Ok(Json(out))
}

pub(crate) async fn update(
    State(s): State<Shared>,
    Path((realm_id, trust_domain)): Path<(Uuid, String)>,
    Json(req): Json<UpdateTrustDomain>,
) -> Result<Json<TrustDomainView>, ApiError> {
    if req.bundle.is_some() && req.bundle_endpoint.is_some() {
        return Err(invalid(
            "provide at most one of inline bundle or HTTPS bundle_endpoint",
        ));
    }
    let row = crate::db::raw(
        "SELECT id, tenant_id, bundle, bundle_endpoint, enabled
         FROM spiffe_trust_domains WHERE realm_id = $1 AND trust_domain = $2",
    )
    .bind(realm_id)
    .bind(&trust_domain)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::NOT_FOUND,
        "SPIFFE trust domain not found".into(),
    ))?;
    let id: Uuid = row.col("id").map_err(db_error)?;
    let tenant_id: Uuid = row.col("tenant_id").map_err(db_error)?;
    let mut bundle: Value = row.col("bundle").map_err(db_error)?;
    let mut endpoint: Option<String> = row.col("bundle_endpoint").map_err(db_error)?;
    let enabled = req.enabled.unwrap_or(row.col("enabled").map_err(db_error)?);
    let mut fetched_now = false;
    if let Some(b) = req.bundle {
        validate_spiffe_bundle(&b)?;
        bundle = b;
        endpoint = None;
    } else if let Some(ep) = req.bundle_endpoint {
        bundle = fetch_spiffe_bundle(&ep).await?;
        endpoint = Some(ep);
        fetched_now = true;
    }
    crate::db::raw(
        "UPDATE spiffe_trust_domains
         SET bundle = $3,
             bundle_endpoint = $4,
             bundle_fetched_at = CASE
               WHEN $4::text IS NULL THEN NULL
               WHEN $5 THEN now()
               ELSE bundle_fetched_at
             END,
             enabled = $6,
             updated_at = now()
         WHERE id = $1 AND realm_id = $2",
    )
    .bind(id)
    .bind(realm_id)
    .bind(&bundle)
    .bind(&endpoint)
    .bind(fetched_now)
    .bind(enabled)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    audit(&s.pool, tenant_id, "spiffe_trust_domain.updated", id).await?;
    Ok(Json(TrustDomainView {
        id,
        realm_id,
        trust_domain,
        bundle_endpoint: endpoint,
        enabled,
        jwt_signing_keys: count_jwt_keys(&bundle),
    }))
}

pub(crate) async fn delete(
    State(s): State<Shared>,
    Path((realm_id, trust_domain)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let row = crate::db::raw(
        "DELETE FROM spiffe_trust_domains WHERE realm_id = $1 AND trust_domain = $2 RETURNING id, tenant_id",
    )
    .bind(realm_id)
    .bind(&trust_domain)
    .fetch_optional(&s.pool)
    .await
    .map_err(|e| match &e {
        _ if crate::db::db_constraint(&e) == Some("oauth_clients_spiffe_td_fk") => (
            StatusCode::CONFLICT,
            "SPIFFE trust domain is still referenced by registered clients".into(),
        ),
        _ => db_error(e),
    })?
    .ok_or((StatusCode::NOT_FOUND, "SPIFFE trust domain not found".into()))?;
    audit(
        &s.pool,
        row.col("tenant_id").map_err(db_error)?,
        "spiffe_trust_domain.deleted",
        row.col("id").map_err(db_error)?,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Resolves an enabled SPIFFE trust domain in `realm` matching `spiffe_id` at client registration.
pub(crate) async fn resolve_trust_domain_for_client(
    s: &AppState,
    realm: Uuid,
    raw_spiffe_id: &str,
) -> Result<(Uuid, String), ApiError> {
    let (trust_domain, spiffe_id) = parse_spiffe_id(raw_spiffe_id)?;
    let id: Uuid = crate::db::raw(
        "SELECT d.id FROM spiffe_trust_domains d
         JOIN realms r ON r.id = d.realm_id
         WHERE d.realm_id = $1 AND d.trust_domain = $2 AND d.enabled AND r.enabled",
    )
    .bind(realm)
    .bind(&trust_domain)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| {
        invalid("SPIFFE trust domain for spiffe_id is not registered or enabled in this realm")
    })?;
    Ok((id, spiffe_id))
}

async fn refresh_endpoint_bundle(s: &AppState, td_id: Uuid, endpoint: &str) -> Option<Value> {
    let bundle = fetch_spiffe_bundle(endpoint).await.ok()?;
    crate::db::raw(
        "UPDATE spiffe_trust_domains SET bundle = $2, bundle_fetched_at = now(), updated_at = now()
         WHERE id = $1 AND bundle_endpoint = $3",
    )
    .bind(td_id)
    .bind(&bundle)
    .bind(endpoint)
    .execute(&s.pool)
    .await
    .ok()?;
    Some(bundle)
}

pub(crate) struct LoadedBundle {
    pub bundle: Value,
    pub endpoint: Option<String>,
    pub age: i64,
}

pub(crate) async fn load_bundle_for_auth(
    s: &AppState,
    realm: Uuid,
    td_id: Uuid,
) -> Result<LoadedBundle, ApiError> {
    let invalid_client = || (StatusCode::UNAUTHORIZED, "invalid_client".into());
    let row = crate::db::raw(
        "SELECT d.bundle, d.bundle_endpoint,
                COALESCE(floor(extract(epoch FROM now() - d.bundle_fetched_at))::bigint, 0) AS age
         FROM spiffe_trust_domains d
         JOIN realms r ON r.id = d.realm_id
         WHERE d.id = $1 AND d.realm_id = $2 AND d.enabled AND r.enabled",
    )
    .bind(td_id)
    .bind(realm)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(invalid_client)?;
    let mut bundle: Value = row.col("bundle").map_err(db_error)?;
    let endpoint: Option<String> = row.col("bundle_endpoint").map_err(db_error)?;
    let mut age: i64 = row.col("age").map_err(db_error)?;
    if let Some(ep) = &endpoint
        && age >= BUNDLE_REFRESH_SECONDS
        && let Some(fresh) = refresh_endpoint_bundle(s, td_id, ep).await
    {
        bundle = fresh;
        age = 0;
    }
    if endpoint.is_some() && age >= BUNDLE_STALE_SECONDS {
        return Err(invalid_client());
    }
    Ok(LoadedBundle {
        bundle,
        endpoint,
        age,
    })
}

pub(crate) async fn retry_bundle_refresh(
    s: &AppState,
    td_id: Uuid,
    loaded: &LoadedBundle,
) -> Option<Value> {
    if loaded.age < BUNDLE_RETRY_SECONDS {
        return None;
    }
    let endpoint = loaded.endpoint.as_deref()?;
    refresh_endpoint_bundle(s, td_id, endpoint).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_ids_are_strictly_parsed() {
        let (td, id) =
            parse_spiffe_id("spiffe://acme.internal/ns/payments/sa/billing-api").unwrap();
        assert_eq!(td, "acme.internal");
        assert_eq!(id, "spiffe://acme.internal/ns/payments/sa/billing-api");

        for bad in [
            "",
            "https://acme.internal/ns/default/sa/app",
            "spiffe://Acme.Internal/ns/default/sa/app",
            "spiffe://acme.internal:8443/ns/default/sa/app",
            "spiffe://acme.internal",
            "spiffe://acme.internal/",
            "spiffe://acme.internal/ns/default/sa/app/",
            "spiffe://acme.internal/ns/../sa/app",
            "spiffe://acme.internal/ns//sa/app",
            "spiffe://acme.internal/ns/default?foo=bar",
            "spiffe://acme.internal/ns/default#frag",
            "spiffe://acme..internal/ns/default",
        ] {
            assert!(parse_spiffe_id(bad).is_err(), "accepted invalid {bad}");
        }
    }

    #[test]
    fn spiffe_bundles_accept_spire_mixed_use_and_reject_secrets() {
        use base64::Engine;
        use openssl::{
            bn::BigNumContext,
            ec::{EcGroup, EcKey},
            nid::Nid,
        };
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
        let spire_bundle = serde_json::json!({
            "spiffe_sequence": 1,
            "spiffe_refresh_hint": 300,
            "keys": [
                {"kty": "RSA", "use": "x509-svid", "n": "AQAB", "e": "AQAB"},
                {"kty": "EC", "crv": "P-256", "x": enc(&x), "y": enc(&y), "use": "jwt-svid", "kid": "spire-jwt-1"}
            ]
        });
        validate_spiffe_bundle(&spire_bundle).unwrap();

        let only_x509 = serde_json::json!({
            "keys": [{"kty": "RSA", "use": "x509-svid", "n": "AQAB", "e": "AQAB"}]
        });
        assert!(validate_spiffe_bundle(&only_x509).is_err());

        let with_private = serde_json::json!({
            "keys": [{"kty": "EC", "crv": "P-256", "x": enc(&x), "y": enc(&y), "d": "secret", "use": "jwt-svid", "kid": "k1"}]
        });
        assert!(validate_spiffe_bundle(&with_private).is_err());
    }
}
