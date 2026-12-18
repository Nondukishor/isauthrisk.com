//! OpenID for Verifiable Credential Issuance (`KC-OID4VC-VCI`) for IETF SD-JWT VC (`vc+sd-jwt`).
//!
//! Supported surface:
//! - Public Credential Issuer Metadata (`/.well-known/openid-credential-issuer`)
//! - Operator credential configuration CRUD (`/v1/realms/{realm_id}/oid4vci/credential-configurations`)
//! - Single-use credential offer creation (`/v1/realms/{realm_id}/oid4vci/credential-offers`) with
//!   hashed `pre-authorized_code` and optional out-of-band `tx_code` PIN
//! - OAuth 2.0 `urn:ietf:params:oauth:grant-type:pre-authorized_code` token grant issuing a
//!   short-lived credential access token and single-use `c_nonce`
//! - Nonce rotation endpoint (`POST /realms/{realm_id}/protocol/oid4vc/nonce`)
//! - Credential endpoint (`POST /realms/{realm_id}/protocol/oid4vc/credential`) verifying the
//!   holder's `openid4vci-proof+jwt` signature (ES256 or RS256), inline public JWK, audience,
//!   freshness, and single-use `c_nonce`, then minting an RS256-signed SD-JWT VC (`typ: vc+sd-jwt`)
//!   with salted SHA-256 disclosures and `cnf.jwk` holder key binding.
use crate::db::{self, DbPool, DbRow, DbTx, RowExt};
use crate::*;
use axum::{
    extract::Path,
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_entity::oid4vci_credential_configs;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk},
};
use rand::{Rng as _, RngCore as _};
use sea_orm::QueryOrder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;

/// Read a stored column; a decode failure answers `server_error` instead of panicking.
macro_rules! stored_col {
    ($row:expr, $name:literal) => {
        match $row.col($name) {
            Ok(value) => value,
            Err(_) => {
                return no_store_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "server_error"}),
                );
            }
        }
    };
}

pub(crate) const PRE_AUTH_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const FORMAT_SD_JWT_VC: &str = "vc+sd-jwt";
const PROOF_TYP: &str = "openid4vci-proof+jwt";
const ACCESS_TOKEN_TTL_SECONDS: i64 = 300;
const C_NONCE_TTL_SECONDS: i64 = 300;
const MAX_OFFER_TTL_SECONDS: i64 = 600;
const MIN_OFFER_TTL_SECONDS: i64 = 60;
const MAX_TX_CODE_ATTEMPTS: i32 = 5;
const MAX_ISSUED_PER_GRANT: i32 = 5;
const MAX_PROOF_JWT_BYTES: usize = 8192;
const PROOF_CLOCK_SKEW_SECONDS: u64 = 60;
const MIN_RSA_BITS: usize = 2048;

const RESERVED_VC_CLAIMS: &[&str] = &[
    "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "vct", "cnf", "_sd", "_sd_alg", "status",
    "...",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaimDescriptor {
    pub claim_name: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default = "default_true")]
    pub sd: bool,
}

fn default_true() -> bool {
    true
}

fn default_format() -> String {
    FORMAT_SD_JWT_VC.into()
}

fn default_ttl() -> i32 {
    3600
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpsertCredentialConfig {
    pub credential_configuration_id: String,
    #[serde(default = "default_format")]
    pub format: String,
    pub vct: String,
    #[serde(default)]
    pub claims: Vec<ClaimDescriptor>,
    #[serde(default = "default_ttl")]
    pub credential_ttl_seconds: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct CredentialConfigView {
    pub id: Uuid,
    pub realm_id: Uuid,
    pub credential_configuration_id: String,
    pub format: String,
    pub vct: String,
    pub claims: Vec<ClaimDescriptor>,
    pub credential_ttl_seconds: i32,
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateOfferRequest {
    pub user_id: Uuid,
    pub credential_configuration_id: String,
    #[serde(default)]
    pub expires_in_seconds: Option<i64>,
    #[serde(default)]
    pub tx_code_required: bool,
    #[serde(default)]
    pub tx_code_input_mode: Option<String>,
    #[serde(default)]
    pub tx_code_length: Option<usize>,
    #[serde(default)]
    pub tx_code_description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CredentialRequest {
    #[serde(default)]
    pub credential_configuration_id: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub vct: Option<String>,
    #[serde(default)]
    pub proof: Option<ProofEnvelope>,
    #[serde(default)]
    pub proofs: Option<ProofsEnvelope>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ProofEnvelope {
    pub proof_type: String,
    #[serde(default)]
    pub jwt: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ProofsEnvelope {
    #[serde(default)]
    pub jwt: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct ProofClaims {
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    aud: Value,
    iat: i64,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    nbf: Option<i64>,
    nonce: String,
}

fn valid_config_id(v: &str) -> bool {
    let bytes = v.as_bytes();
    (2..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_vct(v: &str) -> bool {
    let trimmed = v.trim();
    trimmed == v
        && (3..=256).contains(&v.len())
        && !v.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn valid_claim_name(v: &str) -> bool {
    let bytes = v.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && !RESERVED_VC_CLAIMS.contains(&v)
}

fn valid_metadata_attr(v: &str) -> bool {
    let bytes = v.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !matches!(v, "__proto__" | "constructor" | "prototype")
}

pub(crate) fn validate_config(input: &UpsertCredentialConfig) -> Result<(), ApiError> {
    if !valid_config_id(&input.credential_configuration_id) {
        return Err(invalid(
            "credential_configuration_id must be 2-64 ASCII characters ([A-Za-z0-9._-])",
        ));
    }
    if input.format != FORMAT_SD_JWT_VC {
        return Err(invalid("only format vc+sd-jwt is supported"));
    }
    if !valid_vct(&input.vct) {
        return Err(invalid(
            "vct must be a non-empty 3-256 character identifier without whitespace",
        ));
    }
    if !(60..=31_536_000).contains(&input.credential_ttl_seconds) {
        return Err(invalid(
            "credential_ttl_seconds must be between 60 and 31536000",
        ));
    }
    if input.claims.len() > 32 {
        return Err(invalid("at most 32 claim descriptors are allowed"));
    }
    let mut seen = HashSet::new();
    for claim in &input.claims {
        if !valid_claim_name(&claim.claim_name) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("invalid or reserved VC claim_name '{}'", claim.claim_name),
            ));
        }
        if !seen.insert(claim.claim_name.clone()) {
            return Err(invalid("duplicate claim_name in credential configuration"));
        }
        match claim.source.as_str() {
            "user_property" => {
                let Some(attr) = claim.attribute.as_deref() else {
                    return Err(invalid("user_property claim requires attribute"));
                };
                if !matches!(
                    attr,
                    "username" | "email" | "email_verified" | "first_name" | "last_name"
                ) {
                    return Err(invalid("unsupported user_property attribute"));
                }
            }
            "user_metadata" | "app_metadata" => {
                let Some(attr) = claim.attribute.as_deref() else {
                    return Err(invalid("metadata claim requires attribute"));
                };
                if !valid_metadata_attr(attr) {
                    return Err(invalid("invalid metadata attribute key"));
                }
            }
            "realm_roles" => {
                if claim.attribute.is_some() {
                    return Err(invalid("realm_roles claim must not set attribute"));
                }
            }
            _ => return Err(invalid("unsupported claim source")),
        }
    }
    Ok(())
}

async fn realm_tenant_checked(pool: &DbPool, realm: Uuid) -> Result<Uuid, ApiError> {
    realms::Entity::find_by_id(realm)
        .filter(realms::COLUMN.enabled.eq(true))
        .one(pool)
        .await
        .map_err(db_error)?
        .map(|r| r.tenant_id)
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))
}

fn model_to_config(r: oid4vci_credential_configs::Model) -> Result<CredentialConfigView, ApiError> {
    let claims: Vec<ClaimDescriptor> = serde_json::from_value(r.claims)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "corrupt claims".into()))?;
    Ok(CredentialConfigView {
        id: r.id,
        realm_id: r.realm_id,
        credential_configuration_id: r.credential_configuration_id,
        format: r.format,
        vct: r.vct,
        claims,
        credential_ttl_seconds: r.credential_ttl_seconds,
        enabled: r.enabled,
    })
}

fn row_to_config(r: DbRow) -> Result<CredentialConfigView, ApiError> {
    let raw_claims: Value = r.col("claims").map_err(db_error)?;
    let claims: Vec<ClaimDescriptor> = serde_json::from_value(raw_claims)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "corrupt claims".into()))?;
    Ok(CredentialConfigView {
        id: r.col("id").map_err(db_error)?,
        realm_id: r.col("realm_id").map_err(db_error)?,
        credential_configuration_id: r.col("credential_configuration_id").map_err(db_error)?,
        format: r.col("format").map_err(db_error)?,
        vct: r.col("vct").map_err(db_error)?,
        claims,
        credential_ttl_seconds: r.col("credential_ttl_seconds").map_err(db_error)?,
        enabled: r.col("enabled").map_err(db_error)?,
    })
}

pub(crate) async fn list_configs(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Vec<CredentialConfigView>>, ApiError> {
    realm_tenant_checked(&s.pool, realm).await?;
    let rows = oid4vci_credential_configs::Entity::find()
        .filter(oid4vci_credential_configs::COLUMN.realm_id.eq(realm))
        .order_by_asc(oid4vci_credential_configs::COLUMN.credential_configuration_id)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    let out: Result<Vec<_>, ApiError> = rows.into_iter().map(model_to_config).collect();
    Ok(Json(out?))
}

pub(crate) async fn create_config(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(input): Json<UpsertCredentialConfig>,
) -> Result<(StatusCode, Json<CredentialConfigView>), ApiError> {
    let tenant = realm_tenant_checked(&s.pool, realm).await?;
    validate_config(&input)?;
    let id = Uuid::new_v4();
    let claims_json =
        serde_json::to_value(&input.claims).map_err(|_| invalid("invalid claims serialization"))?;
    let row = db::raw(
        "INSERT INTO oid4vci_credential_configs(id,realm_id,tenant_id,credential_configuration_id,format,vct,claims,credential_ttl_seconds,enabled)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
         RETURNING id,realm_id,credential_configuration_id,format,vct,claims,credential_ttl_seconds,enabled",
    )
    .bind(id)
    .bind(realm)
    .bind(tenant)
    .bind(&input.credential_configuration_id)
    .bind(&input.format)
    .bind(&input.vct)
    .bind(claims_json)
    .bind(input.credential_ttl_seconds)
    .bind(input.enabled)
    .fetch_one(&s.pool)
    .await
    .map_err(db_error)?;
    audit(&s.pool, tenant, "oid4vci.config_created", id).await?;
    Ok((StatusCode::CREATED, Json(row_to_config(row)?)))
}

pub(crate) async fn update_config(
    Path((realm, config_id)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    Json(input): Json<UpsertCredentialConfig>,
) -> Result<Json<CredentialConfigView>, ApiError> {
    let tenant = realm_tenant_checked(&s.pool, realm).await?;
    if input.credential_configuration_id != config_id {
        return Err(invalid(
            "credential_configuration_id in body must match path",
        ));
    }
    validate_config(&input)?;
    let claims_json =
        serde_json::to_value(&input.claims).map_err(|_| invalid("invalid claims serialization"))?;
    let row = db::raw(
        "UPDATE oid4vci_credential_configs
         SET format=$3,vct=$4,claims=$5,credential_ttl_seconds=$6,enabled=$7,updated_at=now()
         WHERE realm_id=$1 AND credential_configuration_id=$2
         RETURNING id,realm_id,credential_configuration_id,format,vct,claims,credential_ttl_seconds,enabled",
    )
    .bind(realm)
    .bind(&config_id)
    .bind(&input.format)
    .bind(&input.vct)
    .bind(claims_json)
    .bind(input.credential_ttl_seconds)
    .bind(input.enabled)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::NOT_FOUND,
        "credential configuration not found".into(),
    ))?;
    let view = row_to_config(row)?;
    audit(&s.pool, tenant, "oid4vci.config_updated", view.id).await?;
    Ok(Json(view))
}

pub(crate) async fn delete_config(
    Path((realm, config_id)): Path<(Uuid, String)>,
    State(s): State<Shared>,
) -> Result<StatusCode, ApiError> {
    let tenant = realm_tenant_checked(&s.pool, realm).await?;
    let deleted: Option<Uuid> = db::raw(
        "DELETE FROM oid4vci_credential_configs WHERE realm_id=$1 AND credential_configuration_id=$2 RETURNING id",
    )
    .bind(realm)
    .bind(&config_id)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?;
    let Some(id) = deleted else {
        return Err((
            StatusCode::NOT_FOUND,
            "credential configuration not found".into(),
        ));
    };
    audit(&s.pool, tenant, "oid4vci.config_deleted", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn tx_code_digest(offer_id: Uuid, code: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(format!("oid4vci-tx-code:v1:{offer_id}:").as_bytes());
    hasher.update(code.as_bytes());
    hasher.finalize().to_vec()
}

fn generate_tx_code(mode: &str, len: usize) -> String {
    const DIGITS: &[u8] = b"0123456789";
    const ALNUM: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let alphabet = if mode == "numeric" { DIGITS } else { ALNUM };
    let mut rng = rand::rngs::OsRng;
    (0..len)
        .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
        .collect()
}

pub(crate) async fn create_offer(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(req): Json<CreateOfferRequest>,
) -> Result<(StatusCode, Response), ApiError> {
    let tenant = realm_tenant_checked(&s.pool, realm).await?;
    let ttl = req.expires_in_seconds.unwrap_or(300);
    if !(MIN_OFFER_TTL_SECONDS..=MAX_OFFER_TTL_SECONDS).contains(&ttl) {
        return Err(invalid("expires_in_seconds must be between 60 and 600"));
    }
    let config_row = oid4vci_credential_configs::Entity::find()
        .filter(oid4vci_credential_configs::COLUMN.realm_id.eq(realm))
        .filter(
            oid4vci_credential_configs::COLUMN
                .credential_configuration_id
                .eq(&req.credential_configuration_id),
        )
        .filter(oid4vci_credential_configs::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((
            StatusCode::NOT_FOUND,
            "enabled credential configuration not found".into(),
        ))?;
    let config_pk = config_row.id;
    let user_ok = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.realm_id.eq(realm))
        .filter(users::COLUMN.id.eq(req.user_id))
        .filter(users::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if !user_ok {
        return Err((
            StatusCode::NOT_FOUND,
            "enabled user not found in realm".into(),
        ));
    }
    if flows::gate(&s.pool, realm, tenant, req.user_id, flows::LOA2).await? != flows::Gate::Open {
        return Err(invalid(
            "user has pending required actions in realm and cannot receive credential offers",
        ));
    }

    let offer_id = Uuid::new_v4();
    let pre_auth_code = oauth::opaque();
    let pre_auth_hash = oauth::digest(&pre_auth_code);

    let (tx_code_plain, tx_hash, tx_mode, tx_len, tx_desc) = if req.tx_code_required {
        let mode = req
            .tx_code_input_mode
            .unwrap_or_else(|| "numeric".to_owned());
        if !matches!(mode.as_str(), "numeric" | "text") {
            return Err(invalid("tx_code_input_mode must be numeric or text"));
        }
        let len = req.tx_code_length.unwrap_or(6);
        if !(4..=16).contains(&len) {
            return Err(invalid("tx_code_length must be between 4 and 16"));
        }
        let desc = req
            .tx_code_description
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_owned);
        if desc
            .as_deref()
            .is_some_and(|d| d.chars().count() > 256 || d.chars().any(char::is_control))
        {
            return Err(invalid("invalid tx_code_description"));
        }
        let code = generate_tx_code(&mode, len);
        let hash = tx_code_digest(offer_id, &code);
        (Some(code), Some(hash), Some(mode), Some(len as i32), desc)
    } else {
        if req.tx_code_input_mode.is_some()
            || req.tx_code_length.is_some()
            || req.tx_code_description.is_some()
        {
            return Err(invalid(
                "tx_code parameters are allowed only when tx_code_required is true",
            ));
        }
        (None, None, None, None, None)
    };

    db::raw(
        "INSERT INTO oid4vci_offers(id,realm_id,tenant_id,user_id,config_id,pre_auth_code_hash,tx_code_hash,tx_code_input_mode,tx_code_length,tx_code_description,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()+make_interval(secs=>$11))",
    )
    .bind(offer_id)
    .bind(realm)
    .bind(tenant)
    .bind(req.user_id)
    .bind(config_pk)
    .bind(pre_auth_hash)
    .bind(tx_hash)
    .bind(&tx_mode)
    .bind(tx_len)
    .bind(&tx_desc)
    .bind(ttl as f64)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;

    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("operator".to_owned()),
        actor_id: Set(None),
        action: Set("oid4vci.offer_created".to_owned()),
        resource_id: Set(Some(offer_id)),
        details: Set(json!({
            "realm_id": realm,
            "user_id": req.user_id,
            "credential_configuration_id": req.credential_configuration_id,
            "tx_code_required": req.tx_code_required,
            "expires_in_seconds": ttl,
        })),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;

    let issuer = s.oidc.issuer(realm);
    let mut grant_obj = json!({
        "pre-authorized_code": pre_auth_code,
    });
    if let (Some(mode), Some(len)) = (&tx_mode, tx_len) {
        let mut tx_meta = json!({
            "input_mode": mode,
            "length": len,
        });
        if let Some(desc) = &tx_desc {
            tx_meta["description"] = json!(desc);
        }
        grant_obj["tx_code"] = tx_meta;
    }
    let credential_offer = json!({
        "credential_issuer": issuer,
        "credential_configuration_ids": [req.credential_configuration_id],
        "grants": {
            PRE_AUTH_GRANT_TYPE: grant_obj,
        }
    });
    let encoded_offer = urlencoding::encode(&credential_offer.to_string()).into_owned();
    let offer_uri = format!("openid-credential-offer://?credential_offer={encoded_offer}");
    let mut body = json!({
        "offer_id": offer_id,
        "credential_offer": credential_offer,
        "credential_offer_uri": offer_uri,
        "expires_in": ttl,
    });
    if let Some(pin) = tx_code_plain {
        body["tx_code"] = json!(pin);
    }
    Ok((
        StatusCode::CREATED,
        no_store_json(StatusCode::CREATED, body),
    ))
}

fn no_store_json(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    resp
}

pub(crate) async fn issuer_metadata(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    realm_tenant_checked(&s.pool, realm).await?;
    oidc::ensure_key(&s.pool, &s.oidc, realm).await?;
    let issuer = s.oidc.issuer(realm);
    let back = s.oidc.backchannel_issuer(realm, &headers);
    let rows = oid4vci_credential_configs::Entity::find()
        .filter(oid4vci_credential_configs::COLUMN.realm_id.eq(realm))
        .filter(oid4vci_credential_configs::COLUMN.enabled.eq(true))
        .order_by_asc(oid4vci_credential_configs::COLUMN.credential_configuration_id)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    let mut supported = Map::new();
    for r in rows {
        let cfg = model_to_config(r)?;
        let mut claims_meta = Map::new();
        for c in &cfg.claims {
            claims_meta.insert(
                c.claim_name.clone(),
                json!({
                    "mandatory": !c.sd,
                    "selective_disclosure": c.sd,
                }),
            );
        }
        supported.insert(
            cfg.credential_configuration_id,
            json!({
                "format": cfg.format,
                "vct": cfg.vct,
                "cryptographic_binding_methods_supported": ["jwk"],
                "credential_signing_alg_values_supported": ["RS256"],
                "proof_types_supported": {
                    "jwt": {
                        "proof_signing_alg_values_supported": ["ES256", "RS256"]
                    }
                },
                "claims": claims_meta,
            }),
        );
    }
    let metadata = json!({
        "credential_issuer": issuer,
        "authorization_servers": [issuer],
        "credential_endpoint": format!("{back}/protocol/oid4vc/credential"),
        "nonce_endpoint": format!("{back}/protocol/oid4vc/nonce"),
        "credential_configurations_supported": supported,
    });
    Ok(no_store_json(StatusCode::OK, metadata))
}

pub(crate) async fn token_grant(
    s: &AppState,
    realm_id: Uuid,
    headers: &HeaderMap,
    q: &oauth::TokenRequest,
) -> Result<Json<oauth::TokenResponse>, ApiError> {
    let oauth_err = |code: &'static str| -> ApiError { (StatusCode::BAD_REQUEST, code.into()) };
    if q.code.is_some()
        || q.redirect_uri.is_some()
        || q.code_verifier.is_some()
        || q.refresh_token.is_some()
        || q.device_code.is_some()
        || q.auth_req_id.is_some()
        || q.subject_token.is_some()
    {
        return Err(oauth_err("invalid_request"));
    }
    if headers.get("dpop").is_some() {
        return Err(oauth_err("invalid_dpop_proof"));
    }

    let bound_client_id = if !q.client_id.trim().is_empty() {
        let client = db::raw(
            "SELECT c.id,r.tenant_id,c.client_type,c.secret_hash,c.jwks
             FROM oauth_clients c JOIN realms r ON r.id=c.realm_id
             WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled",
        )
        .bind(realm_id)
        .bind(&q.client_id)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| oauth_err("invalid_client"))?;
        oauth::authenticate_client_for_oid4vci(s, realm_id, &client, headers, q).await?;
        Some(q.client_id.clone())
    } else if headers.get(AUTHORIZATION).is_some()
        || q.client_secret.is_some()
        || q.client_assertion.is_some()
        || q.client_assertion_type.is_some()
    {
        return Err(oauth_err("invalid_client"));
    } else {
        None
    };

    let pre_auth_code = q
        .pre_authorized_code
        .as_deref()
        .filter(|c| c.len() == 96 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| oauth_err("invalid_grant"))?;

    let tx = s.pool.begin().await.map_err(db_error)?;
    let offer = db::raw(
        "SELECT o.id,o.tenant_id,o.user_id,o.config_id,o.tx_code_hash,o.failed_attempts,
                o.consumed_at,o.expires_at > now() AS fresh,u.enabled AS user_enabled,
                c.enabled AS cfg_enabled,c.credential_configuration_id,c.format,c.vct
         FROM oid4vci_offers o
         JOIN realms r ON r.id=o.realm_id AND r.tenant_id=o.tenant_id AND r.enabled
         JOIN users u ON u.tenant_id=o.tenant_id AND u.realm_id=o.realm_id AND u.id=o.user_id
         JOIN oid4vci_credential_configs c ON c.realm_id=o.realm_id AND c.id=o.config_id
         WHERE o.pre_auth_code_hash=$1 AND o.realm_id=$2
         FOR UPDATE OF o",
    )
    .bind(oauth::digest(pre_auth_code))
    .bind(realm_id)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| oauth_err("invalid_grant"))?;

    let offer_id: Uuid = offer.col("id").map_err(db_error)?;
    let consumed: Option<chrono::DateTime<chrono::Utc>> =
        offer.col("consumed_at").map_err(db_error)?;
    let fresh: bool = offer.col("fresh").map_err(db_error)?;
    let failed_attempts: i32 = offer.col("failed_attempts").map_err(db_error)?;
    let user_enabled: bool = offer.col("user_enabled").map_err(db_error)?;
    let cfg_enabled: bool = offer.col("cfg_enabled").map_err(db_error)?;
    if consumed.is_some()
        || !fresh
        || failed_attempts >= MAX_TX_CODE_ATTEMPTS
        || !user_enabled
        || !cfg_enabled
    {
        return Err(oauth_err("invalid_grant"));
    }

    let expected_tx_hash: Option<Vec<u8>> = offer.col("tx_code_hash").map_err(db_error)?;
    match (&expected_tx_hash, q.tx_code.as_deref()) {
        (Some(expected), Some(supplied)) if !supplied.is_empty() && supplied.len() <= 32 => {
            let actual = tx_code_digest(offer_id, supplied);
            if !bool::from(actual.ct_eq(expected)) {
                let next_attempts = failed_attempts.saturating_add(1);
                db::raw(
                    "UPDATE oid4vci_offers
                     SET failed_attempts=$2,
                         consumed_at=CASE WHEN $2 >= $3 THEN COALESCE(consumed_at, now()) ELSE consumed_at END
                     WHERE id=$1",
                )
                .bind(offer_id)
                .bind(next_attempts)
                .bind(MAX_TX_CODE_ATTEMPTS)
                .execute(&tx)
                .await
                .map_err(db_error)?;
                tx.commit().await.map_err(db_error)?;
                return Err(oauth_err("invalid_grant"));
            }
        }
        (Some(_), _) => return Err(oauth_err("invalid_request")),
        (None, Some(_)) => return Err(oauth_err("invalid_request")),
        (None, None) => {}
    }

    let tenant: Uuid = offer.col("tenant_id").map_err(db_error)?;
    let user_id: Uuid = offer.col("user_id").map_err(db_error)?;
    if flows::gate(&s.pool, realm_id, tenant, user_id, flows::LOA2)
        .await
        .map_err(|_| oauth_err("invalid_grant"))?
        != flows::Gate::Open
    {
        return Err(oauth_err("invalid_grant"));
    }

    db::raw("UPDATE oid4vci_offers SET consumed_at=now() WHERE id=$1")
        .bind(offer_id)
        .execute(&tx)
        .await
        .map_err(db_error)?;

    let config_pk: Uuid = offer.col("config_id").map_err(db_error)?;
    let cfg_id: String = offer.col("credential_configuration_id").map_err(db_error)?;
    let cfg_format: String = offer.col("format").map_err(db_error)?;
    let cfg_vct: String = offer.col("vct").map_err(db_error)?;

    let access_token = oauth::opaque();
    let c_nonce = oauth::opaque();
    let grant_id = Uuid::new_v4();
    db::raw(
        "INSERT INTO oid4vci_grants(id,token_hash,realm_id,tenant_id,user_id,config_id,offer_id,client_id,c_nonce_hash,c_nonce_expires_at,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,now()+make_interval(secs=>$10),now()+make_interval(secs=>$11))",
    )
    .bind(grant_id)
    .bind(oauth::digest(&access_token))
    .bind(realm_id)
    .bind(tenant)
    .bind(user_id)
    .bind(config_pk)
    .bind(offer_id)
    .bind(&bound_client_id)
    .bind(oauth::digest(&c_nonce))
    .bind(C_NONCE_TTL_SECONDS as f64)
    .bind(ACCESS_TOKEN_TTL_SECONDS as f64)
    .execute(&tx)
    .await
    .map_err(db_error)?;

    audit_user(
        &tx,
        tenant,
        user_id,
        "oid4vci.token_issued",
        grant_id,
        json!({
            "realm_id": realm_id,
            "offer_id": offer_id,
            "credential_configuration_id": cfg_id,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(oauth::TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS as u64,
        refresh_token: None,
        issued_token_type: None,
        scope: String::new(),
        id_token: None,
        c_nonce: Some(c_nonce),
        c_nonce_expires_in: Some(C_NONCE_TTL_SECONDS as u64),
        authorization_details: Some(json!([{
            "type": "openid_credential",
            "credential_configuration_id": cfg_id,
            "format": cfg_format,
            "vct": cfg_vct,
        }])),
    }))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    if headers.get_all(AUTHORIZATION).iter().count() != 1 {
        return None;
    }
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| t.len() == 96 && t.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub(crate) async fn nonce_endpoint(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = bearer_token(&headers) else {
        return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"}));
    };
    let fresh_nonce = oauth::opaque();
    let updated = db::raw(
        "UPDATE oid4vci_grants g
         SET c_nonce_hash=$3, c_nonce_expires_at=now()+make_interval(secs=>$4)
         FROM realms r, users u, oid4vci_credential_configs c
         WHERE g.token_hash=$1 AND g.realm_id=$2
           AND g.revoked_at IS NULL AND g.expires_at > now() AND g.issued_count < $5
           AND r.id=g.realm_id AND r.tenant_id=g.tenant_id AND r.enabled
           AND u.tenant_id=g.tenant_id AND u.realm_id=g.realm_id AND u.id=g.user_id AND u.enabled
           AND c.realm_id=g.realm_id AND c.id=g.config_id AND c.enabled",
    )
    .bind(oauth::digest(token))
    .bind(realm)
    .bind(oauth::digest(&fresh_nonce))
    .bind(C_NONCE_TTL_SECONDS as f64)
    .bind(MAX_ISSUED_PER_GRANT)
    .execute(&s.pool)
    .await;
    match updated {
        Ok(1) => no_store_json(
            StatusCode::OK,
            json!({
                "c_nonce": fresh_nonce,
                "c_nonce_expires_in": C_NONCE_TTL_SECONDS,
            }),
        ),
        Ok(_) => no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"})),
        Err(_) => no_store_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "server_error"}),
        ),
    }
}

/// Validates an `openid4vci-proof+jwt` compact JWS and returns `(canonical_holder_jwk, nonce)`.
pub(crate) fn verify_key_binding_proof(
    jwt_compact: &str,
    allowed_audiences: &[String],
    expected_client_id: Option<&str>,
    now_unix: i64,
) -> Result<(Value, String), &'static str> {
    if jwt_compact.is_empty() || jwt_compact.len() > MAX_PROOF_JWT_BYTES {
        return Err("proof jwt size out of bounds");
    }
    let parts: Vec<&str> = jwt_compact.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err("proof jwt must have three segments");
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| "malformed proof header")?;
    let header_val: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| "unparseable proof header")?;
    let header_obj = header_val
        .as_object()
        .ok_or("proof header must be an object")?;
    if header_obj.get("typ").and_then(Value::as_str) != Some(PROOF_TYP) {
        return Err("proof typ must be openid4vci-proof+jwt");
    }
    for forbidden in ["jku", "x5u", "x5c", "crit", "kid"] {
        if header_obj.contains_key(forbidden) {
            return Err("proof must bind an inline public jwk without external key references");
        }
    }
    let alg = match header_obj.get("alg").and_then(Value::as_str) {
        Some("ES256") => Algorithm::ES256,
        Some("RS256") => Algorithm::RS256,
        _ => return Err("proof alg must be ES256 or RS256"),
    };
    let raw_jwk = header_obj
        .get("jwk")
        .ok_or("proof header missing inline jwk")?;
    let jwk_obj = raw_jwk.as_object().ok_or("proof jwk must be an object")?;
    for secret_field in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        if jwk_obj.contains_key(secret_field) {
            return Err("proof jwk must not contain private or symmetric key material");
        }
    }
    let parsed_jwk: Jwk = serde_json::from_value(raw_jwk.clone()).map_err(|_| "invalid jwk")?;
    let canonical_jwk = match (&parsed_jwk.algorithm, alg) {
        (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES256)
            if ec.curve == EllipticCurve::P256 =>
        {
            let x_bytes = URL_SAFE_NO_PAD
                .decode(&ec.x)
                .map_err(|_| "invalid EC x coordinate")?;
            let y_bytes = URL_SAFE_NO_PAD
                .decode(&ec.y)
                .map_err(|_| "invalid EC y coordinate")?;
            if x_bytes.len() != 32 || y_bytes.len() != 32 {
                return Err("P-256 coordinates must be 32 bytes");
            }
            json!({
                "crv": "P-256",
                "kty": "EC",
                "x": ec.x,
                "y": ec.y,
            })
        }
        (AlgorithmParameters::RSA(rsa), Algorithm::RS256) => {
            let n_bytes = URL_SAFE_NO_PAD
                .decode(&rsa.n)
                .map_err(|_| "invalid RSA modulus")?;
            let e_bytes = URL_SAFE_NO_PAD
                .decode(&rsa.e)
                .map_err(|_| "invalid RSA exponent")?;
            let bits = n_bytes.iter().skip_while(|b| **b == 0).count() * 8;
            if bits < MIN_RSA_BITS {
                return Err("RSA holder key must be at least 2048 bits");
            }
            if e_bytes.is_empty() || e_bytes.len() > 8 || (e_bytes[e_bytes.len() - 1] & 1) == 0 {
                return Err("invalid RSA public exponent");
            }
            let mut exp_val = 0u64;
            for b in &e_bytes {
                exp_val = (exp_val << 8) | u64::from(*b);
            }
            if exp_val < 65_537 {
                return Err("RSA public exponent too small");
            }
            json!({
                "e": rsa.e,
                "kty": "RSA",
                "n": rsa.n,
            })
        }
        _ => return Err("proof jwk key type does not match proof alg"),
    };

    let decoding_key = DecodingKey::from_jwk(&parsed_jwk).map_err(|_| "unusable proof jwk")?;
    let mut validation = Validation::new(alg);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.validate_nbf = false;
    let claims = decode::<ProofClaims>(jwt_compact, &decoding_key, &validation)
        .map_err(|_| "proof signature verification failed")?
        .claims;

    let aud_ok = match &claims.aud {
        Value::String(s) => allowed_audiences.iter().any(|a| a == s),
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .any(|s| allowed_audiences.iter().any(|a| a == s)),
        _ => false,
    };
    if !aud_ok {
        return Err("proof aud must match credential_issuer");
    }
    if now_unix.abs_diff(claims.iat) > PROOF_CLOCK_SKEW_SECONDS {
        return Err("proof iat outside allowed clock skew");
    }
    if let Some(exp) = claims.exp
        && (exp <= now_unix || exp - claims.iat > 300)
    {
        return Err("proof exp invalid or exceeds 300s");
    }
    if let Some(nbf) = claims.nbf
        && nbf > now_unix + (PROOF_CLOCK_SKEW_SECONDS as i64)
    {
        return Err("proof nbf is in the future");
    }
    if let Some(expected_iss) = expected_client_id
        && claims.iss.as_deref() != Some(expected_iss)
    {
        return Err("proof iss must match authenticated client_id");
    }
    if claims.nonce.len() < 16 || claims.nonce.len() > 256 || !claims.nonce.is_ascii() {
        return Err("proof nonce invalid");
    }
    Ok((canonical_jwk, claims.nonce))
}

/// Builds an RFC 9901 selective disclosure `(disclosure_b64url, sha256_digest_b64url)`.
pub(crate) fn build_sd_disclosure(
    salt: &str,
    claim_name: &str,
    claim_value: &Value,
) -> Result<(String, String), &'static str> {
    let arr = json!([salt, claim_name, claim_value]);
    let raw = serde_json::to_vec(&arr).map_err(|_| "disclosure serialization failed")?;
    let disclosure = URL_SAFE_NO_PAD.encode(raw);
    let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(disclosure.as_bytes()));
    Ok((disclosure, digest))
}

fn random_salt() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

async fn rotate_nonce_on_proof_error(tx: DbTx, grant_id: Uuid) -> Response {
    let fresh_nonce = oauth::opaque();
    let _ = db::raw(
        "UPDATE oid4vci_grants
         SET c_nonce_hash=$2, c_nonce_expires_at=now()+make_interval(secs=>$3)
         WHERE id=$1",
    )
    .bind(grant_id)
    .bind(oauth::digest(&fresh_nonce))
    .bind(C_NONCE_TTL_SECONDS as f64)
    .execute(&tx)
    .await;
    let _ = tx.commit().await;
    no_store_json(
        StatusCode::BAD_REQUEST,
        json!({
            "error": "invalid_proof",
            "c_nonce": fresh_nonce,
            "c_nonce_expires_in": C_NONCE_TTL_SECONDS,
        }),
    )
}

pub(crate) async fn credential(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    let Some(token) = bearer_token(&headers) else {
        return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"}));
    };
    if body_bytes.len() > 32768 {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_credential_request"}),
        );
    }
    let Ok(req) = serde_json::from_slice::<CredentialRequest>(&body_bytes) else {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_credential_request"}),
        );
    };

    let (kid, seed) = match oidc::active_signing_key(&s.pool, &s.oidc, realm).await {
        Ok(pair) => pair,
        Err((StatusCode::NOT_FOUND, _)) => {
            return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"}));
        }
        Err(_) => {
            return no_store_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "server_error"}),
            );
        }
    };

    let tx = match s.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            return no_store_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "server_error"}),
            );
        }
    };
    let grant_row = match db::raw(
        "SELECT g.id,g.tenant_id,g.user_id,g.config_id,g.offer_id,g.client_id,g.c_nonce_hash,
                g.c_nonce_expires_at > now() AS nonce_fresh,g.issued_count,
                c.credential_configuration_id,c.format,c.vct,c.claims,c.credential_ttl_seconds
         FROM oid4vci_grants g
         JOIN realms r ON r.id=g.realm_id AND r.tenant_id=g.tenant_id AND r.enabled
         JOIN users u ON u.tenant_id=g.tenant_id AND u.realm_id=g.realm_id AND u.id=g.user_id AND u.enabled
         JOIN oid4vci_credential_configs c ON c.realm_id=g.realm_id AND c.id=g.config_id AND c.enabled
         WHERE g.token_hash=$1 AND g.realm_id=$2
           AND g.revoked_at IS NULL AND g.expires_at > now()
         FOR UPDATE OF g",
    )
    .bind(oauth::digest(token))
    .bind(realm)
    .fetch_optional(&tx)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"}));
        }
        Err(_) => {
            return no_store_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "server_error"}),
            );
        }
    };

    let issued_count: i32 = stored_col!(grant_row, "issued_count");
    if issued_count >= MAX_ISSUED_PER_GRANT {
        return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"}));
    }

    let grant_id: Uuid = stored_col!(grant_row, "id");
    let tenant: Uuid = stored_col!(grant_row, "tenant_id");
    let user_id: Uuid = stored_col!(grant_row, "user_id");
    let offer_id: Uuid = stored_col!(grant_row, "offer_id");
    let config_pk: Uuid = stored_col!(grant_row, "config_id");
    let bound_client: Option<String> = stored_col!(grant_row, "client_id");
    let c_nonce_hash: Vec<u8> = stored_col!(grant_row, "c_nonce_hash");
    let nonce_fresh: bool = stored_col!(grant_row, "nonce_fresh");
    let cfg_id: String = stored_col!(grant_row, "credential_configuration_id");
    let cfg_vct: String = stored_col!(grant_row, "vct");
    let cfg_ttl: i32 = stored_col!(grant_row, "credential_ttl_seconds");
    let raw_claims: Value = stored_col!(grant_row, "claims");
    let Ok(claim_descriptors) = serde_json::from_value::<Vec<ClaimDescriptor>>(raw_claims) else {
        return no_store_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "server_error"}),
        );
    };

    if flows::gate(&s.pool, realm, tenant, user_id, flows::LOA2).await != Ok(flows::Gate::Open) {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "credential_request_denied"}),
        );
    }

    // Validate requested credential configuration / format / vct.
    if req.credential_configuration_id.is_none() && (req.format.is_none() || req.vct.is_none()) {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_credential_request"}),
        );
    }
    if req.credential_configuration_id.is_some() && (req.format.is_some() || req.vct.is_some()) {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_credential_request"}),
        );
    }
    if let Some(fmt) = req.format.as_deref()
        && fmt != FORMAT_SD_JWT_VC
    {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "unsupported_credential_format"}),
        );
    }
    if let Some(requested_cfg) = req.credential_configuration_id.as_deref()
        && requested_cfg != cfg_id
    {
        let exists_in_realm: bool = db::raw(
            "SELECT EXISTS(SELECT 1 FROM oid4vci_credential_configs WHERE realm_id=$1 AND credential_configuration_id=$2 AND enabled)",
        )
        .bind(realm)
        .bind(requested_cfg)
        .fetch_scalar_one(&tx)
        .await
        .unwrap_or(false);
        let code = if exists_in_realm {
            "credential_request_denied"
        } else {
            "unsupported_credential_type"
        };
        return no_store_json(StatusCode::BAD_REQUEST, json!({"error": code}));
    }
    if let Some(requested_vct) = req.vct.as_deref()
        && requested_vct != cfg_vct
    {
        let exists_in_realm: bool = db::raw(
            "SELECT EXISTS(SELECT 1 FROM oid4vci_credential_configs WHERE realm_id=$1 AND vct=$2 AND enabled)",
        )
        .bind(realm)
        .bind(requested_vct)
        .fetch_scalar_one(&tx)
        .await
        .unwrap_or(false);
        let code = if exists_in_realm {
            "credential_request_denied"
        } else {
            "unsupported_credential_type"
        };
        return no_store_json(StatusCode::BAD_REQUEST, json!({"error": code}));
    }

    // Extract single proof JWT from `proof` or `proofs.jwt`.
    let proof_jwt = match (&req.proof, &req.proofs) {
        (Some(_), Some(_)) | (None, None) => None,
        (Some(p), None) if p.proof_type == "jwt" => p.jwt.as_deref(),
        (None, Some(ps)) => ps
            .jwt
            .as_ref()
            .filter(|list| list.len() == 1)
            .and_then(|list| list.first().map(String::as_str)),
        _ => None,
    };

    let Some(proof_jwt) = proof_jwt else {
        return rotate_nonce_on_proof_error(tx, grant_id).await;
    };

    let audiences = vec![
        s.oidc.issuer(realm),
        s.oidc.backchannel_issuer(realm, &headers),
    ];
    let now_unix = chrono::Utc::now().timestamp();
    let Ok((holder_jwk, proof_nonce)) =
        verify_key_binding_proof(proof_jwt, &audiences, bound_client.as_deref(), now_unix)
    else {
        return rotate_nonce_on_proof_error(tx, grant_id).await;
    };

    let supplied_nonce_hash = oauth::digest(&proof_nonce);
    if !nonce_fresh || !bool::from(supplied_nonce_hash.ct_eq(&c_nonce_hash)) {
        return rotate_nonce_on_proof_error(tx, grant_id).await;
    }

    let nonce_recorded = db::raw(
        "INSERT INTO oid4vci_used_nonces(nonce_hash,realm_id,expires_at)
         VALUES($1,$2,now()+interval '15 minutes')
         ON CONFLICT DO NOTHING",
    )
    .bind(&supplied_nonce_hash)
    .bind(realm)
    .execute(&tx)
    .await;
    let Ok(res) = nonce_recorded else {
        return no_store_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "server_error"}),
        );
    };
    if res != 1 {
        return rotate_nonce_on_proof_error(tx, grant_id).await;
    }

    // Load subject profile & roles from the realm-isolated user row.
    let user_row = match users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.realm_id.eq(realm))
        .filter(users::COLUMN.id.eq(user_id))
        .filter(users::COLUMN.enabled.eq(true))
        .one(&tx)
        .await
    {
        Ok(Some(r)) => r,
        _ => return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"})),
    };
    let username = user_row.username;
    let email = user_row.email;
    let email_verified = user_row.email_verified;
    let first_name = user_row.first_name;
    let last_name = user_row.last_name;
    let user_metadata = user_row.user_metadata;
    let app_metadata = user_row.app_metadata;
    let roles: Vec<String> = db::raw(
        "SELECT r.name FROM roles r WHERE r.tenant_id=$1 AND r.realm_id=$2 AND user_has_role($1,$3,r.id) ORDER BY r.name",
    )
    .bind(tenant)
    .bind(realm)
    .bind(user_id)
    .fetch_scalar_all(&tx)
    .await
    .unwrap_or_default();

    let mut plain_claims = Map::new();
    let mut disclosures = Vec::new();
    let mut sd_digests = Vec::new();

    for desc in &claim_descriptors {
        let val = match desc.source.as_str() {
            "user_property" => match desc.attribute.as_deref() {
                Some("username") => Some(json!(username)),
                Some("email") => email.as_ref().map(|v| json!(v)),
                Some("email_verified") => Some(json!(email_verified)),
                Some("first_name") => first_name.as_ref().map(|v| json!(v)),
                Some("last_name") => last_name.as_ref().map(|v| json!(v)),
                _ => None,
            },
            "user_metadata" => desc
                .attribute
                .as_deref()
                .and_then(|k| user_metadata.get(k))
                .filter(|v| !v.is_null())
                .cloned(),
            "app_metadata" => desc
                .attribute
                .as_deref()
                .and_then(|k| app_metadata.get(k))
                .filter(|v| !v.is_null())
                .cloned(),
            "realm_roles" => Some(json!(roles)),
            _ => None,
        };
        let Some(val) = val else {
            continue;
        };
        if desc.sd {
            let salt = random_salt();
            let Ok((disc, digest)) = build_sd_disclosure(&salt, &desc.claim_name, &val) else {
                return no_store_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "server_error"}),
                );
            };
            disclosures.push(disc);
            sd_digests.push(digest);
        } else {
            plain_claims.insert(desc.claim_name.clone(), val);
        }
    }
    sd_digests.sort();

    let exp = now_unix + i64::from(cfg_ttl.max(60));
    let mut vc_payload = Map::new();
    vc_payload.insert("iss".into(), json!(s.oidc.issuer(realm)));
    vc_payload.insert("sub".into(), json!(user_id.to_string()));
    vc_payload.insert("vct".into(), json!(cfg_vct));
    vc_payload.insert("iat".into(), json!(now_unix));
    vc_payload.insert("nbf".into(), json!(now_unix));
    vc_payload.insert("exp".into(), json!(exp));
    vc_payload.insert("cnf".into(), json!({ "jwk": holder_jwk }));
    vc_payload.insert("_sd_alg".into(), json!("sha-256"));
    vc_payload.insert("_sd".into(), json!(sd_digests));
    for (k, v) in plain_claims {
        if !RESERVED_VC_CLAIMS.contains(&k.as_str()) {
            vc_payload.insert(k, v);
        }
    }

    let mut header = Header::new(Algorithm::RS256);
    header.typ = Some(FORMAT_SD_JWT_VC.to_owned());
    header.kid = Some(kid);
    let Ok(issuer_jwt) = encode(
        &header,
        &Value::Object(vc_payload),
        &EncodingKey::from_rsa_der(&seed),
    ) else {
        return no_store_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "server_error"}),
        );
    };

    let mut sd_jwt = issuer_jwt;
    sd_jwt.push('~');
    for disc in &disclosures {
        sd_jwt.push_str(disc);
        sd_jwt.push('~');
    }

    let next_nonce = oauth::opaque();
    if db::raw(
        "UPDATE oid4vci_grants
         SET c_nonce_hash=$2,
             c_nonce_expires_at=now()+make_interval(secs=>$3),
             issued_count=issued_count+1
         WHERE id=$1",
    )
    .bind(grant_id)
    .bind(oauth::digest(&next_nonce))
    .bind(C_NONCE_TTL_SECONDS as f64)
    .execute(&tx)
    .await
    .is_err()
    {
        return no_store_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "server_error"}),
        );
    }

    if audit_user(
        &tx,
        tenant,
        user_id,
        "oid4vci.credential_issued",
        grant_id,
        json!({
            "realm_id": realm,
            "offer_id": offer_id,
            "config_id": config_pk,
            "credential_configuration_id": cfg_id,
            "vct": cfg_vct,
            "sd_claim_count": disclosures.len(),
        }),
    )
    .await
    .is_err()
        || tx.commit().await.is_err()
    {
        return no_store_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "server_error"}),
        );
    }

    no_store_json(
        StatusCode::OK,
        json!({
            "format": FORMAT_SD_JWT_VC,
            "credential": sd_jwt,
            "c_nonce": next_nonce,
            "c_nonce_expires_in": C_NONCE_TTL_SECONDS,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_reserved_claims_and_bad_sources() {
        let good = UpsertCredentialConfig {
            credential_configuration_id: "employee-id".into(),
            format: "vc+sd-jwt".into(),
            vct: "https://credentials.example.com/employee".into(),
            claims: vec![
                ClaimDescriptor {
                    claim_name: "email".into(),
                    source: "user_property".into(),
                    attribute: Some("email".into()),
                    sd: true,
                },
                ClaimDescriptor {
                    claim_name: "department".into(),
                    source: "app_metadata".into(),
                    attribute: Some("department".into()),
                    sd: false,
                },
            ],
            credential_ttl_seconds: 3600,
            enabled: true,
        };
        assert!(validate_config(&good).is_ok());

        for reserved in ["iss", "sub", "vct", "cnf", "_sd", "_sd_alg"] {
            let bad = UpsertCredentialConfig {
                claims: vec![ClaimDescriptor {
                    claim_name: reserved.into(),
                    source: "user_property".into(),
                    attribute: Some("username".into()),
                    sd: true,
                }],
                ..UpsertCredentialConfig {
                    credential_configuration_id: "emp".into(),
                    format: "vc+sd-jwt".into(),
                    vct: "urn:example:emp".into(),
                    claims: vec![],
                    credential_ttl_seconds: 3600,
                    enabled: true,
                }
            };
            assert!(validate_config(&bad).is_err());
        }
    }

    #[test]
    fn sd_disclosure_matches_rfc9901_sha256_over_ascii_disclosure() {
        let (disc, digest) =
            build_sd_disclosure("_26bc4LT-ac6q2KI6cBW5es", "family_name", &json!("Möbius"))
                .unwrap();
        let expected_digest = URL_SAFE_NO_PAD.encode(Sha256::digest(disc.as_bytes()));
        assert_eq!(digest, expected_digest);
        let decoded: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(disc).unwrap()).unwrap();
        assert_eq!(
            decoded,
            json!(["_26bc4LT-ac6q2KI6cBW5es", "family_name", "Möbius"])
        );
    }

    #[test]
    fn proof_verification_accepts_valid_rsa_and_rejects_private_or_alg_none() {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let priv_der = rsa.private_key_to_der().unwrap();
        let n = URL_SAFE_NO_PAD.encode(rsa.n().to_vec());
        let e = URL_SAFE_NO_PAD.encode(rsa.e().to_vec());
        let pub_jwk = json!({"kty": "RSA", "n": n, "e": e});
        let now = 1_700_000_000i64;

        let make_jwt = |hdr: Value, payload: Value| -> String {
            let signing_input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap()),
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
            );
            let pkey = openssl::pkey::PKey::private_key_from_der(&priv_der).unwrap();
            let mut signer =
                openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &pkey).unwrap();
            signer.update(signing_input.as_bytes()).unwrap();
            let sig = signer.sign_to_vec().unwrap();
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
        };

        let valid_jwt = make_jwt(
            json!({"alg": "RS256", "typ": "openid4vci-proof+jwt", "jwk": pub_jwk}),
            json!({"aud": "https://id.example/realms/r1", "iat": now, "nonce": "0123456789abcdef0123456789abcdef"}),
        );
        let (canonical, nonce) = verify_key_binding_proof(
            &valid_jwt,
            &["https://id.example/realms/r1".into()],
            None,
            now,
        )
        .unwrap();
        assert_eq!(canonical["kty"], "RSA");
        assert_eq!(nonce, "0123456789abcdef0123456789abcdef");

        // Reject private key parameter in embedded JWK.
        let mut leaked_jwk = pub_jwk.clone();
        leaked_jwk["d"] = json!("secret");
        let leaked_jwt = make_jwt(
            json!({"alg": "RS256", "typ": "openid4vci-proof+jwt", "jwk": leaked_jwk}),
            json!({"aud": "https://id.example/realms/r1", "iat": now, "nonce": "0123456789abcdef0123456789abcdef"}),
        );
        assert!(
            verify_key_binding_proof(
                &leaked_jwt,
                &["https://id.example/realms/r1".into()],
                None,
                now,
            )
            .is_err()
        );

        // Reject alg=none.
        let unsigned = format!(
            "{}.{}.x",
            URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(
                    &json!({"alg": "none", "typ": "openid4vci-proof+jwt", "jwk": pub_jwk})
                )
                .unwrap()
            ),
            URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(
                    &json!({"aud": "https://id.example/realms/r1", "iat": now, "nonce": "0123456789abcdef0123456789abcdef"})
                )
                .unwrap()
            )
        );
        assert!(
            verify_key_binding_proof(
                &unsigned,
                &["https://id.example/realms/r1".into()],
                None,
                now,
            )
            .is_err()
        );
    }
}
