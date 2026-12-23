//! SAML 2.0 Identity Provider endpoints:
//! - Metadata (`GET /realms/{realm_id}/protocol/saml/metadata`): publishes stable realm X.509
//!   signing certificate, `WantAuthnRequestsSigned`, and HTTP-Redirect + HTTP-POST SSO and SLO
//!   bindings.
//! - SP-initiated SSO (`GET` HTTP-Redirect and `POST` HTTP-POST `/realms/{realm_id}/protocol/saml/sso`):
//!   validates `Issuer`, `Destination`, `ACS`, `ID` uniqueness, optional/required Redirect
//!   detached RSA-SHA256 signatures and POST enveloped `xmlsec1` signatures against pinned SP
//!   certificates, records issued `SessionIndex` bindings in `saml_idp_sessions`, and supports
//!   browser-bound single-use pending requests across sign-in.
//! - Opt-in IdP-initiated SSO (`GET /realms/{realm_id}/protocol/saml/idp-init`): disabled by
//!   default per SP; omits `InResponseTo` per SAML 2.0 Profiles §4.1.5.
//! - Opt-in `<saml:AttributeStatement>` claims (`uid`, `username`, `email`, `email_verified`,
//!   and active realm `roles`) covered by the RSA-SHA256 assertion signature.
//! - SP-initiated Single Logout (`GET` HTTP-Redirect and `POST` HTTP-POST
//!   `/realms/{realm_id}/protocol/saml/slo`): requires SP signature verification against the
//!   pinned SP certificate, exact `Destination`, freshness, single-use `LogoutRequest` replay
//!   protection, targeted `user_sessions` revocation (triggering OIDC Back-Channel Logout), and
//!   returns a signed `LogoutResponse` to the registered HTTPS `slo_url`.
use crate::audit_user;
use crate::buyer::owner;
use crate::db::{self, DbPool, RowExt};
use crate::federation_saml as saml;
use crate::*;
use axum::extract::{Form, Query, RawQuery};
use axum::http::{HeaderValue, Method, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use identity_entity::{saml_idp_clients, saml_idp_sessions};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::sign::{Signer, Verifier};
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use sea_orm::QueryOrder;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};

const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const RSA_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const MAX_XML_BYTES: usize = 128 * 1024;
const MAX_CERT_PEM_BYTES: usize = 8192;
const MAX_SLO_SESSION_INDEXES: usize = 16;
const PENDING_COOKIE: &str = "saml_idp_pending";
const PENDING_TTL_SECONDS: i64 = 300;
const SIGNED_FRESHNESS_SECONDS: i64 = 300;
const LOGOUT_REPLAY_TTL_SECONDS: f64 = 900.0;

#[derive(Serialize)]
pub(crate) struct SamlIdpClient {
    id: Uuid,
    entity_id: String,
    acs_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    slo_url: Option<String>,
    name_id_format: String,
    enabled: bool,
    has_sp_signing_cert: bool,
    want_authn_requests_signed: bool,
    include_attributes: bool,
    idp_initiated_sso_enabled: bool,
}

#[derive(Deserialize)]
pub(crate) struct CreateSamlIdpClient {
    entity_id: String,
    acs_url: String,
    #[serde(default)]
    slo_url: Option<String>,
    name_id_format: Option<String>,
    #[serde(default)]
    sp_signing_cert_pem: Option<String>,
    #[serde(default)]
    want_authn_requests_signed: bool,
    #[serde(default)]
    include_attributes: bool,
    #[serde(default)]
    idp_initiated_sso_enabled: bool,
}

#[derive(Deserialize)]
pub(crate) struct UpdateSamlIdpClient {
    acs_url: Option<String>,
    slo_url: Option<String>,
    name_id_format: Option<String>,
    enabled: Option<bool>,
    sp_signing_cert_pem: Option<String>,
    want_authn_requests_signed: Option<bool>,
    include_attributes: Option<bool>,
    idp_initiated_sso_enabled: Option<bool>,
}

#[derive(Deserialize)]
pub(crate) struct SsoPostForm {
    #[serde(rename = "SAMLRequest")]
    saml_request: String,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct IdpInitQuery {
    entity_id: String,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

#[derive(Clone)]
struct SpRecord {
    id: Uuid,
    tenant_id: Uuid,
    entity_id: String,
    acs_url: String,
    slo_url: Option<String>,
    name_id_format: String,
    sp_signing_cert_pem: Option<String>,
    want_authn_requests_signed: bool,
    include_attributes: bool,
    idp_initiated_sso_enabled: bool,
}

/// Text node escaping exactly as Exclusive XML Canonicalization 1.0 renders it.
fn c14n_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\r', "&#xD;")
}

/// Attribute value escaping exactly as Exclusive XML Canonicalization 1.0 renders it.
fn c14n_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
        .replace('\t', "&#x9;")
        .replace('\n', "&#xA;")
        .replace('\r', "&#xD;")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Validates and normalizes an SP signing certificate PEM (single X.509 cert with RSA >= 2048
/// bits or EC P-256/P-384).
fn validate_sp_cert_pem(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CERT_PEM_BYTES
        || trimmed.matches("-----BEGIN CERTIFICATE-----").count() != 1
    {
        return Err(invalid(
            "sp_signing_cert_pem must contain a single PEM X.509 certificate",
        ));
    }
    let cert = X509::from_pem(trimmed.as_bytes())
        .map_err(|_| invalid("invalid SP X.509 certificate PEM"))?;
    let pubkey = cert
        .public_key()
        .map_err(|_| invalid("invalid SP certificate public key"))?;
    if let Ok(rsa) = pubkey.rsa() {
        if rsa.size() * 8 < 2048 {
            return Err(invalid("SP signing RSA key must be at least 2048 bits"));
        }
    } else if let Ok(ec) = pubkey.ec_key() {
        let curve = ec.group().curve_name();
        if !matches!(curve, Some(Nid::X9_62_PRIME256V1 | Nid::SECP384R1)) {
            return Err(invalid("SP signing EC key must use P-256 or P-384"));
        }
    } else {
        return Err(invalid("SP signing certificate must use RSA or EC"));
    }
    let canonical = cert
        .to_pem()
        .map_err(|_| invalid("invalid SP X.509 certificate PEM"))?;
    String::from_utf8(canonical).map_err(|_| invalid("invalid SP X.509 certificate PEM"))
}

/// Validates an optional HTTPS SP Single Logout URL without fragments, credentials, or
/// reserved SAML binding query parameters.
fn validate_optional_slo_url(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 2048 || trimmed.contains('#') || trimmed.chars().any(char::is_control) {
        return Err(invalid(
            "slo_url must be a valid HTTPS URL without fragment",
        ));
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| invalid("slo_url must be an HTTPS URL"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(invalid(
            "slo_url must be an HTTPS URL without credentials or fragment",
        ));
    }
    if parsed.query_pairs().any(|(k, _)| {
        matches!(
            k.as_ref(),
            "SAMLRequest" | "SAMLResponse" | "RelayState" | "SigAlg" | "Signature"
        )
    }) {
        return Err(invalid(
            "slo_url must not contain reserved SAML binding query parameters",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn model_to_client(r: saml_idp_clients::Model) -> SamlIdpClient {
    SamlIdpClient {
        id: r.id,
        entity_id: r.entity_id,
        acs_url: r.acs_url,
        slo_url: r.slo_url,
        name_id_format: r.name_id_format,
        enabled: r.enabled,
        has_sp_signing_cert: r.sp_signing_cert_pem.is_some(),
        want_authn_requests_signed: r.want_authn_requests_signed,
        include_attributes: r.include_attributes,
        idp_initiated_sso_enabled: r.idp_initiated_sso_enabled,
    }
}

fn model_to_sp(r: saml_idp_clients::Model) -> SpRecord {
    SpRecord {
        id: r.id,
        tenant_id: r.tenant_id,
        entity_id: r.entity_id,
        acs_url: r.acs_url,
        slo_url: r.slo_url,
        name_id_format: r.name_id_format,
        sp_signing_cert_pem: r.sp_signing_cert_pem,
        want_authn_requests_signed: r.want_authn_requests_signed,
        include_attributes: r.include_attributes,
        idp_initiated_sso_enabled: r.idp_initiated_sso_enabled,
    }
}

async fn realm_signing_cert_and_key(
    s: &AppState,
    realm: Uuid,
) -> Result<(PKey<openssl::pkey::Private>, String), ApiError> {
    let key = db::raw(
        "SELECT encrypted_seed, extract(epoch FROM created_at)::bigint AS created FROM realm_signing_keys
         WHERE realm_id=$1 AND state='active' AND algorithm='RS256'",
    )
    .bind(realm)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::SERVICE_UNAVAILABLE, "no active realm signing key".into()))?;
    let encrypted: Vec<u8> = key.col("encrypted_seed").map_err(db_error)?;
    let created: i64 = key.col("created").map_err(db_error)?;
    let der = oidc::decrypted_seed(&s.oidc, &encrypted)?;
    let rsa = openssl::rsa::Rsa::private_key_from_der(&der).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid realm signing key".into(),
        )
    })?;
    let pkey = PKey::from_rsa(rsa).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid realm signing key".into(),
        )
    })?;
    let mut name = X509NameBuilder::new().map_err(|_| invalid("x509 builder error"))?;
    name.append_entry_by_text("CN", &format!("realm-{realm}"))
        .map_err(|_| invalid("x509 cn error"))?;
    let name = name.build();
    let mut builder = X509Builder::new().map_err(|_| invalid("x509 builder error"))?;
    builder
        .set_version(2)
        .map_err(|_| invalid("x509 version error"))?;
    let serial = BigNum::from_u32(1)
        .and_then(|n| n.to_asn1_integer())
        .map_err(|_| invalid("serial error"))?;
    builder
        .set_serial_number(&serial)
        .map_err(|_| invalid("serial error"))?;
    builder
        .set_subject_name(&name)
        .map_err(|_| invalid("subject error"))?;
    builder
        .set_issuer_name(&name)
        .map_err(|_| invalid("issuer error"))?;
    builder
        .set_pubkey(&pkey)
        .map_err(|_| invalid("pubkey error"))?;
    // Validity derives from the key's creation time, so the certificate (and its fingerprint)
    // is identical on every call until the realm key rotates. RSA PKCS#1 v1.5 is deterministic.
    let not_before = Asn1Time::from_unix(created).map_err(|_| invalid("time error"))?;
    let not_after =
        Asn1Time::from_unix(created + 10 * 365 * 86_400).map_err(|_| invalid("time error"))?;
    builder
        .set_not_before(&not_before)
        .map_err(|_| invalid("time error"))?;
    builder
        .set_not_after(&not_after)
        .map_err(|_| invalid("time error"))?;
    builder
        .sign(&pkey, MessageDigest::sha256())
        .map_err(|_| invalid("cert sign error"))?;
    let cert_der = builder
        .build()
        .to_der()
        .map_err(|_| invalid("cert der error"))?;
    Ok((pkey, STANDARD.encode(cert_der)))
}

/// A browser login may resume exactly an SSO request: `/realms/{uuid}/protocol/saml/sso` with
/// either one `SAMLRequest` (+ optional `RelayState`) or one 64-hex `pending` token.
pub(crate) fn valid_return(uri: &str) -> bool {
    if uri.len() >= 4096 || uri.contains(['\r', '\n']) {
        return false;
    }
    let Some((path, query)) = uri.split_once('?') else {
        return false;
    };
    let p: Vec<_> = path.split('/').collect();
    if p.len() != 6
        || !p[0].is_empty()
        || p[1] != "realms"
        || Uuid::parse_str(p[2]).map(|u| u.to_string()) != Ok(p[2].to_string())
        || p[3..] != ["protocol", "saml", "sso"]
    {
        return false;
    }
    let Ok(pairs) = serde_urlencoded::from_str::<Vec<(String, String)>>(query) else {
        return false;
    };
    if pairs.len() == 1 && pairs[0].0 == "pending" {
        let tok = &pairs[0].1;
        return tok.len() == 64 && tok.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    }
    let requests = pairs.iter().filter(|(k, _)| k == "SAMLRequest").count();
    let relays = pairs.iter().filter(|(k, _)| k == "RelayState").count();
    requests == 1 && relays <= 1 && pairs.len() == requests + relays
}

async fn insert_client_record(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
    actor_user: Option<Uuid>,
    req: &CreateSamlIdpClient,
) -> Result<(StatusCode, Json<SamlIdpClient>), ApiError> {
    let entity_id = req.entity_id.trim();
    let acs_url = req.acs_url.trim();
    if entity_id.is_empty() || entity_id.len() > 512 {
        return Err(invalid("invalid SP entity_id"));
    }
    if !acs_url.starts_with("https://") || acs_url.len() > 2048 || acs_url.contains('#') {
        return Err(invalid("acs_url must be an HTTPS URL"));
    }
    let slo_url = validate_optional_slo_url(req.slo_url.as_deref())?;
    let name_id_format = req
        .name_id_format
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
    if name_id_format.len() > 256 || name_id_format.chars().any(char::is_control) {
        return Err(invalid("invalid name_id_format"));
    }
    let cert_pem = match req.sp_signing_cert_pem.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_sp_cert_pem(raw)?),
        _ => None,
    };
    if req.want_authn_requests_signed && cert_pem.is_none() {
        return Err(invalid(
            "want_authn_requests_signed requires sp_signing_cert_pem",
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let id = Uuid::new_v4();
    saml_idp_clients::Entity::insert(saml_idp_clients::ActiveModel {
        id: Set(id),
        tenant_id: Set(tenant),
        realm_id: Set(realm),
        entity_id: Set(entity_id.to_owned()),
        acs_url: Set(acs_url.to_owned()),
        slo_url: Set(slo_url.clone()),
        name_id_format: Set(name_id_format.to_owned()),
        sp_signing_cert_pem: Set(cert_pem.clone()),
        want_authn_requests_signed: Set(req.want_authn_requests_signed),
        include_attributes: Set(req.include_attributes),
        idp_initiated_sso_enabled: Set(req.idp_initiated_sso_enabled),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    let details = serde_json::json!({
        "realm_id": realm,
        "entity_id": entity_id,
        "has_slo_url": slo_url.is_some(),
        "want_authn_requests_signed": req.want_authn_requests_signed,
        "include_attributes": req.include_attributes,
        "idp_initiated_sso_enabled": req.idp_initiated_sso_enabled,
    });
    if let Some(user_id) = actor_user {
        audit_user(&tx, tenant, user_id, "saml_idp.client_created", id, details).await?;
    } else {
        audit_events::Entity::insert(audit_events::ActiveModel {
            tenant_id: Set(tenant),
            actor_kind: Set("operator".to_owned()),
            action: Set("saml_idp.client_created".to_owned()),
            resource_id: Set(Some(id)),
            details: Set(details),
            ..Default::default()
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok((
        StatusCode::CREATED,
        Json(SamlIdpClient {
            id,
            entity_id: entity_id.to_owned(),
            acs_url: acs_url.to_owned(),
            slo_url,
            name_id_format: name_id_format.to_owned(),
            enabled: true,
            has_sp_signing_cert: cert_pem.is_some(),
            want_authn_requests_signed: req.want_authn_requests_signed,
            include_attributes: req.include_attributes,
            idp_initiated_sso_enabled: req.idp_initiated_sso_enabled,
        }),
    ))
}

async fn update_client_record(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
    client_id: Uuid,
    actor_user: Option<Uuid>,
    req: &UpdateSamlIdpClient,
) -> Result<Json<SamlIdpClient>, ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    let existing = db::raw(
        "SELECT id, entity_id, acs_url, slo_url, name_id_format, enabled, sp_signing_cert_pem,
                want_authn_requests_signed, include_attributes, idp_initiated_sso_enabled
         FROM saml_idp_clients
         WHERE id=$1 AND tenant_id=$2 AND realm_id=$3
         FOR UPDATE",
    )
    .bind(client_id)
    .bind(tenant)
    .bind(realm)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::NOT_FOUND,
        "SAML service provider not found".into(),
    ))?;

    let entity_id: String = existing.col("entity_id").map_err(db_error)?;
    let acs_url = match req.acs_url.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if !trimmed.starts_with("https://") || trimmed.len() > 2048 || trimmed.contains('#') {
                return Err(invalid("acs_url must be an HTTPS URL"));
            }
            trimmed.to_owned()
        }
        None => existing.col("acs_url").map_err(db_error)?,
    };
    let slo_url = match req.slo_url.as_deref() {
        Some(raw) => validate_optional_slo_url(Some(raw))?,
        None => existing.col("slo_url").map_err(db_error)?,
    };
    let name_id_format = match req.name_id_format.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
                return Err(invalid("invalid name_id_format"));
            }
            trimmed.to_owned()
        }
        None => existing.col("name_id_format").map_err(db_error)?,
    };
    let enabled = req
        .enabled
        .unwrap_or(existing.col("enabled").map_err(db_error)?);
    let cert_pem = match req.sp_signing_cert_pem.as_deref() {
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => Some(validate_sp_cert_pem(raw)?),
        None => existing.col("sp_signing_cert_pem").map_err(db_error)?,
    };
    let want_signed = req.want_authn_requests_signed.unwrap_or(
        existing
            .col("want_authn_requests_signed")
            .map_err(db_error)?,
    );
    if want_signed && cert_pem.is_none() {
        return Err(invalid(
            "want_authn_requests_signed requires sp_signing_cert_pem",
        ));
    }
    let include_attributes = req
        .include_attributes
        .unwrap_or(existing.col("include_attributes").map_err(db_error)?);
    let idp_init = req.idp_initiated_sso_enabled.unwrap_or(
        existing
            .col("idp_initiated_sso_enabled")
            .map_err(db_error)?,
    );

    saml_idp_clients::Entity::update_many()
        .col_expr(
            saml_idp_clients::Column::AcsUrl,
            Expr::value(acs_url.clone()),
        )
        .col_expr(
            saml_idp_clients::Column::SloUrl,
            Expr::value(slo_url.clone()),
        )
        .col_expr(
            saml_idp_clients::Column::NameIdFormat,
            Expr::value(name_id_format.clone()),
        )
        .col_expr(saml_idp_clients::Column::Enabled, Expr::value(enabled))
        .col_expr(
            saml_idp_clients::Column::SpSigningCertPem,
            Expr::value(cert_pem.clone()),
        )
        .col_expr(
            saml_idp_clients::Column::WantAuthnRequestsSigned,
            Expr::value(want_signed),
        )
        .col_expr(
            saml_idp_clients::Column::IncludeAttributes,
            Expr::value(include_attributes),
        )
        .col_expr(
            saml_idp_clients::Column::IdpInitiatedSsoEnabled,
            Expr::value(idp_init),
        )
        .filter(saml_idp_clients::COLUMN.id.eq(client_id))
        .exec(&tx)
        .await
        .map_err(db_error)?;

    let details = serde_json::json!({
        "realm_id": realm,
        "entity_id": entity_id,
        "enabled": enabled,
        "has_slo_url": slo_url.is_some(),
        "want_authn_requests_signed": want_signed,
        "include_attributes": include_attributes,
        "idp_initiated_sso_enabled": idp_init,
    });
    if let Some(user_id) = actor_user {
        audit_user(
            &tx,
            tenant,
            user_id,
            "saml_idp.client_updated",
            client_id,
            details,
        )
        .await?;
    } else {
        audit_events::Entity::insert(audit_events::ActiveModel {
            tenant_id: Set(tenant),
            actor_kind: Set("operator".to_owned()),
            action: Set("saml_idp.client_updated".to_owned()),
            resource_id: Set(Some(client_id)),
            details: Set(details),
            ..Default::default()
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(Json(SamlIdpClient {
        id: client_id,
        entity_id,
        acs_url,
        slo_url,
        name_id_format,
        enabled,
        has_sp_signing_cert: cert_pem.is_some(),
        want_authn_requests_signed: want_signed,
        include_attributes,
        idp_initiated_sso_enabled: idp_init,
    }))
}

pub(crate) async fn list_clients(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<SamlIdpClient>>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:applications:manage").await?;
    let rows = saml_idp_clients::Entity::find()
        .filter(saml_idp_clients::COLUMN.tenant_id.eq(c.tenant))
        .filter(saml_idp_clients::COLUMN.realm_id.eq(realm))
        .order_by_asc(saml_idp_clients::Column::EntityId)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(rows.into_iter().map(model_to_client).collect()))
}

pub(crate) async fn create_client(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateSamlIdpClient>,
) -> Result<(StatusCode, Json<SamlIdpClient>), ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:applications:manage").await?;
    insert_client_record(&s, c.tenant, realm, Some(c.user), &req).await
}

pub(crate) async fn update_client(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, client_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateSamlIdpClient>,
) -> Result<Json<SamlIdpClient>, ApiError> {
    let c = owner(&s, &headers, &method, realm, "admin:applications:manage").await?;
    update_client_record(&s, c.tenant, realm, client_id, Some(c.user), &req).await
}

async fn realm_tenant(pool: &DbPool, realm: Uuid) -> Result<Uuid, ApiError> {
    realms::Entity::find()
        .filter(realms::COLUMN.id.eq(realm))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(pool)
        .await
        .map_err(db_error)?
        .map(|r| r.tenant_id)
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))
}

pub(crate) async fn operator_list_clients(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<SamlIdpClient>>, ApiError> {
    let tenant = realm_tenant(&s.pool, realm).await?;
    let rows = saml_idp_clients::Entity::find()
        .filter(saml_idp_clients::COLUMN.tenant_id.eq(tenant))
        .filter(saml_idp_clients::COLUMN.realm_id.eq(realm))
        .order_by_asc(saml_idp_clients::Column::EntityId)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(Json(rows.into_iter().map(model_to_client).collect()))
}

pub(crate) async fn operator_create_client(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateSamlIdpClient>,
) -> Result<(StatusCode, Json<SamlIdpClient>), ApiError> {
    let tenant = realm_tenant(&s.pool, realm).await?;
    insert_client_record(&s, tenant, realm, None, &req).await
}

pub(crate) async fn operator_update_client(
    State(s): State<Shared>,
    Path((realm, client_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateSamlIdpClient>,
) -> Result<Json<SamlIdpClient>, ApiError> {
    let tenant = realm_tenant(&s.pool, realm).await?;
    update_client_record(&s, tenant, realm, client_id, None, &req).await
}

pub(crate) async fn metadata(
    State(s): State<Shared>,
    Path(realm): Path<Uuid>,
) -> Result<Response, ApiError> {
    let exists = realms::Entity::find()
        .filter(realms::COLUMN.id.eq(realm))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if !exists {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let want_signed = saml_idp_clients::Entity::find()
        .filter(saml_idp_clients::COLUMN.realm_id.eq(realm))
        .filter(saml_idp_clients::COLUMN.enabled.eq(true))
        .filter(saml_idp_clients::COLUMN.want_authn_requests_signed.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    let (_, cert_b64) = realm_signing_cert_and_key(&s, realm).await?;
    let issuer = s.oidc.issuer(realm);
    let sso_url = format!("{issuer}/protocol/saml/sso");
    let slo_url = format!("{issuer}/protocol/saml/slo");
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{issuer}\">\n\
  <md:IDPSSODescriptor WantAuthnRequestsSigned=\"{want_signed}\" protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\n\
    <md:KeyDescriptor use=\"signing\">\n\
      <ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\n\
        <ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data>\n\
      </ds:KeyInfo>\n\
    </md:KeyDescriptor>\n\
    <md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"{slo_url}\"/>\n\
    <md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{slo_url}\"/>\n\
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>\n\
    <md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"{sso_url}\"/>\n\
    <md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{sso_url}\"/>\n\
  </md:IDPSSODescriptor>\n\
</md:EntityDescriptor>",
        issuer = xml_escape(&issuer),
        want_signed = if want_signed { "true" } else { "false" },
        cert_b64 = cert_b64,
        slo_url = xml_escape(&slo_url),
        sso_url = xml_escape(&sso_url),
    );
    Ok((
        [(
            header::CONTENT_TYPE,
            "application/samlmetadata+xml; charset=utf-8",
        )],
        xml,
    )
        .into_response())
}

struct ParsedAuthnRequest {
    request_id: String,
    sp_entity_id: String,
    claimed_acs: Option<String>,
    issue_instant: Option<chrono::DateTime<chrono::FixedOffset>>,
    has_enveloped_signature: bool,
}

fn valid_authn_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() < 256
        && id
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn parse_authn_request(
    xml_str: &str,
    expected_sso_url: &str,
) -> Result<ParsedAuthnRequest, ApiError> {
    if xml_str.len() > MAX_XML_BYTES {
        return Err(invalid("oversized SAMLRequest XML"));
    }
    let doc =
        roxmltree::Document::parse(xml_str).map_err(|_| invalid("invalid SAMLRequest XML"))?;
    let root = doc.root_element();
    if !root.has_tag_name((SAMLP, "AuthnRequest")) {
        return Err(invalid("expected AuthnRequest"));
    }
    if root.attribute("Version") != Some("2.0") {
        return Err(invalid("unsupported SAML AuthnRequest version"));
    }
    let request_id = root
        .attribute("ID")
        .filter(|id| valid_authn_request_id(id))
        .ok_or_else(|| invalid("AuthnRequest missing or invalid ID"))?;

    // Every ID in the XML document must be unique to resist XML signature wrapping.
    let mut seen_ids = HashSet::new();
    for node in doc.descendants() {
        if let Some(id) = node.attribute("ID")
            && !seen_ids.insert(id)
        {
            return Err(invalid("duplicate XML ID in AuthnRequest"));
        }
    }

    if let Some(dest) = root.attribute("Destination")
        && dest != expected_sso_url
    {
        return Err((
            StatusCode::FORBIDDEN,
            "AuthnRequest Destination mismatch".into(),
        ));
    }

    let issue_instant = match root.attribute("IssueInstant") {
        Some(raw) => Some(saml::timestamp(raw)?),
        None => None,
    };

    let issuers = saml::children(root, SAML_ASSERTION, "Issuer");
    if issuers.len() != 1 {
        return Err(invalid("AuthnRequest must have exactly one Issuer"));
    }
    let sp_entity_id = saml::strict_text(issuers[0])?.to_owned();

    let all_sigs: Vec<_> = doc
        .descendants()
        .filter(|n| n.has_tag_name((DSIG, "Signature")))
        .collect();
    if all_sigs.len() > 1 {
        return Err(invalid("ambiguous AuthnRequest signature"));
    }
    let has_enveloped_signature = if let Some(sig) = all_sigs.first().copied() {
        if sig.parent() != Some(root) {
            return Err(invalid("AuthnRequest signature must be enveloped on root"));
        }
        saml::validate_enveloped_signature(sig, request_id)?;
        true
    } else {
        false
    };

    Ok(ParsedAuthnRequest {
        request_id: request_id.to_owned(),
        sp_entity_id,
        claimed_acs: root
            .attribute("AssertionConsumerServiceURL")
            .map(str::to_owned),
        issue_instant,
        has_enveloped_signature,
    })
}

fn check_signed_freshness(
    issue_instant: Option<chrono::DateTime<chrono::FixedOffset>>,
    label: &str,
) -> Result<(), ApiError> {
    let ts = issue_instant.ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("signed {label} missing IssueInstant"),
        )
    })?;
    let skew = (chrono::Utc::now() - ts.with_timezone(&chrono::Utc))
        .num_seconds()
        .abs();
    if skew > SIGNED_FRESHNESS_SECONDS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("signed {label} IssueInstant outside allowed window"),
        ));
    }
    Ok(())
}

struct ParsedLogoutRequest {
    request_id: String,
    sp_entity_id: String,
    name_id: String,
    name_id_format: Option<String>,
    session_indexes: Vec<String>,
    issue_instant: chrono::DateTime<chrono::FixedOffset>,
    not_on_or_after: Option<chrono::DateTime<chrono::FixedOffset>>,
    has_enveloped_signature: bool,
}

fn parse_logout_request(
    xml_str: &str,
    expected_slo_url: &str,
) -> Result<ParsedLogoutRequest, ApiError> {
    if xml_str.len() > MAX_XML_BYTES {
        return Err(invalid("oversized SAML LogoutRequest XML"));
    }
    if xml_str.contains("<!DOCTYPE") || xml_str.contains("<!ENTITY") {
        return Err(invalid("DTD forbidden in SAML LogoutRequest"));
    }
    let doc = roxmltree::Document::parse(xml_str)
        .map_err(|_| invalid("invalid SAML LogoutRequest XML"))?;
    let root = doc.root_element();
    if !root.has_tag_name((SAMLP, "LogoutRequest")) {
        return Err(invalid("expected LogoutRequest"));
    }
    if root.attribute("Version") != Some("2.0") {
        return Err(invalid("unsupported SAML LogoutRequest version"));
    }
    let request_id = root
        .attribute("ID")
        .filter(|id| valid_authn_request_id(id))
        .ok_or_else(|| invalid("LogoutRequest missing or invalid ID"))?;

    let mut seen_ids = HashSet::new();
    for node in doc.descendants() {
        if let Some(id) = node.attribute("ID")
            && !seen_ids.insert(id)
        {
            return Err(invalid("duplicate XML ID in LogoutRequest"));
        }
    }

    match root.attribute("Destination") {
        Some(dest) if dest == expected_slo_url => {}
        Some(_) => {
            return Err((
                StatusCode::FORBIDDEN,
                "LogoutRequest Destination mismatch".into(),
            ));
        }
        None => {
            return Err((
                StatusCode::FORBIDDEN,
                "LogoutRequest missing Destination".into(),
            ));
        }
    }

    let issue_instant = saml::timestamp(
        root.attribute("IssueInstant")
            .ok_or_else(|| invalid("LogoutRequest missing IssueInstant"))?,
    )?;
    let not_on_or_after = match root.attribute("NotOnOrAfter") {
        Some(raw) => Some(saml::timestamp(raw)?),
        None => None,
    };

    let issuers = saml::children(root, SAML_ASSERTION, "Issuer");
    if issuers.len() != 1 {
        return Err(invalid("LogoutRequest must have exactly one Issuer"));
    }
    let sp_entity_id = saml::strict_text(issuers[0])?.to_owned();

    if root.children().any(|n| {
        n.has_tag_name((SAML_ASSERTION, "BaseID"))
            || n.has_tag_name((SAML_ASSERTION, "EncryptedID"))
    }) {
        return Err(invalid("unsupported LogoutRequest subject identifier"));
    }
    let name_ids = saml::children(root, SAML_ASSERTION, "NameID");
    if name_ids.len() != 1 {
        return Err(invalid("LogoutRequest must have exactly one NameID"));
    }
    let name_id = saml::strict_text(name_ids[0])?;
    if name_id.is_empty() || name_id.len() > 512 {
        return Err(invalid("invalid LogoutRequest NameID"));
    }
    let name_id_format = match name_ids[0].attribute("Format") {
        Some(fmt) if !fmt.is_empty() && fmt.len() <= 256 && !fmt.chars().any(char::is_control) => {
            Some(fmt.to_owned())
        }
        Some(_) => return Err(invalid("invalid LogoutRequest NameID Format")),
        None => None,
    };

    let indexes = saml::children(root, SAMLP, "SessionIndex");
    if indexes.len() > MAX_SLO_SESSION_INDEXES {
        return Err(invalid("too many SessionIndex values in LogoutRequest"));
    }
    let session_indexes = indexes
        .into_iter()
        .map(|node| {
            let value = saml::strict_text(node)?;
            if value.is_empty() || value.len() > 256 {
                Err(invalid("invalid SessionIndex in LogoutRequest"))
            } else {
                Ok(value.to_owned())
            }
        })
        .collect::<Result<Vec<_>, ApiError>>()?;

    let all_sigs: Vec<_> = doc
        .descendants()
        .filter(|n| n.has_tag_name((DSIG, "Signature")))
        .collect();
    if all_sigs.len() > 1 {
        return Err(invalid("ambiguous LogoutRequest signature"));
    }
    let has_enveloped_signature = if let Some(sig) = all_sigs.first().copied() {
        if sig.parent() != Some(root) {
            return Err(invalid("LogoutRequest signature must be enveloped on root"));
        }
        saml::validate_enveloped_signature(sig, request_id)?;
        true
    } else {
        false
    };

    Ok(ParsedLogoutRequest {
        request_id: request_id.to_owned(),
        sp_entity_id,
        name_id: name_id.to_owned(),
        name_id_format,
        session_indexes,
        issue_instant,
        not_on_or_after,
        has_enveloped_signature,
    })
}

fn decode_url_value(raw: &str) -> Result<String, ApiError> {
    url::form_urlencoded::parse(format!("v={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| invalid("invalid SAML parameter encoding"))
}

fn verify_redirect_rsa_sha256(
    signed_input: &str,
    signature_b64: &str,
    cert_pem: &str,
) -> Result<bool, ApiError> {
    let sig_bytes = STANDARD
        .decode(signature_b64.trim())
        .map_err(|_| invalid("invalid SAML Signature base64"))?;
    let cert = X509::from_pem(cert_pem.as_bytes())
        .map_err(|_| invalid("invalid stored SP signing certificate"))?;
    let pubkey = cert
        .public_key()
        .map_err(|_| invalid("invalid stored SP public key"))?;
    if pubkey.rsa().is_err() {
        return Ok(false);
    }
    let mut verifier = Verifier::new(MessageDigest::sha256(), &pubkey)
        .map_err(|_| invalid("signature verifier error"))?;
    verifier
        .update(signed_input.as_bytes())
        .map_err(|_| invalid("signature verifier error"))?;
    verifier
        .verify(&sig_bytes)
        .map_err(|_| invalid("signature verifier error"))
}

async fn load_sp(pool: &DbPool, realm: Uuid, entity_id: &str) -> Result<SpRecord, ApiError> {
    saml_idp_clients::Entity::find()
        .filter(saml_idp_clients::COLUMN.realm_id.eq(realm))
        .filter(saml_idp_clients::COLUMN.entity_id.eq(entity_id))
        .filter(saml_idp_clients::COLUMN.enabled.eq(true))
        .one(pool)
        .await
        .map_err(db_error)?
        .map(model_to_sp)
        .ok_or((
            StatusCode::FORBIDDEN,
            "unregistered SAML service provider".into(),
        ))
}

async fn load_sp_by_id(pool: &DbPool, realm: Uuid, sp_id: Uuid) -> Result<SpRecord, ApiError> {
    saml_idp_clients::Entity::find()
        .filter(saml_idp_clients::COLUMN.realm_id.eq(realm))
        .filter(saml_idp_clients::COLUMN.id.eq(sp_id))
        .filter(saml_idp_clients::COLUMN.enabled.eq(true))
        .one(pool)
        .await
        .map_err(db_error)?
        .map(model_to_sp)
        .ok_or((
            StatusCode::FORBIDDEN,
            "SAML service provider disabled or removed".into(),
        ))
}

fn pending_cookie_header(realm: Uuid, value: &str, max_age: i64) -> Result<HeaderValue, ApiError> {
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{PENDING_COOKIE}={value}; Path=/realms/{realm}/protocol/saml/sso; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
    .map_err(|_| invalid("invalid cookie header"))
}

async fn park_and_redirect_to_login(
    s: &AppState,
    headers: &HeaderMap,
    realm: Uuid,
    sp_client_id: Uuid,
    request_id: Option<&str>,
    relay_state: Option<&str>,
) -> Result<Response, ApiError> {
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let browser_secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = Sha256::digest(token.as_bytes()).to_vec();
    let browser_hash = Sha256::digest(browser_secret.as_bytes()).to_vec();
    db::raw(
        "INSERT INTO saml_idp_pending_requests(
             id, token_hash, browser_hash, realm_id, sp_client_id, request_id, relay_state, expires_at
         ) VALUES($1,$2,$3,$4,$5,$6,$7,now() + make_interval(secs => $8))",
    )
    .bind(Uuid::new_v4())
    .bind(&token_hash)
    .bind(&browser_hash)
    .bind(realm)
    .bind(sp_client_id)
    .bind(request_id)
    .bind(relay_state)
    .bind(PENDING_TTL_SECONDS as f64)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    let return_to = format!("/realms/{realm}/protocol/saml/sso?pending={token}");
    let mut response = screen::redirect(
        headers,
        &format!(
            "/browser/login?return_to={}",
            urlencoding::encode(&return_to)
        ),
    );
    response.headers_mut().append(
        header::SET_COOKIE,
        pending_cookie_header(realm, &browser_secret, PENDING_TTL_SECONDS)?,
    );
    Ok(response)
}

fn build_attribute_statement(
    user_id: Uuid,
    username: &str,
    email: Option<&str>,
    email_verified: bool,
    roles: &[String],
) -> String {
    let mut attrs = String::new();
    let push_single = |buf: &mut String, name: &str, value: &str| {
        buf.push_str(&format!(
            "<saml:Attribute Name=\"{}\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:basic\"><saml:AttributeValue>{}</saml:AttributeValue></saml:Attribute>",
            c14n_attr(name),
            c14n_text(value),
        ));
    };
    push_single(&mut attrs, "uid", &user_id.to_string());
    push_single(&mut attrs, "username", username);
    if let Some(addr) = email {
        push_single(&mut attrs, "email", addr);
    }
    push_single(
        &mut attrs,
        "email_verified",
        if email_verified { "true" } else { "false" },
    );
    if !roles.is_empty() {
        attrs.push_str("<saml:Attribute Name=\"roles\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:basic\">");
        for role in roles {
            attrs.push_str(&format!(
                "<saml:AttributeValue>{}</saml:AttributeValue>",
                c14n_text(role)
            ));
        }
        attrs.push_str("</saml:Attribute>");
    }
    format!("<saml:AttributeStatement>{attrs}</saml:AttributeStatement>")
}

#[allow(clippy::too_many_arguments)]
async fn build_signed_response(
    s: &AppState,
    realm: Uuid,
    tenant: Uuid,
    user: Uuid,
    session_hash: &[u8],
    sp: &SpRecord,
    request_id: Option<&str>,
    relay_state: Option<&str>,
) -> Result<Response, ApiError> {
    let user_row = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.realm_id.eq(realm))
        .filter(users::COLUMN.id.eq(user))
        .filter(users::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::UNAUTHORIZED, "user not active in realm".into()))?;
    let username = user_row.username;
    let email = user_row.email;
    let email_verified = user_row.email_verified;
    let name_id = email.as_deref().unwrap_or(&username);

    let attribute_statement = if sp.include_attributes {
        let roles: Vec<String> = db::raw(
            "SELECT r.name
             FROM roles r
             WHERE r.tenant_id=$1 AND r.realm_id=$2 AND user_has_role($1,$3,r.id)
             ORDER BY r.name",
        )
        .bind(tenant)
        .bind(realm)
        .bind(user)
        .fetch_scalar_all(&s.pool)
        .await
        .map_err(db_error)?;
        build_attribute_statement(user, &username, email.as_deref(), email_verified, &roles)
    } else {
        String::new()
    };

    let now = chrono::Utc::now();
    let issue_instant = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let not_on_or_after =
        (now + chrono::Duration::minutes(5)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let response_id = format!("_resp_{}", Uuid::new_v4().simple());
    let assertion_id = format!("_assert_{}", Uuid::new_v4().simple());
    let issuer = s.oidc.issuer(realm);

    // Every signed element is written already in Exclusive C14N form (sorted attributes,
    // explicit end tags, c14n escaping), so the digest and signature cover the canonical bytes.
    let scd_in_resp = request_id
        .map(|rid| format!(" InResponseTo=\"{}\"", c14n_attr(rid)))
        .unwrap_or_default();
    let unsigned_assertion = format!(
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{assertion_id}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
<saml:Issuer>{issuer}</saml:Issuer>\
<saml:Subject><saml:NameID Format=\"{fmt}\">{name_id}</saml:NameID>\
<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData{scd_in_resp} NotOnOrAfter=\"{exp}\" Recipient=\"{acs}\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>\
<saml:Conditions NotBefore=\"{issue_instant}\" NotOnOrAfter=\"{exp}\"><saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
<saml:AuthnStatement AuthnInstant=\"{issue_instant}\" SessionIndex=\"{assertion_id}\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>\
{attrs}\
</saml:Assertion>",
        assertion_id = assertion_id,
        issue_instant = issue_instant,
        issuer = c14n_text(&issuer),
        fmt = c14n_attr(&sp.name_id_format),
        name_id = c14n_text(name_id),
        scd_in_resp = scd_in_resp,
        exp = not_on_or_after,
        acs = c14n_attr(&sp.acs_url),
        sp = c14n_text(&sp.entity_id),
        attrs = attribute_statement,
    );
    let (pkey, cert_b64) = realm_signing_cert_and_key(s, realm).await?;
    let assertion_digest = STANDARD.encode(Sha256::digest(unsigned_assertion.as_bytes()));
    let signed_info = format!(
        "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>\
<ds:Reference URI=\"#{assertion_id}\">\
<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms>\
<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
<ds:DigestValue>{assertion_digest}</ds:DigestValue>\
</ds:Reference></ds:SignedInfo>"
    );
    let mut signer =
        Signer::new(MessageDigest::sha256(), &pkey).map_err(|_| invalid("signer error"))?;
    signer
        .update(signed_info.as_bytes())
        .map_err(|_| invalid("signer update error"))?;
    let sig_b64 = STANDARD.encode(signer.sign_to_vec().map_err(|_| invalid("sign error"))?);
    let signature_xml = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"
    );
    let signed_assertion = unsigned_assertion.replacen(
        "</saml:Issuer>",
        &format!("</saml:Issuer>{signature_xml}"),
        1,
    );
    let resp_in_resp = request_id
        .map(|rid| format!(" InResponseTo=\"{}\"", xml_escape(rid)))
        .unwrap_or_default();
    let saml_response = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"{acs}\" ID=\"{response_id}\"{resp_in_resp} IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
<saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{issuer}</saml:Issuer>\
<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
{signed_assertion}</samlp:Response>",
        acs = xml_escape(&sp.acs_url),
        response_id = response_id,
        resp_in_resp = resp_in_resp,
        issue_instant = issue_instant,
        issuer = xml_escape(&issuer),
    );
    saml_idp_sessions::Entity::insert(saml_idp_sessions::ActiveModel {
        id: Set(Uuid::new_v4()),
        session_hash: Set(session_hash.to_vec()),
        realm_id: Set(realm),
        tenant_id: Set(tenant),
        user_id: Set(user),
        sp_client_id: Set(sp.id),
        name_id: Set(name_id.to_owned()),
        name_id_format: Set(sp.name_id_format.clone()),
        session_index: Set(assertion_id),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    let encoded_response = STANDARD.encode(saml_response.as_bytes());
    let relay_input = relay_state
        .map(|rs| {
            format!(
                "<input type=\"hidden\" name=\"RelayState\" value=\"{}\"/>",
                xml_escape(rs)
            )
        })
        .unwrap_or_default();
    let html = format!(
        "<!doctype html><html><body onload=\"document.forms[0].submit()\"><form method=\"post\" action=\"{acs}\"><input type=\"hidden\" name=\"SAMLResponse\" value=\"{resp}\"/>{relay}<noscript><button type=\"submit\">Continue</button></noscript></form></body></html>",
        acs = xml_escape(&sp.acs_url),
        resp = encoded_response,
        relay = relay_input,
    );
    Ok(Html(html).into_response())
}

async fn resume_pending(
    s: &AppState,
    headers: &HeaderMap,
    realm: Uuid,
    token: &str,
) -> Result<Response, ApiError> {
    if token.len() != 64
        || !token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid("invalid pending SAML token"));
    }
    let browser_secret = browser::cookie_value(headers, PENDING_COOKIE)
        .ok_or_else(|| invalid("missing pending SAML browser binding"))?;
    let (tenant, user, session_hash) = match browser::browser_identity(s, headers).await {
        Ok((tenant, user, session_hash, _)) => (tenant, user, session_hash),
        Err(_) => {
            let return_to = format!("/realms/{realm}/protocol/saml/sso?pending={token}");
            return Ok(screen::redirect(
                headers,
                &format!(
                    "/browser/login?return_to={}",
                    urlencoding::encode(&return_to)
                ),
            ));
        }
    };
    let token_hash = Sha256::digest(token.as_bytes()).to_vec();
    let browser_hash = Sha256::digest(browser_secret.as_bytes()).to_vec();
    let row = db::raw(
        "UPDATE saml_idp_pending_requests
         SET consumed_at = now()
         WHERE token_hash=$1 AND browser_hash=$2 AND realm_id=$3
           AND consumed_at IS NULL AND expires_at > now()
         RETURNING sp_client_id, request_id, relay_state",
    )
    .bind(&token_hash)
    .bind(&browser_hash)
    .bind(realm)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| invalid("invalid or expired pending SAML request"))?;

    let sp_client_id: Uuid = row.col("sp_client_id").map_err(db_error)?;
    let request_id: Option<String> = row.col("request_id").map_err(db_error)?;
    let relay_state: Option<String> = row.col("relay_state").map_err(db_error)?;
    let sp = load_sp_by_id(&s.pool, realm, sp_client_id).await?;
    let mut response = build_signed_response(
        s,
        realm,
        tenant,
        user,
        &session_hash,
        &sp,
        request_id.as_deref(),
        relay_state.as_deref(),
    )
    .await?;
    response
        .headers_mut()
        .append(header::SET_COOKIE, pending_cookie_header(realm, "", 0)?);
    Ok(response)
}

pub(crate) async fn sso(
    State(s): State<Shared>,
    headers: HeaderMap,
    Path(realm): Path<Uuid>,
    RawQuery(raw_query): RawQuery,
) -> Result<Response, ApiError> {
    let raw_query = raw_query.unwrap_or_default();
    if raw_query.len() > 2 * MAX_XML_BYTES {
        return Err(invalid("oversized SAML redirect query"));
    }
    let mut params: HashMap<&str, &str> = HashMap::new();
    for segment in raw_query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = segment
            .split_once('=')
            .ok_or_else(|| invalid("malformed SAML query parameter"))?;
        if matches!(
            k,
            "SAMLRequest" | "RelayState" | "SigAlg" | "Signature" | "pending"
        ) && params.insert(k, v).is_some()
        {
            return Err(invalid("duplicate SAML query parameter"));
        }
    }
    if let Some(raw_pending) = params.get("pending").copied() {
        if params.len() != 1 {
            return Err(invalid(
                "pending cannot be combined with other SAML parameters",
            ));
        }
        let token = decode_url_value(raw_pending)?;
        return resume_pending(&s, &headers, realm, &token).await;
    }
    let raw_req = params
        .get("SAMLRequest")
        .copied()
        .ok_or_else(|| invalid("missing SAMLRequest"))?;
    let saml_request = decode_url_value(raw_req)?;
    let relay_state = match params.get("RelayState").copied() {
        Some(raw_relay) => {
            let decoded = decode_url_value(raw_relay)?;
            if decoded.len() > 1024 {
                return Err(invalid("RelayState too long"));
            }
            Some(decoded)
        }
        None => None,
    };
    let raw_sig_alg = params.get("SigAlg").copied();
    let raw_sig = params.get("Signature").copied();
    if raw_sig_alg.is_some() != raw_sig.is_some() {
        return Err(invalid("SigAlg and Signature must be supplied together"));
    }

    let raw_bytes = STANDARD
        .decode(saml_request.trim())
        .map_err(|_| invalid("invalid SAMLRequest base64"))?;
    let mut xml_bytes = Vec::new();
    let inflate_res = DeflateDecoder::new(&raw_bytes[..])
        .take(MAX_XML_BYTES as u64 + 1)
        .read_to_end(&mut xml_bytes);
    if inflate_res.is_err() {
        if raw_bytes.len() > MAX_XML_BYTES {
            return Err(invalid("oversized SAMLRequest XML"));
        }
        xml_bytes = raw_bytes;
    } else if xml_bytes.len() > MAX_XML_BYTES {
        return Err(invalid("oversized SAMLRequest XML"));
    }
    let xml_str = String::from_utf8(xml_bytes).map_err(|_| invalid("invalid SAMLRequest UTF-8"))?;
    let expected_sso_url = format!("{}/protocol/saml/sso", s.oidc.issuer(realm));
    let parsed = parse_authn_request(&xml_str, &expected_sso_url)?;
    let sp = load_sp(&s.pool, realm, &parsed.sp_entity_id).await?;
    if let Some(acs) = parsed.claimed_acs.as_deref()
        && acs != sp.acs_url
    {
        return Err((
            StatusCode::FORBIDDEN,
            "AssertionConsumerServiceURL mismatch".into(),
        ));
    }

    let signed = if let (Some(raw_alg), Some(raw_sig_val)) = (raw_sig_alg, raw_sig) {
        let alg = decode_url_value(raw_alg)?;
        if alg != RSA_SHA256_URI {
            return Err(invalid(
                "unsupported SAML Redirect SigAlg (RSA-SHA256 required)",
            ));
        }
        let cert_pem = sp.sp_signing_cert_pem.as_deref().ok_or((
            StatusCode::FORBIDDEN,
            "SP has no registered signing certificate".into(),
        ))?;
        let signed_input = match params.get("RelayState").copied() {
            Some(raw_relay) => {
                format!("SAMLRequest={raw_req}&RelayState={raw_relay}&SigAlg={raw_alg}")
            }
            None => format!("SAMLRequest={raw_req}&SigAlg={raw_alg}"),
        };
        let sig_b64 = decode_url_value(raw_sig_val)?;
        if !verify_redirect_rsa_sha256(&signed_input, &sig_b64, cert_pem)? {
            return Err((
                StatusCode::FORBIDDEN,
                "invalid SAML AuthnRequest signature".into(),
            ));
        }
        check_signed_freshness(parsed.issue_instant, "AuthnRequest")?;
        true
    } else {
        if sp.want_authn_requests_signed {
            return Err((
                StatusCode::FORBIDDEN,
                "signed SAML AuthnRequest required".into(),
            ));
        }
        false
    };

    let (tenant, user, session_hash) = match browser::browser_identity(&s, &headers).await {
        Ok((tenant, user, session_hash, _)) => (tenant, user, session_hash),
        Err(_) => {
            if signed {
                return park_and_redirect_to_login(
                    &s,
                    &headers,
                    realm,
                    sp.id,
                    Some(&parsed.request_id),
                    relay_state.as_deref(),
                )
                .await;
            }
            let mut return_to = format!(
                "/realms/{realm}/protocol/saml/sso?SAMLRequest={}",
                urlencoding::encode(&saml_request)
            );
            if let Some(relay) = &relay_state {
                return_to.push_str(&format!("&RelayState={}", urlencoding::encode(relay)));
            }
            if !browser::valid_return(&return_to) {
                return Err(invalid("SAML request too large to resume after sign-in"));
            }
            return Ok(screen::redirect(
                &headers,
                &format!(
                    "/browser/login?return_to={}",
                    urlencoding::encode(&return_to)
                ),
            ));
        }
    };

    build_signed_response(
        &s,
        realm,
        tenant,
        user,
        &session_hash,
        &sp,
        Some(&parsed.request_id),
        relay_state.as_deref(),
    )
    .await
}

pub(crate) async fn sso_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    Path(realm): Path<Uuid>,
    Form(form): Form<SsoPostForm>,
) -> Result<Response, ApiError> {
    if form.saml_request.len() > 2 * MAX_XML_BYTES {
        return Err(invalid("oversized SAMLRequest"));
    }
    if form.relay_state.as_deref().is_some_and(|r| r.len() > 1024) {
        return Err(invalid("RelayState too long"));
    }
    let xml_bytes = STANDARD
        .decode(form.saml_request.trim())
        .map_err(|_| invalid("invalid SAMLRequest base64"))?;
    if xml_bytes.len() > MAX_XML_BYTES {
        return Err(invalid("oversized SAMLRequest XML"));
    }
    let xml_str = String::from_utf8(xml_bytes).map_err(|_| invalid("invalid SAMLRequest UTF-8"))?;
    let expected_sso_url = format!("{}/protocol/saml/sso", s.oidc.issuer(realm));
    let parsed = parse_authn_request(&xml_str, &expected_sso_url)?;
    let sp = load_sp(&s.pool, realm, &parsed.sp_entity_id).await?;
    if let Some(acs) = parsed.claimed_acs.as_deref()
        && acs != sp.acs_url
    {
        return Err((
            StatusCode::FORBIDDEN,
            "AssertionConsumerServiceURL mismatch".into(),
        ));
    }

    if parsed.has_enveloped_signature {
        let cert_pem = sp.sp_signing_cert_pem.as_deref().ok_or((
            StatusCode::FORBIDDEN,
            "SP has no registered signing certificate".into(),
        ))?;
        saml::verify_enveloped_with_pem(
            xml_str.as_bytes(),
            (SAMLP, "AuthnRequest"),
            &parsed.request_id,
            cert_pem,
        )
        .await
        .map_err(|(st, msg)| {
            if st == StatusCode::UNAUTHORIZED {
                (
                    StatusCode::FORBIDDEN,
                    "invalid SAML AuthnRequest signature".into(),
                )
            } else {
                (st, msg)
            }
        })?;
        check_signed_freshness(parsed.issue_instant, "AuthnRequest")?;
    } else if sp.want_authn_requests_signed {
        return Err((
            StatusCode::FORBIDDEN,
            "signed SAML AuthnRequest required".into(),
        ));
    }

    let (tenant, user, session_hash) = match browser::browser_identity(&s, &headers).await {
        Ok((tenant, user, session_hash, _)) => (tenant, user, session_hash),
        Err(_) => {
            return park_and_redirect_to_login(
                &s,
                &headers,
                realm,
                sp.id,
                Some(&parsed.request_id),
                form.relay_state.as_deref(),
            )
            .await;
        }
    };

    build_signed_response(
        &s,
        realm,
        tenant,
        user,
        &session_hash,
        &sp,
        Some(&parsed.request_id),
        form.relay_state.as_deref(),
    )
    .await
}

pub(crate) async fn idp_init(
    State(s): State<Shared>,
    headers: HeaderMap,
    Path(realm): Path<Uuid>,
    Query(q): Query<IdpInitQuery>,
) -> Result<Response, ApiError> {
    let entity_id = q.entity_id.trim();
    if entity_id.is_empty() || entity_id.len() > 512 {
        return Err(invalid("invalid SP entity_id"));
    }
    if q.relay_state.as_deref().is_some_and(|r| r.len() > 1024) {
        return Err(invalid("RelayState too long"));
    }
    let sp = load_sp(&s.pool, realm, entity_id).await?;
    if !sp.idp_initiated_sso_enabled {
        return Err((
            StatusCode::FORBIDDEN,
            "IdP-initiated SSO is not enabled for this service provider".into(),
        ));
    }
    let (tenant, user, session_hash) = match browser::browser_identity(&s, &headers).await {
        Ok((tenant, user, session_hash, _)) => (tenant, user, session_hash),
        Err(_) => {
            return park_and_redirect_to_login(
                &s,
                &headers,
                realm,
                sp.id,
                None,
                q.relay_state.as_deref(),
            )
            .await;
        }
    };
    build_signed_response(
        &s,
        realm,
        tenant,
        user,
        &session_hash,
        &sp,
        None,
        q.relay_state.as_deref(),
    )
    .await
}

fn expired_session_cookie() -> Result<HeaderValue, ApiError> {
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "identity_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"
    ))
    .map_err(|_| invalid("invalid cookie header"))
}

fn validate_relay_state(relay: Option<&str>) -> Result<(), ApiError> {
    if relay.is_some_and(|r| r.len() > 1024 || r.chars().any(char::is_control)) {
        return Err(invalid("invalid RelayState"));
    }
    Ok(())
}

fn build_signed_redirect_logout_response(
    pkey: &PKey<openssl::pkey::Private>,
    issuer: &str,
    sp_slo_url: &str,
    request_id: &str,
    relay_state: Option<&str>,
) -> Result<String, ApiError> {
    let response_id = format!("_slo_{}", Uuid::new_v4().simple());
    let issue_instant = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let xml = format!(
        "<samlp:LogoutResponse xmlns:samlp=\"{SAMLP}\" xmlns:saml=\"{SAML_ASSERTION}\" \
         Destination=\"{dest}\" ID=\"{response_id}\" InResponseTo=\"{in_resp}\" \
         IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
         <saml:Issuer>{issuer}</saml:Issuer>\
         <samlp:Status><samlp:StatusCode Value=\"{STATUS_SUCCESS}\"/></samlp:Status>\
         </samlp:LogoutResponse>",
        dest = xml_escape(sp_slo_url),
        response_id = response_id,
        in_resp = xml_escape(request_id),
        issue_instant = issue_instant,
        issuer = xml_escape(issuer),
    );
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(xml.as_bytes())
        .map_err(|_| invalid("SAML LogoutResponse compression failed"))?;
    let deflated = encoder
        .finish()
        .map_err(|_| invalid("SAML LogoutResponse compression failed"))?;
    let deflated_b64 = STANDARD.encode(deflated);
    let encoded_resp = urlencoding::encode(&deflated_b64);
    let encoded_alg = urlencoding::encode(RSA_SHA256_URI);
    let signing_input = match relay_state {
        Some(relay) => format!(
            "SAMLResponse={encoded_resp}&RelayState={}&SigAlg={encoded_alg}",
            urlencoding::encode(relay)
        ),
        None => format!("SAMLResponse={encoded_resp}&SigAlg={encoded_alg}"),
    };
    let mut signer =
        Signer::new(MessageDigest::sha256(), pkey).map_err(|_| invalid("signer error"))?;
    signer
        .update(signing_input.as_bytes())
        .map_err(|_| invalid("signer update error"))?;
    let sig_b64 = STANDARD.encode(signer.sign_to_vec().map_err(|_| invalid("sign error"))?);
    let encoded_sig = urlencoding::encode(&sig_b64);
    let sep = if sp_slo_url.contains('?') { '&' } else { '?' };
    Ok(format!(
        "{sp_slo_url}{sep}{signing_input}&Signature={encoded_sig}"
    ))
}

fn build_signed_post_logout_response(
    pkey: &PKey<openssl::pkey::Private>,
    cert_b64: &str,
    issuer: &str,
    sp_slo_url: &str,
    request_id: &str,
    relay_state: Option<&str>,
) -> Result<String, ApiError> {
    let response_id = format!("_slo_{}", Uuid::new_v4().simple());
    let issue_instant = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    // Written in Exclusive C14N 1.0 form so the SHA-256 digest covers the canonical bytes.
    let unsigned_response = format!(
        "<samlp:LogoutResponse xmlns:samlp=\"{SAMLP}\" Destination=\"{dest}\" ID=\"{response_id}\" InResponseTo=\"{in_resp}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
<saml:Issuer xmlns:saml=\"{SAML_ASSERTION}\">{issuer}</saml:Issuer>\
<samlp:Status><samlp:StatusCode Value=\"{STATUS_SUCCESS}\"></samlp:StatusCode></samlp:Status>\
</samlp:LogoutResponse>",
        dest = c14n_attr(sp_slo_url),
        response_id = response_id,
        in_resp = c14n_attr(request_id),
        issue_instant = issue_instant,
        issuer = c14n_text(issuer),
    );
    let digest = STANDARD.encode(Sha256::digest(unsigned_response.as_bytes()));
    let signed_info = format!(
        "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>\
<ds:Reference URI=\"#{response_id}\">\
<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms>\
<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
<ds:DigestValue>{digest}</ds:DigestValue>\
</ds:Reference></ds:SignedInfo>"
    );
    let mut signer =
        Signer::new(MessageDigest::sha256(), pkey).map_err(|_| invalid("signer error"))?;
    signer
        .update(signed_info.as_bytes())
        .map_err(|_| invalid("signer update error"))?;
    let sig_b64 = STANDARD.encode(signer.sign_to_vec().map_err(|_| invalid("sign error"))?);
    let signature_xml = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"
    );
    let signed_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>{}",
        unsigned_response.replacen(
            "</saml:Issuer>",
            &format!("</saml:Issuer>{signature_xml}"),
            1
        )
    );
    let encoded_response = STANDARD.encode(signed_xml.as_bytes());
    let relay_input = relay_state
        .map(|rs| {
            format!(
                "<input type=\"hidden\" name=\"RelayState\" value=\"{}\"/>",
                xml_escape(rs)
            )
        })
        .unwrap_or_default();
    Ok(format!(
        "<!doctype html><html><body onload=\"document.forms[0].submit()\"><form method=\"post\" action=\"{dest}\"><input type=\"hidden\" name=\"SAMLResponse\" value=\"{resp}\"/>{relay}<noscript><button type=\"submit\">Continue</button></noscript></form></body></html>",
        dest = xml_escape(sp_slo_url),
        resp = encoded_response,
        relay = relay_input,
    ))
}

async fn execute_slo(
    s: &AppState,
    headers: &HeaderMap,
    realm: Uuid,
    sp: &SpRecord,
    parsed: &ParsedLogoutRequest,
    binding: &str,
) -> Result<bool, ApiError> {
    // Resolve this browser's session hash before deleting rows so we know whether to clear its cookie.
    let presented = session_refresh::cookie_binding(s, headers, false).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let fresh = db::raw(
        "INSERT INTO saml_idp_logout_replays(sp_client_id, request_id, expires_at)
         VALUES($1,$2,now() + make_interval(secs => $3))
         ON CONFLICT DO NOTHING",
    )
    .bind(sp.id)
    .bind(&parsed.request_id)
    .bind(LOGOUT_REPLAY_TTL_SECONDS)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    if fresh != 1 {
        return Err(invalid("replayed SAML LogoutRequest"));
    }

    db::raw("SELECT set_config('identity.bcl_initiator','idp_logout',true)")
        .execute(&tx)
        .await
        .map_err(db_error)?;

    // When SessionIndex elements are omitted, revoke every session issued to this SP for NameID;
    // when present, revoke only those matching SessionIndex bindings.
    let ended: Vec<Vec<u8>> = db::raw(
        "DELETE FROM user_sessions
         WHERE tenant_id=$1 AND realm_id=$2 AND token_hash IN (
             SELECT session_hash FROM saml_idp_sessions
             WHERE tenant_id=$1 AND realm_id=$2 AND sp_client_id=$3
               AND name_id=$4
               AND ($5::text IS NULL OR name_id_format=$5)
               AND (cardinality($6::text[])=0 OR session_index=ANY($6))
         )
         RETURNING token_hash",
    )
    .bind(sp.tenant_id)
    .bind(realm)
    .bind(sp.id)
    .bind(&parsed.name_id)
    .bind(&parsed.name_id_format)
    .bind(&parsed.session_indexes)
    .fetch_scalar_all(&tx)
    .await
    .map_err(db_error)?;

    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(sp.tenant_id),
        actor_kind: Set("system".to_owned()),
        action: Set("saml_idp.slo_completed".to_owned()),
        resource_id: Set(Some(sp.id)),
        details: Set(serde_json::json!({
            "realm_id": realm,
            "sp_client_id": sp.id,
            "binding": binding,
            "sessions_revoked": ended.len(),
        })),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    Ok(presented.as_ref().is_some_and(|hash| ended.contains(hash)))
}

pub(crate) async fn slo_redirect(
    State(s): State<Shared>,
    headers: HeaderMap,
    Path(realm): Path<Uuid>,
    RawQuery(raw_query): RawQuery,
) -> Result<Response, ApiError> {
    let raw_query = raw_query.unwrap_or_default();
    if raw_query.len() > 2 * MAX_XML_BYTES {
        return Err(invalid("oversized SAML SLO redirect query"));
    }
    let mut params: HashMap<&str, &str> = HashMap::new();
    for segment in raw_query.split('&').filter(|seg| !seg.is_empty()) {
        let (k, v) = segment
            .split_once('=')
            .ok_or_else(|| invalid("malformed SAML SLO query parameter"))?;
        if matches!(
            k,
            "SAMLRequest" | "SAMLResponse" | "RelayState" | "SigAlg" | "Signature"
        ) && params.insert(k, v).is_some()
        {
            return Err(invalid("duplicate SAML SLO query parameter"));
        }
    }
    if params.contains_key("SAMLResponse") {
        return Err(invalid("expected SAMLRequest on IdP SLO endpoint"));
    }
    let raw_req = params
        .get("SAMLRequest")
        .copied()
        .ok_or_else(|| invalid("missing SAMLRequest"))?;
    let raw_alg = params.get("SigAlg").copied().ok_or((
        StatusCode::FORBIDDEN,
        "signed SAML LogoutRequest required".into(),
    ))?;
    let raw_sig = params.get("Signature").copied().ok_or((
        StatusCode::FORBIDDEN,
        "signed SAML LogoutRequest required".into(),
    ))?;
    let alg = decode_url_value(raw_alg)?;
    if alg != RSA_SHA256_URI {
        return Err(invalid(
            "unsupported SAML Redirect SigAlg (RSA-SHA256 required)",
        ));
    }
    let relay_state = match params.get("RelayState").copied() {
        Some(raw_relay) => {
            let decoded = decode_url_value(raw_relay)?;
            validate_relay_state(Some(&decoded))?;
            Some(decoded)
        }
        None => None,
    };

    let saml_request = decode_url_value(raw_req)?;
    let raw_bytes = STANDARD
        .decode(saml_request.trim())
        .map_err(|_| invalid("invalid SAMLRequest base64"))?;
    let mut xml_bytes = Vec::new();
    DeflateDecoder::new(&raw_bytes[..])
        .take(MAX_XML_BYTES as u64 + 1)
        .read_to_end(&mut xml_bytes)
        .map_err(|_| invalid("invalid SAMLRequest DEFLATE compression"))?;
    if xml_bytes.len() > MAX_XML_BYTES {
        return Err(invalid("oversized SAML LogoutRequest XML"));
    }
    let xml_str = String::from_utf8(xml_bytes).map_err(|_| invalid("invalid SAMLRequest UTF-8"))?;
    let issuer = s.oidc.issuer(realm);
    let expected_slo_url = format!("{issuer}/protocol/saml/slo");
    let parsed = parse_logout_request(&xml_str, &expected_slo_url)?;
    if parsed.has_enveloped_signature {
        return Err(invalid(
            "embedded XML signature not allowed in HTTP-Redirect SLO",
        ));
    }

    let sp = load_sp(&s.pool, realm, &parsed.sp_entity_id).await?;
    let cert_pem = sp.sp_signing_cert_pem.as_deref().ok_or((
        StatusCode::FORBIDDEN,
        "SP has no registered signing certificate".into(),
    ))?;
    let sp_slo_url = sp
        .slo_url
        .as_deref()
        .ok_or((StatusCode::FORBIDDEN, "SP has no registered SLO URL".into()))?;

    let signed_input = match params.get("RelayState").copied() {
        Some(raw_relay) => {
            format!("SAMLRequest={raw_req}&RelayState={raw_relay}&SigAlg={raw_alg}")
        }
        None => format!("SAMLRequest={raw_req}&SigAlg={raw_alg}"),
    };
    let sig_b64 = decode_url_value(raw_sig)?;
    if !verify_redirect_rsa_sha256(&signed_input, &sig_b64, cert_pem)? {
        return Err((
            StatusCode::FORBIDDEN,
            "invalid SAML LogoutRequest signature".into(),
        ));
    }
    check_signed_freshness(Some(parsed.issue_instant), "LogoutRequest")?;
    if let Some(expiry) = parsed.not_on_or_after
        && expiry <= chrono::Utc::now() - chrono::Duration::seconds(60)
    {
        return Err(invalid("expired SAML LogoutRequest"));
    }

    // Sign the LogoutResponse before revoking sessions so a missing realm key leaves sessions intact.
    let (pkey, _) = realm_signing_cert_and_key(&s, realm).await?;
    let redirect_url = build_signed_redirect_logout_response(
        &pkey,
        &issuer,
        sp_slo_url,
        &parsed.request_id,
        relay_state.as_deref(),
    )?;
    let clear_cookie = execute_slo(&s, &headers, realm, &sp, &parsed, "http_redirect").await?;
    let mut response = Redirect::to(&redirect_url).into_response();
    if clear_cookie {
        response
            .headers_mut()
            .append(header::SET_COOKIE, expired_session_cookie()?);
    }
    Ok(response)
}

pub(crate) async fn slo_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    Path(realm): Path<Uuid>,
    Form(form): Form<SsoPostForm>,
) -> Result<Response, ApiError> {
    if form.saml_request.len() > 2 * MAX_XML_BYTES {
        return Err(invalid("oversized SAMLRequest"));
    }
    validate_relay_state(form.relay_state.as_deref())?;
    let xml_bytes = STANDARD
        .decode(form.saml_request.trim())
        .map_err(|_| invalid("invalid SAMLRequest base64"))?;
    if xml_bytes.len() > MAX_XML_BYTES {
        return Err(invalid("oversized SAML LogoutRequest XML"));
    }
    let xml_str = String::from_utf8(xml_bytes).map_err(|_| invalid("invalid SAMLRequest UTF-8"))?;
    let issuer = s.oidc.issuer(realm);
    let expected_slo_url = format!("{issuer}/protocol/saml/slo");
    let parsed = parse_logout_request(&xml_str, &expected_slo_url)?;
    if !parsed.has_enveloped_signature {
        return Err((
            StatusCode::FORBIDDEN,
            "signed SAML LogoutRequest required".into(),
        ));
    }

    let sp = load_sp(&s.pool, realm, &parsed.sp_entity_id).await?;
    let cert_pem = sp.sp_signing_cert_pem.as_deref().ok_or((
        StatusCode::FORBIDDEN,
        "SP has no registered signing certificate".into(),
    ))?;
    let sp_slo_url = sp
        .slo_url
        .as_deref()
        .ok_or((StatusCode::FORBIDDEN, "SP has no registered SLO URL".into()))?;

    saml::verify_enveloped_with_pem(
        xml_str.as_bytes(),
        (SAMLP, "LogoutRequest"),
        &parsed.request_id,
        cert_pem,
    )
    .await
    .map_err(|(st, msg)| {
        if st == StatusCode::UNAUTHORIZED {
            (
                StatusCode::FORBIDDEN,
                "invalid SAML LogoutRequest signature".into(),
            )
        } else {
            (st, msg)
        }
    })?;
    check_signed_freshness(Some(parsed.issue_instant), "LogoutRequest")?;
    if let Some(expiry) = parsed.not_on_or_after
        && expiry <= chrono::Utc::now() - chrono::Duration::seconds(60)
    {
        return Err(invalid("expired SAML LogoutRequest"));
    }

    let (pkey, cert_b64) = realm_signing_cert_and_key(&s, realm).await?;
    let html = build_signed_post_logout_response(
        &pkey,
        &cert_b64,
        &issuer,
        sp_slo_url,
        &parsed.request_id,
        form.relay_state.as_deref(),
    )?;
    let clear_cookie = execute_slo(&s, &headers, realm, &sp, &parsed, "http_post").await?;
    let mut response = Html(html).into_response();
    if clear_cookie {
        response
            .headers_mut()
            .append(header::SET_COOKIE, expired_session_cookie()?);
    }
    Ok(response)
}

/// Encrypts a signed SAML `<saml:Assertion>` XML document into a `<saml:EncryptedAssertion>`
/// element using a fresh 256-bit AES-GCM content encryption key wrapped with the SP's RSA
/// public key (`RSA-OAEP-MGF1P` / `AES-256-GCM`).
#[allow(dead_code)]
pub(crate) fn encrypt_assertion_xml(
    assertion_xml: &str,
    sp_cert_pem: &str,
) -> Result<String, ApiError> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use openssl::{rsa::Padding, x509::X509};
    use rand::RngCore;

    let cert = X509::from_pem(sp_cert_pem.as_bytes())
        .map_err(|_| invalid("invalid SP encryption certificate"))?;
    let pkey = cert
        .public_key()
        .map_err(|_| invalid("invalid SP encryption public key"))?;
    let rsa = pkey
        .rsa()
        .map_err(|_| invalid("SP encryption key must be RSA"))?;
    if rsa.size() * 8 < 2048 {
        return Err(invalid("SP encryption RSA key must be at least 2048 bits"));
    }

    let mut cek = [0u8; 32];
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut cek);
    rand::rngs::OsRng.fill_bytes(&mut iv);

    let cipher = Aes256Gcm::new_from_slice(&cek).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "cipher init failed".into(),
        )
    })?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), assertion_xml.as_bytes())
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "encryption failed".into(),
            )
        })?;
    let mut iv_and_ct = Vec::with_capacity(iv.len() + ct.len());
    iv_and_ct.extend_from_slice(&iv);
    iv_and_ct.extend_from_slice(&ct);

    let mut wrapped_key = vec![0u8; rsa.size() as usize];
    let wrapped_len = rsa
        .public_encrypt(&cek, &mut wrapped_key, Padding::PKCS1_OAEP)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "key wrap failed".into()))?;
    wrapped_key.truncate(wrapped_len);

    let wrapped_b64 = STANDARD.encode(&wrapped_key);
    let cipher_b64 = STANDARD.encode(&iv_and_ct);
    Ok(format!(
        "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">\
<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\">\
<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/>\
<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>\
<xenc:CipherData><xenc:CipherValue>{wrapped_b64}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>\
</ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{cipher_b64}</xenc:CipherValue></xenc:CipherData>\
</xenc:EncryptedData></saml:EncryptedAssertion>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cert_and_key(bits: u32) -> (PKey<openssl::pkey::Private>, String) {
        let rsa = openssl::rsa::Rsa::generate(bits).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "sp.example.test").unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        b.set_serial_number(&serial).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&pkey).unwrap();
        let nb = Asn1Time::days_from_now(0).unwrap();
        let na = Asn1Time::days_from_now(365).unwrap();
        b.set_not_before(&nb).unwrap();
        b.set_not_after(&na).unwrap();
        b.sign(&pkey, MessageDigest::sha256()).unwrap();
        let pem = String::from_utf8(b.build().to_pem().unwrap()).unwrap();
        (pkey, pem)
    }

    #[test]
    fn sso_return_is_exact() {
        let realm = Uuid::new_v4();
        assert!(valid_return(&format!(
            "/realms/{realm}/protocol/saml/sso?SAMLRequest=abc"
        )));
        assert!(valid_return(&format!(
            "/realms/{realm}/protocol/saml/sso?SAMLRequest=abc&RelayState=x"
        )));
        assert!(valid_return(&format!(
            "/realms/{realm}/protocol/saml/sso?pending={}",
            "a".repeat(64)
        )));
        assert!(!valid_return(&format!(
            "/realms/{realm}/protocol/saml/sso?pending=short"
        )));
        assert!(!valid_return(&format!(
            "/realms/{realm}/protocol/saml/sso?pending={}&RelayState=x",
            "a".repeat(64)
        )));
        assert!(!valid_return(&format!("/realms/{realm}/protocol/saml/sso")));
        assert!(!valid_return(&format!(
            "/realms/{realm}/protocol/saml/sso?SAMLRequest=a&SAMLRequest=b"
        )));
        assert!(!valid_return(&format!(
            "/realms/{realm}/protocol/saml/sso?SAMLRequest=a&next=//evil"
        )));
        assert!(!valid_return(
            "/realms/not-a-uuid/protocol/saml/sso?SAMLRequest=a"
        ));
        assert!(!valid_return(&format!(
            "//realms/{realm}/protocol/saml/sso?SAMLRequest=a"
        )));
    }

    #[test]
    fn c14n_escaping_matches_exclusive_canonicalization() {
        assert_eq!(c14n_text("a&b<c>d\"e'f"), "a&amp;b&lt;c&gt;d\"e'f");
        assert_eq!(c14n_attr("a&b<c>d\"e'f\n"), "a&amp;b&lt;c>d&quot;e'f&#xA;");
    }

    #[test]
    fn validates_sp_cert_strength_and_verifies_redirect_rsa_sha256() {
        let (weak_key, weak_pem) = test_cert_and_key(1024);
        let _ = weak_key;
        assert!(validate_sp_cert_pem(&weak_pem).is_err());

        let (pkey, pem) = test_cert_and_key(2048);
        let canonical = validate_sp_cert_pem(&pem).unwrap();
        let (other_key, _) = test_cert_and_key(2048);

        let payload = "SAMLRequest=abc123&RelayState=rs1&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256";
        let mut signer = Signer::new(MessageDigest::sha256(), &pkey).unwrap();
        signer.update(payload.as_bytes()).unwrap();
        let sig_b64 = STANDARD.encode(signer.sign_to_vec().unwrap());
        assert!(verify_redirect_rsa_sha256(payload, &sig_b64, &canonical).unwrap());
        assert!(!verify_redirect_rsa_sha256("SAMLRequest=tampered", &sig_b64, &canonical).unwrap());

        let mut wrong_signer = Signer::new(MessageDigest::sha256(), &other_key).unwrap();
        wrong_signer.update(payload.as_bytes()).unwrap();
        let wrong_sig = STANDARD.encode(wrong_signer.sign_to_vec().unwrap());
        assert!(!verify_redirect_rsa_sha256(payload, &wrong_sig, &canonical).unwrap());
    }

    #[test]
    fn parse_authn_request_enforces_destination_unique_ids_and_plain_issuer() {
        let sso_url =
            "https://idp.example/realms/00000000-0000-0000-0000-000000000001/protocol/saml/sso";
        let ok_xml = format!(
            "<samlp:AuthnRequest xmlns:samlp=\"{SAMLP}\" xmlns:saml=\"{SAML_ASSERTION}\" \
             ID=\"_req1\" Version=\"2.0\" IssueInstant=\"2026-12-12T00:00:00Z\" \
             Destination=\"{sso_url}\" AssertionConsumerServiceURL=\"https://sp.example/acs\">\
             <saml:Issuer>https://sp.example/meta</saml:Issuer></samlp:AuthnRequest>"
        );
        let parsed = parse_authn_request(&ok_xml, sso_url).unwrap();
        assert_eq!(parsed.request_id, "_req1");
        assert_eq!(parsed.sp_entity_id, "https://sp.example/meta");

        // Destination mismatch rejected.
        assert!(parse_authn_request(&ok_xml, "https://idp.example/other").is_err());

        // Comment-truncated Issuer rejected by strict_text.
        let commented = ok_xml.replace(
            "https://sp.example/meta",
            "https://sp.example/meta<!--evil-->",
        );
        assert!(parse_authn_request(&commented, sso_url).is_err());

        // Duplicate XML ID rejected.
        let dup_id = format!(
            "<samlp:AuthnRequest xmlns:samlp=\"{SAMLP}\" xmlns:saml=\"{SAML_ASSERTION}\" \
             ID=\"_req1\" Version=\"2.0\"><saml:Issuer ID=\"_req1\">https://sp.example/meta</saml:Issuer></samlp:AuthnRequest>"
        );
        assert!(parse_authn_request(&dup_id, sso_url).is_err());
    }

    #[test]
    fn validates_optional_slo_url_strictly() {
        assert_eq!(validate_optional_slo_url(None).unwrap(), None);
        assert_eq!(validate_optional_slo_url(Some("   ")).unwrap(), None);
        assert_eq!(
            validate_optional_slo_url(Some("https://sp.example/slo?app=1")).unwrap(),
            Some("https://sp.example/slo?app=1".into())
        );
        assert!(validate_optional_slo_url(Some("http://sp.example/slo")).is_err());
        assert!(validate_optional_slo_url(Some("https://sp.example/slo#frag")).is_err());
        assert!(validate_optional_slo_url(Some("https://user:pw@sp.example/slo")).is_err());
        assert!(validate_optional_slo_url(Some("https://sp.example/slo?SAMLResponse=x")).is_err());
    }

    #[test]
    fn parse_logout_request_validates_structure_destination_and_identifiers() {
        let slo_url =
            "https://idp.example/realms/00000000-0000-0000-0000-000000000001/protocol/saml/slo";
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let ok_xml = format!(
            "<samlp:LogoutRequest xmlns:samlp=\"{SAMLP}\" xmlns:saml=\"{SAML_ASSERTION}\" \
             ID=\"_slo_req_1\" Version=\"2.0\" IssueInstant=\"{now}\" Destination=\"{slo_url}\">\
             <saml:Issuer>https://sp.example/meta</saml:Issuer>\
             <saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">alice@example.test</saml:NameID>\
             <samlp:SessionIndex>_assert_1</samlp:SessionIndex>\
             </samlp:LogoutRequest>"
        );
        let parsed = parse_logout_request(&ok_xml, slo_url).unwrap();
        assert_eq!(parsed.request_id, "_slo_req_1");
        assert_eq!(parsed.sp_entity_id, "https://sp.example/meta");
        assert_eq!(parsed.name_id, "alice@example.test");
        assert_eq!(parsed.session_indexes, vec!["_assert_1"]);
        assert!(!parsed.has_enveloped_signature);
        assert!(check_signed_freshness(Some(parsed.issue_instant), "LogoutRequest").is_ok());

        // Destination mismatch and missing Destination rejected.
        assert!(parse_logout_request(&ok_xml, "https://idp.example/other").is_err());
        let no_dest = ok_xml.replace(&format!(" Destination=\"{slo_url}\""), "");
        assert!(parse_logout_request(&no_dest, slo_url).is_err());

        // Comment-truncated NameID rejected.
        let commented = ok_xml.replace("alice@example.test", "alice@example.test<!--evil-->");
        assert!(parse_logout_request(&commented, slo_url).is_err());

        // DTD rejected.
        let dtd = format!("<!DOCTYPE foo>{ok_xml}");
        assert!(parse_logout_request(&dtd, slo_url).is_err());

        // Stale IssueInstant fails freshness check.
        let stale = chrono::Utc::now() - chrono::Duration::minutes(10);
        assert!(check_signed_freshness(Some(stale.fixed_offset()), "LogoutRequest").is_err());

        // Too many SessionIndex elements rejected.
        let many_idx: String = (0..=MAX_SLO_SESSION_INDEXES)
            .map(|i| format!("<samlp:SessionIndex>_s{i}</samlp:SessionIndex>"))
            .collect();
        let too_many = ok_xml.replace(
            "<samlp:SessionIndex>_assert_1</samlp:SessionIndex>",
            &many_idx,
        );
        assert!(parse_logout_request(&too_many, slo_url).is_err());
    }

    #[test]
    fn redirect_logout_response_signature_round_trips() {
        let (pkey, pem) = test_cert_and_key(2048);
        let url_str = build_signed_redirect_logout_response(
            &pkey,
            "https://idp.example/realms/00000000-0000-0000-0000-000000000001",
            "https://sp.example/slo?app=1",
            "_slo_req_42",
            Some("state/with spaces+chars"),
        )
        .unwrap();
        let parsed_url = url::Url::parse(&url_str).unwrap();
        let raw_q = parsed_url.query().unwrap();
        let mut map = HashMap::new();
        for seg in raw_q.split('&') {
            let (k, v) = seg.split_once('=').unwrap();
            map.insert(k, v);
        }
        assert_eq!(map["app"], "1");
        let signed_input = format!(
            "SAMLResponse={}&RelayState={}&SigAlg={}",
            map["SAMLResponse"], map["RelayState"], map["SigAlg"]
        );
        let sig_b64 = decode_url_value(map["Signature"]).unwrap();
        assert!(verify_redirect_rsa_sha256(&signed_input, &sig_b64, &pem).unwrap());
        assert_eq!(
            decode_url_value(map["RelayState"]).unwrap(),
            "state/with spaces+chars"
        );
        let deflated = STANDARD
            .decode(decode_url_value(map["SAMLResponse"]).unwrap())
            .unwrap();
        let mut xml = String::new();
        DeflateDecoder::new(&deflated[..])
            .read_to_string(&mut xml)
            .unwrap();
        assert!(xml.contains("InResponseTo=\"_slo_req_42\""));
        assert!(xml.contains(STATUS_SUCCESS));
    }

    #[test]
    fn saml_idp_encrypted_assertion_wraps_payload_with_rsa_oaep_and_aes256_gcm() {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "sp.example.test").unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder
            .sign(&pkey, openssl::hash::MessageDigest::sha256())
            .unwrap();
        let pem = String::from_utf8(builder.build().to_pem().unwrap()).unwrap();
        let assertion = "<saml:Assertion ID=\"_a1\">secret</saml:Assertion>";
        let encrypted = encrypt_assertion_xml(assertion, &pem).unwrap();
        assert!(encrypted.contains("<saml:EncryptedAssertion"));
        assert!(encrypted.contains("http://www.w3.org/2009/xmlenc11#aes256-gcm"));
        assert!(encrypted.contains("http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"));
        assert!(!encrypted.contains("secret"));
        // Reject invalid certificate PEM
        assert!(encrypt_assertion_xml(assertion, "not-a-cert").is_err());
    }
}
