//! SAML Single Logout over one SP endpoint (`/saml/slo`) for both bindings.
//! - SP-initiated: a signed Redirect LogoutRequest carrying the session's NameID and
//!   SessionIndex; the local session ends before the browser leaves.
//! - IdP-initiated: a LogoutRequest ends exactly the local sessions with its NameID and
//!   SessionIndex(es), answered by a signed Redirect LogoutResponse.
//!
//! Every inbound message must be signed by a pinned IdP certificate: a detached
//! query signature (HTTP-Redirect) or an enveloped XML signature (HTTP-POST).
use crate::db::{self, RowExt};
use crate::federation_saml as saml;
use crate::*;
use axum::{
    extract::{Form, Path},
    http::{HeaderMap, HeaderValue, header::SET_COOKIE},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::read::DeflateDecoder;
use identity_entity::federation_saml_logout_transactions;
use roxmltree::{Document, Node};
use std::{collections::HashSet, io::Read};

const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const MAX_XML: usize = 128 * 1024;
const MAX_SESSION_INDEXES: usize = 16;

fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            pair.trim()
                .strip_prefix("identity_session=")
                .map(str::to_owned)
        })
        .filter(|v| {
            v.len() == 96
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}
fn expired_cookie() -> HeaderValue {
    HeaderValue::from_static("identity_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure")
}
async fn idp_slo_url(s: &AppState, pid: Uuid) -> Result<String, ApiError> {
    let config=db::raw("SELECT configuration->>'slo_redirect_url' AS slo FROM external_identity_providers WHERE id=$1").bind(pid).fetch_one(&s.pool).await.map_err(db_error)?;
    let slo: Option<String> = config.col("slo").map_err(db_error)?;
    let slo = slo.ok_or_else(|| invalid("IdP SLO URL not configured"))?;
    let target = url::Url::parse(&slo).map_err(|_| invalid("invalid IdP SLO URL"))?;
    if target.scheme() != "https"
        || target.host_str().is_none()
        || target.username() != ""
        || target.password().is_some()
        || target.fragment().is_some()
    {
        return Err(invalid("invalid IdP SLO URL"));
    }
    Ok(slo)
}
fn now_stamp() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub(crate) async fn logout_start(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    // Require a same-origin browser POST; reject cross-site form submissions.
    let expected =
        std::env::var("BROWSER_ORIGIN").map_err(|_| invalid("BROWSER_ORIGIN required"))?;
    let origin = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if origin.trim_end_matches('/') != expected.trim_end_matches('/') {
        return Err((StatusCode::FORBIDDEN, "cross-origin logout rejected".into()));
    }
    let token = session_cookie(&headers).ok_or((
        StatusCode::UNAUTHORIZED,
        "authenticated browser session required".into(),
    ))?;
    let hash = session_refresh::binding_hash(&s, &token, false)
        .await?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "authenticated browser session required".into(),
        ))?;
    let (pid, _, _) = saml::provider(&s, realm, &alias).await?;
    // Only a session established through this provider can be logged out there.
    let row=db::raw("SELECT fs.user_id,fs.transient_subject,fs.tenant_id,fs.name_id,fs.name_id_format,fs.session_index FROM federation_saml_sessions fs JOIN user_sessions ss ON ss.token_hash=fs.session_hash WHERE fs.session_hash=$1 AND fs.realm_id=$2 AND fs.provider_id=$3 AND ss.expires_at>now()")
 .bind(&hash).bind(realm).bind(pid).fetch_optional(&s.pool).await.map_err(db_error)?
 .ok_or((StatusCode::UNAUTHORIZED,"no SAML session with this provider".into()))?;
    let user: Option<Uuid> = row.col("user_id").map_err(db_error)?;
    let transient_subject: Option<Uuid> = row.col("transient_subject").map_err(db_error)?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let nameid: String = row.col("name_id").map_err(db_error)?;
    let format: Option<String> = row.col("name_id_format").map_err(db_error)?;
    let index: Option<String> = row.col("session_index").map_err(db_error)?;
    let slo = idp_slo_url(&s, pid).await?;
    let sp_entity = saml::sp_urls(realm, &alias)?.0;
    let request_id = format!("_{}", Uuid::new_v4().simple());
    let relay = saml::random_url(24);
    let xml = format!(
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}"><saml:Issuer>{}</saml:Issuer><saml:NameID{}>{}</saml:NameID>{}</samlp:LogoutRequest>"#,
        saml::xml_escape(&request_id),
        now_stamp(),
        saml::xml_escape(&slo),
        saml::xml_escape(&sp_entity),
        format
            .map(|f| format!(r#" Format="{}""#, saml::xml_escape(&f)))
            .unwrap_or_default(),
        saml::xml_escape(&nameid),
        index
            .map(|i| format!(
                "<samlp:SessionIndex>{}</samlp:SessionIndex>",
                saml::xml_escape(&i)
            ))
            .unwrap_or_default(),
    );
    // Sign before committing, so a signing failure leaves the session intact.
    let redirect = saml::signed_redirect(&slo, &xml, Some(&relay), "SAMLRequest").await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    federation_saml_logout_transactions::Entity::insert(
        federation_saml_logout_transactions::ActiveModel {
            relay_hash: Set(Sha256::digest(relay.as_bytes()).to_vec()),
            realm_id: Set(realm),
            provider_id: Set(pid),
            request_id: Set(request_id),
            user_id: Set(user),
            transient_subject: Set(transient_subject),
            tenant_id: Set(tenant),
            ..Default::default()
        },
    )
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    // Local sign-out is immediate and triggers session-bound OAuth revocation.
    db::raw("SELECT set_config('identity.bcl_initiator','idp_logout',true)")
        .execute(&tx)
        .await
        .map_err(db_error)?;
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.token_hash.eq(hash))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let mut response = redirect.into_response();
    response.headers_mut().insert(SET_COOKIE, expired_cookie());
    Ok(response)
}

fn inflate(value: &str) -> Result<String, ApiError> {
    if value.len() > MAX_XML {
        return Err(invalid("oversized SAML logout message"));
    }
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| invalid("invalid logout encoding"))?;
    let mut output = Vec::new();
    DeflateDecoder::new(bytes.as_slice())
        .take(MAX_XML as u64 + 1)
        .read_to_end(&mut output)
        .map_err(|_| invalid("invalid logout compression"))?;
    if output.len() > MAX_XML {
        return Err(invalid("oversized SAML logout message"));
    }
    String::from_utf8(output).map_err(|_| invalid("invalid logout XML"))
}
async fn openssl_verify(input: &str, signature: &[u8], cert: &str) -> Result<bool, ApiError> {
    let input_file =
        tempfile::NamedTempFile::new().map_err(|_| invalid("signature setup failure"))?;
    let signature_file =
        tempfile::NamedTempFile::new().map_err(|_| invalid("signature setup failure"))?;
    std::fs::write(input_file.path(), input).map_err(|_| invalid("signature setup failure"))?;
    std::fs::write(signature_file.path(), signature)
        .map_err(|_| invalid("signature setup failure"))?;
    // openssl dgst -verify requires a public key, not a PEM certificate.
    let pubkey = tokio::process::Command::new("openssl")
        .args(["x509", "-in", cert, "-pubkey", "-noout"])
        .output()
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "certificate verifier unavailable".into(),
            )
        })?;
    if !pubkey.status.success() {
        return Ok(false);
    }
    let pubkey_file =
        tempfile::NamedTempFile::new().map_err(|_| invalid("verification setup failure"))?;
    std::fs::write(pubkey_file.path(), pubkey.stdout)
        .map_err(|_| invalid("verification setup failure"))?;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::process::Command::new("openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(pubkey_file.path())
            .arg("-signature")
            .arg(signature_file.path())
            .arg(input_file.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::REQUEST_TIMEOUT,
            "SAML verification timeout".into(),
        )
    })?
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "signature verifier unavailable".into(),
        )
    })?;
    Ok(result.status.success())
}

/// A logout message whose signature has been verified.
struct Inbound {
    xml: String,
    relay: Option<String>,
    is_request: bool,
}

/// The decoded parameters and the exact signed octets of an HTTP-Redirect query
/// (SAML Bindings 3.4.4.1): the original percent-encoded values in protocol order.
struct RedirectQuery {
    param: &'static str,
    message: String,
    relay: Option<String>,
    signed_input: String,
    signature: Vec<u8>,
}
fn parse_redirect(raw: &str) -> Result<RedirectQuery, ApiError> {
    if raw.len() > 2 * MAX_XML {
        return Err(invalid("oversized SAML redirect query"));
    }
    let mut encoded = std::collections::HashMap::new();
    for segment in raw.split('&') {
        let (key, value) = segment
            .split_once('=')
            .ok_or(invalid("malformed SAML redirect query"))?;
        if !matches!(
            key,
            "SAMLRequest" | "SAMLResponse" | "RelayState" | "SigAlg" | "Signature"
        ) {
            continue;
        }
        if encoded.insert(key, value).is_some() {
            return Err(invalid("duplicate SAML parameter"));
        }
    }
    let decode = |v: &str| -> Result<String, ApiError> {
        url::form_urlencoded::parse(format!("v={v}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .ok_or(invalid("invalid SAML parameter encoding"))
    };
    let param = match (
        encoded.contains_key("SAMLRequest"),
        encoded.contains_key("SAMLResponse"),
    ) {
        (true, false) => "SAMLRequest",
        (false, true) => "SAMLResponse",
        _ => return Err(invalid("exactly one SAML message required")),
    };
    let sig_alg = encoded
        .get("SigAlg")
        .copied()
        .ok_or(invalid("unsigned SAML logout message"))?;
    if decode(sig_alg)? != RSA_SHA256 {
        return Err(invalid("unsupported SAML logout signature"));
    }
    let signature = STANDARD
        .decode(decode(
            encoded
                .get("Signature")
                .copied()
                .ok_or(invalid("unsigned SAML logout message"))?,
        )?)
        .map_err(|_| invalid("invalid signature"))?;
    let relay_raw = encoded.get("RelayState").copied();
    let signed_input = format!(
        "{param}={}{}&SigAlg={sig_alg}",
        encoded[param],
        relay_raw
            .map(|r| format!("&RelayState={r}"))
            .unwrap_or_default()
    );
    Ok(RedirectQuery {
        param,
        message: decode(encoded[param])?,
        relay: relay_raw.map(decode).transpose()?,
        signed_input,
        signature,
    })
}
async fn verified_redirect(raw: &str, alias: &str) -> Result<Inbound, ApiError> {
    let q = parse_redirect(raw)?;
    let mut valid = false;
    for cert in saml::trusted_cert_paths(alias)? {
        if openssl_verify(&q.signed_input, &q.signature, &cert).await? {
            valid = true;
            break;
        }
    }
    if !valid {
        return Err((
            StatusCode::UNAUTHORIZED,
            "untrusted SAML logout message".into(),
        ));
    }
    let xml = inflate(&q.message)?;
    // The Redirect binding carries no XML signature; refuse a second trust path.
    let doc = parse_logout(&xml)?;
    if doc
        .descendants()
        .any(|n| n.has_tag_name((saml::DSIG, "Signature")))
    {
        return Err(invalid(
            "embedded signature not allowed in Redirect binding",
        ));
    }
    Ok(Inbound {
        is_request: q.param == "SAMLRequest",
        xml,
        relay: q.relay,
    })
}
async fn verified_post(form: SloForm, alias: &str) -> Result<Inbound, ApiError> {
    let (is_request, encoded) = match (form.saml_request, form.saml_response) {
        (Some(v), None) => (true, v),
        (None, Some(v)) => (false, v),
        _ => return Err(invalid("exactly one SAML message required")),
    };
    if encoded.len() > 2 * MAX_XML {
        return Err(invalid("oversized SAML logout message"));
    }
    let raw = STANDARD
        .decode(encoded.trim())
        .map_err(|_| invalid("invalid logout encoding"))?;
    let xml = String::from_utf8(raw).map_err(|_| invalid("invalid logout XML"))?;
    let local = if is_request {
        "LogoutRequest"
    } else {
        "LogoutResponse"
    };
    let id = {
        let doc = parse_logout(&xml)?;
        let root = doc.root_element();
        let id = root
            .attribute("ID")
            .filter(|id| saml::valid_id(id))
            .ok_or(invalid("invalid message ID"))?;
        let signatures = saml::children(root, saml::DSIG, "Signature");
        if signatures.len() != 1
            || doc
                .descendants()
                .filter(|n| n.has_tag_name((saml::DSIG, "Signature")))
                .count()
                != 1
        {
            return Err((
                StatusCode::UNAUTHORIZED,
                "exactly one enveloped logout signature required".into(),
            ));
        }
        saml::validate_enveloped_signature(signatures[0], id)?;
        id.to_owned()
    };
    saml::verify_trusted(xml.as_bytes(), (saml::SAMLP, local), &id, alias).await?;
    Ok(Inbound {
        xml,
        relay: form.relay_state,
        is_request,
    })
}
fn parse_logout(xml: &str) -> Result<Document<'_>, ApiError> {
    if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        return Err(invalid("DTD forbidden"));
    }
    Document::parse(xml).map_err(|_| invalid("invalid SAML logout XML"))
}
/// Checks shared by LogoutRequest and LogoutResponse: version, ID, unique IDs,
/// Destination, freshness and exact Issuer. Returns the message ID.
fn validate_common<'a>(
    root: Node<'a, '_>,
    local: &str,
    destination: &str,
    issuer: &str,
) -> Result<&'a str, ApiError> {
    if !root.has_tag_name((saml::SAMLP, local)) || root.attribute("Version") != Some("2.0") {
        return Err(invalid("unexpected SAML logout message"));
    }
    let id = root
        .attribute("ID")
        .filter(|id| saml::valid_id(id))
        .ok_or(invalid("invalid message ID"))?;
    let mut ids = HashSet::new();
    if root
        .descendants()
        .filter_map(|n| n.attribute("ID"))
        .any(|id| !ids.insert(id))
    {
        return Err(invalid("duplicate XML ID"));
    }
    if root.attribute("Destination") != Some(destination) {
        return Err(invalid("invalid logout destination"));
    }
    let issued = saml::timestamp(root.attribute("IssueInstant").unwrap_or(""))?;
    let now = chrono::Utc::now();
    if issued > now + chrono::Duration::seconds(60) || issued < now - chrono::Duration::minutes(5) {
        return Err(invalid("stale or future logout message"));
    }
    let issuers = saml::children(root, saml::SAML, "Issuer");
    if issuers.len() != 1 || saml::strict_text(issuers[0])? != issuer {
        return Err(invalid("logout issuer mismatch"));
    }
    Ok(id)
}

/// An IdP LogoutRequest, after signature verification.
struct LogoutRequest {
    id: String,
    name_id: String,
    format: Option<String>,
    session_indexes: Vec<String>,
}
fn parse_logout_request(
    xml: &str,
    destination: &str,
    issuer: &str,
) -> Result<LogoutRequest, ApiError> {
    let doc = parse_logout(xml)?;
    let root = doc.root_element();
    let id = validate_common(root, "LogoutRequest", destination, issuer)?;
    if let Some(expiry) = root.attribute("NotOnOrAfter")
        && saml::timestamp(expiry)? <= chrono::Utc::now() - chrono::Duration::seconds(60)
    {
        return Err(invalid("expired logout request"));
    }
    if root.children().any(|n| {
        n.has_tag_name((saml::SAML, "BaseID")) || n.has_tag_name((saml::SAML, "EncryptedID"))
    }) {
        return Err(invalid("unsupported logout subject"));
    }
    let names = saml::children(root, saml::SAML, "NameID");
    if names.len() != 1 {
        return Err(invalid("exactly one NameID required"));
    }
    let name_id = saml::strict_text(names[0])?;
    if name_id.is_empty() || name_id.len() > 512 {
        return Err(invalid("invalid NameID"));
    }
    let indexes = saml::children(root, saml::SAMLP, "SessionIndex");
    if indexes.len() > MAX_SESSION_INDEXES {
        return Err(invalid("too many SessionIndex values"));
    }
    let session_indexes = indexes
        .into_iter()
        .map(|n| {
            saml::strict_text(n).and_then(|v| {
                if v.is_empty() || v.len() > 256 {
                    Err(invalid("invalid SessionIndex"))
                } else {
                    Ok(v.to_owned())
                }
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(LogoutRequest {
        id: id.to_owned(),
        name_id: name_id.to_owned(),
        format: names[0].attribute("Format").map(str::to_owned),
        session_indexes,
    })
}
/// A LogoutResponse to our own LogoutRequest: returns (response ID, InResponseTo).
fn parse_logout_response(
    xml: &str,
    destination: &str,
    issuer: &str,
) -> Result<(String, String), ApiError> {
    let doc = parse_logout(xml)?;
    let root = doc.root_element();
    let id = validate_common(root, "LogoutResponse", destination, issuer)?;
    let request_id = root
        .attribute("InResponseTo")
        .ok_or(invalid("missing logout correlation"))?;
    let status = saml::elem(root, saml::SAMLP, "Status")
        .and_then(|n| saml::elem(n, saml::SAMLP, "StatusCode"))
        .and_then(|n| n.attribute("Value"));
    if status != Some(SUCCESS) {
        return Err(invalid("remote logout unsuccessful"));
    }
    Ok((id.to_owned(), request_id.to_owned()))
}

async fn handle(
    s: &AppState,
    realm: Uuid,
    alias: &str,
    headers: &HeaderMap,
    inbound: Inbound,
) -> Result<Response, ApiError> {
    let (pid, issuer, _) = saml::provider(s, realm, alias).await?;
    let destination = saml::slo_url(realm, alias)?;
    if inbound
        .relay
        .as_ref()
        .is_some_and(|r| r.len() > 256 || r.chars().any(char::is_control))
    {
        return Err(invalid("invalid RelayState"));
    }
    if inbound.is_request {
        idp_logout(
            s,
            realm,
            alias,
            pid,
            headers,
            &inbound,
            &destination,
            &issuer,
        )
        .await
    } else {
        sp_logout_completed(s, realm, pid, &inbound, &destination, &issuer).await
    }
}

#[allow(clippy::too_many_arguments)]
async fn idp_logout(
    s: &AppState,
    realm: Uuid,
    alias: &str,
    pid: Uuid,
    headers: &HeaderMap,
    inbound: &Inbound,
    destination: &str,
    issuer: &str,
) -> Result<Response, ApiError> {
    let request = parse_logout_request(&inbound.xml, destination, issuer)?;
    let slo = idp_slo_url(s, pid).await?;
    let sp_entity = saml::sp_urls(realm, alias)?.0;
    let xml = format!(
        r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_{}" Version="2.0" IssueInstant="{}" Destination="{}" InResponseTo="{}"><saml:Issuer>{}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{SUCCESS}"/></samlp:Status></samlp:LogoutResponse>"#,
        Uuid::new_v4().simple(),
        now_stamp(),
        saml::xml_escape(&slo),
        saml::xml_escape(&request.id),
        saml::xml_escape(&sp_entity),
    );
    let redirect =
        saml::signed_redirect(&slo, &xml, inbound.relay.as_deref(), "SAMLResponse").await?;
    // Resolve this browser's rotating cookie before the sessions are deleted.
    let presented = session_refresh::cookie_binding(s, headers, false).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let fresh = db::raw("INSERT INTO federation_saml_logout_request_replay(provider_id,request_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(pid).bind(&request.id).execute(&tx).await.map_err(db_error)?;
    if fresh != 1 {
        return Err((StatusCode::UNAUTHORIZED, "replayed logout request".into()));
    }
    db::raw("SELECT set_config('identity.bcl_initiator','idp_logout',true)")
        .execute(&tx)
        .await
        .map_err(db_error)?;
    // No SessionIndex means every session of this subject at this IdP.
    let ended: Vec<Vec<u8>> = db::raw("DELETE FROM user_sessions WHERE token_hash IN (SELECT session_hash FROM federation_saml_sessions WHERE realm_id=$1 AND provider_id=$2 AND name_id=$3 AND ($4::text IS NULL OR name_id_format IS NULL OR name_id_format=$4) AND (cardinality($5::text[])=0 OR session_index=ANY($5))) RETURNING token_hash")
        .bind(realm).bind(pid).bind(&request.name_id).bind(&request.format).bind(&request.session_indexes)
        .fetch_scalar_all(&tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let mut response = redirect.into_response();
    if presented.as_ref().is_some_and(|hash| ended.contains(hash)) {
        response.headers_mut().insert(SET_COOKIE, expired_cookie());
    }
    Ok(response)
}

async fn sp_logout_completed(
    s: &AppState,
    realm: Uuid,
    pid: Uuid,
    inbound: &Inbound,
    destination: &str,
    issuer: &str,
) -> Result<Response, ApiError> {
    let (response_id, request_id) = parse_logout_response(&inbound.xml, destination, issuer)?;
    let relay = inbound
        .relay
        .as_deref()
        .ok_or(invalid("missing RelayState"))?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let consumed=db::raw("DELETE FROM federation_saml_logout_transactions WHERE relay_hash=$1 AND realm_id=$2 AND provider_id=$3 AND request_id=$4 AND expires_at>now() RETURNING relay_hash")
 .bind(Sha256::digest(relay.as_bytes()).to_vec()).bind(realm).bind(pid).bind(&request_id).fetch_optional(&tx).await.map_err(db_error)?;
    if consumed.is_none() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "unknown or replayed logout transaction".into(),
        ));
    }
    let res=db::raw("INSERT INTO federation_saml_logout_replay(provider_id,response_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
 .bind(pid).bind(&response_id).execute(&tx).await.map_err(db_error)?;
    if res != 1 {
        return Err((StatusCode::UNAUTHORIZED, "replayed logout response".into()));
    }
    tx.commit().await.map_err(db_error)?;
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        "Logout completed",
    )
        .into_response())
}

pub(crate) async fn slo_redirect(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Result<Response, ApiError> {
    let raw = raw.ok_or(invalid("missing redirect query"))?;
    let inbound = verified_redirect(&raw, &alias).await?;
    handle(&s, realm, &alias, &headers, inbound).await
}

#[derive(Deserialize)]
pub(crate) struct SloForm {
    #[serde(rename = "SAMLRequest")]
    saml_request: Option<String>,
    #[serde(rename = "SAMLResponse")]
    saml_response: Option<String>,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}
pub(crate) async fn slo_post(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<SloForm>,
) -> Result<Response, ApiError> {
    let inbound = verified_post(form, &alias).await?;
    handle(&s, realm, &alias, &headers, inbound).await
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEST: &str = "https://sp.example/slo";
    const IDP: &str = "https://idp.example";
    fn request(extra: &str, body: &str) -> String {
        format!(
            r#"<p:LogoutRequest xmlns:p="{}" xmlns:s="{}" ID="_req12345" Version="2.0" IssueInstant="{}" Destination="{DEST}"{extra}><s:Issuer>{IDP}</s:Issuer>{body}</p:LogoutRequest>"#,
            saml::SAMLP,
            saml::SAML,
            now_stamp()
        )
    }
    #[test]
    fn logout_request_extracts_subject_and_session_indexes() {
        let r = parse_logout_request(
            &request(
                "",
                r#"<s:NameID Format="urn:f">alice</s:NameID><p:SessionIndex>s1</p:SessionIndex><p:SessionIndex>s2</p:SessionIndex>"#,
            ),
            DEST,
            IDP,
        )
        .unwrap();
        assert_eq!(
            (r.name_id.as_str(), r.format.as_deref()),
            ("alice", Some("urn:f"))
        );
        assert_eq!(r.session_indexes, ["s1", "s2"]);
    }
    #[test]
    fn logout_request_rejects_unsafe_shapes() {
        let ok = "<s:NameID>alice</s:NameID>";
        for (extra, body) in [
            ("", "<s:NameID>al<!---->ice</s:NameID>"),
            ("", "<s:NameID>a</s:NameID><s:NameID>b</s:NameID>"),
            ("", "<s:EncryptedID/><s:NameID>a</s:NameID>"),
            ("", ""),
            (r#" NotOnOrAfter="2000-01-01T00:00:00Z""#, ok),
            (
                "",
                "<s:NameID>a</s:NameID><p:SessionIndex><x/></p:SessionIndex>",
            ),
        ] {
            assert!(
                parse_logout_request(&request(extra, body), DEST, IDP).is_err(),
                "{body}"
            );
        }
        let base = request("", ok);
        assert!(parse_logout_request(&base, "https://other.example/slo", IDP).is_err());
        assert!(parse_logout_request(&base, DEST, "https://evil.example").is_err());
        let stale = base.replace(&now_stamp(), "2000-01-01T00:00:00Z");
        assert!(parse_logout_request(&stale, DEST, IDP).is_err());
        let dtd = format!("<!DOCTYPE x>{base}");
        assert!(parse_logout_request(&dtd, DEST, IDP).is_err());
        let duplicate = base.replace("</s:Issuer>", r#"</s:Issuer><s:x ID="_req12345"/>"#);
        assert!(parse_logout_request(&duplicate, DEST, IDP).is_err());
    }
    #[test]
    fn redirect_signed_input_keeps_original_encoding_and_order() {
        let q = parse_redirect(
            "Signature=AA%3D%3D&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256&RelayState=a%2Bb&SAMLRequest=eJw%2B&extra=1",
        )
        .unwrap();
        assert_eq!(
            q.signed_input,
            "SAMLRequest=eJw%2B&RelayState=a%2Bb&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256"
        );
        assert_eq!(
            (q.message.as_str(), q.relay.as_deref()),
            ("eJw+", Some("a+b"))
        );
        for bad in [
            "SAMLRequest=x&SAMLResponse=y&SigAlg=a&Signature=AA%3D%3D",
            "SAMLRequest=x&SAMLRequest=y&SigAlg=a&Signature=AA%3D%3D",
            "SAMLRequest=x&Signature=AA%3D%3D",
            "SAMLRequest=x&SigAlg=http%3A%2F%2Fwww.w3.org%2F2000%2F09%2Fxmldsig%23rsa-sha1&Signature=AA%3D%3D",
        ] {
            assert!(parse_redirect(bad).is_err(), "{bad}");
        }
    }
}
