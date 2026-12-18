//! SAML 2.0 inbound broker: SP initiated Redirect binding and transaction persistence.
//! SAML broker with assertion verification, signed Redirect AuthnRequests, and
//! trusted certificate rollover. See docs/SAML-ITERATION19.md for constraints.
use crate::db::{self, RowExt};
use crate::*;
use axum::http::{HeaderValue, header::SET_COOKIE};
use axum::{
    extract::{Form, Path, Query},
    http::header,
    response::{IntoResponse, Redirect},
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::{Compression, write::DeflateEncoder};
use identity_entity::{
    external_identity_providers, federation_saml_sessions, federation_saml_transactions,
};
use rand::{RngCore, rngs::OsRng};
use roxmltree::{Document, Node};
use std::io::Write;
use std::path::{Path as FilePath, PathBuf};
use std::sync::OnceLock;

/// Install prefixes searched after PATH. Service managers (launchd, systemd, IDE launchers) often
/// start the API with a minimal PATH that omits Homebrew's bin directory.
const XMLSEC1_DIRS: [&str; 3] = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"];

fn resolve_xmlsec1(
    explicit: Option<String>,
    path_var: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let usable = |p: &FilePath| p.is_absolute() && p.is_file();
    // An explicit setting is authoritative: if it is wrong, fail closed rather than run a
    // different binary than the operator configured.
    if let Some(explicit) = explicit.filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        return usable(&p).then_some(p);
    }
    path_var
        .iter()
        .flat_map(std::env::split_paths)
        .chain(XMLSEC1_DIRS.iter().map(PathBuf::from))
        .map(|dir| dir.join("xmlsec1"))
        .find(|p| usable(p))
}

/// Absolute path of the xmlsec1 executable: `XMLSEC1_PATH`, then PATH, then [`XMLSEC1_DIRS`].
pub(crate) fn xmlsec1() -> Option<&'static FilePath> {
    static XMLSEC1: OnceLock<Option<PathBuf>> = OnceLock::new();
    XMLSEC1
        .get_or_init(|| {
            resolve_xmlsec1(std::env::var("XMLSEC1_PATH").ok(), std::env::var_os("PATH"))
        })
        .as_deref()
}
fn xmlsec1_command() -> Result<tokio::process::Command, ApiError> {
    xmlsec1().map(tokio::process::Command::new).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "XML signature verifier unavailable".into(),
    ))
}
/// Startup diagnostic so a missing verifier is visible before the first SAML login.
pub(crate) fn log_xmlsec1_runtime() {
    match xmlsec1() {
        Some(path) => eprintln!("SAML XML security runtime: {}", path.display()),
        None => eprintln!(
            "warning: xmlsec1 not found (set XMLSEC1_PATH or install libxmlsec1/xmlsec1); SAML assertions will be rejected"
        ),
    }
}

#[derive(Deserialize)]
pub(crate) struct StartQuery {
    return_to: String,
}
#[derive(Deserialize)]
pub(crate) struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    #[serde(rename = "RelayState")]
    relay_state: String,
}

fn safe_origin() -> Result<String, ApiError> {
    let base = std::env::var("BROWSER_ORIGIN").map_err(|_| invalid("BROWSER_ORIGIN required"))?;
    let u = url::Url::parse(&base).map_err(|_| invalid("invalid origin"))?;
    if !matches!(u.scheme(), "https" | "http")
        || u.host_str().is_none()
        || (u.scheme() == "http" && u.host_str() != Some("localhost"))
        || u.path() != "/"
        || u.query().is_some()
        || u.fragment().is_some()
        || u.username() != ""
        || u.password().is_some()
    {
        return Err(invalid("invalid SP origin"));
    }
    Ok(base.trim_end_matches('/').to_owned())
}
pub(super) fn sp_urls(realm: Uuid, alias: &str) -> Result<(String, String), ApiError> {
    let origin = safe_origin()?;
    Ok((
        format!("{origin}/realms/{realm}/broker/{alias}/saml/metadata"),
        format!("{origin}/realms/{realm}/broker/{alias}/saml/acs"),
    ))
}
/// The single SP SingleLogoutService endpoint for both bindings, requests and responses.
pub(super) fn slo_url(realm: Uuid, alias: &str) -> Result<String, ApiError> {
    Ok(format!(
        "{}/realms/{realm}/broker/{alias}/saml/slo",
        safe_origin()?
    ))
}
pub(super) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
pub(super) fn random_url(n: usize) -> String {
    let mut bytes = vec![0; n];
    OsRng.fill_bytes(&mut bytes);
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.encode(bytes)
}
pub(super) async fn provider(
    s: &AppState,
    realm: Uuid,
    alias: &str,
) -> Result<(Uuid, String, String), ApiError> {
    let row = external_identity_providers::Entity::find()
        .filter(external_identity_providers::COLUMN.realm_id.eq(realm))
        .filter(external_identity_providers::COLUMN.alias.eq(alias))
        .filter(external_identity_providers::COLUMN.protocol.eq("saml"))
        .filter(external_identity_providers::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((
            StatusCode::NOT_FOUND,
            "SAML provider not found or disabled".into(),
        ))?;
    let entity = row.configuration["idp_entity_id"]
        .as_str()
        .ok_or(invalid("invalid SAML IdP entity ID"))?
        .to_owned();
    let sso = row.configuration["sso_redirect_url"]
        .as_str()
        .ok_or(invalid("invalid IdP redirect URL"))?
        .to_owned();
    let parsed = url::Url::parse(&sso).map_err(|_| invalid("invalid IdP redirect URL"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || parsed.username() != ""
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(invalid("invalid SAML IdP redirect URL"));
    }
    Ok((row.id, entity, sso))
}
// Sign Redirect binding query bytes (not the DEFLATE XML) per SAML Bindings 3.4.4.
pub(super) async fn signed_redirect(
    sso: &str,
    xml: &str,
    relay: Option<&str>,
    param: &str,
) -> Result<Redirect, ApiError> {
    let key = crate::saml_keys::load()?.signing_key;
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(xml.as_bytes())
        .map_err(|_| invalid("SAML compression failed"))?;
    let request = BASE64_STANDARD.encode(
        enc.finish()
            .map_err(|_| invalid("SAML compression failed"))?,
    );
    let sig_alg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    let encoded_request =
        url::form_urlencoded::byte_serialize(request.as_bytes()).collect::<String>();
    let encoded_relay = relay
        .map(|r| {
            format!(
                "&RelayState={}",
                url::form_urlencoded::byte_serialize(r.as_bytes()).collect::<String>()
            )
        })
        .unwrap_or_default();
    let encoded_alg = url::form_urlencoded::byte_serialize(sig_alg.as_bytes()).collect::<String>();
    let signing_input = format!("{param}={encoded_request}{encoded_relay}&SigAlg={encoded_alg}");
    let mut file =
        tempfile::NamedTempFile::new().map_err(|_| invalid("SAML signing setup failed"))?;
    file.write_all(signing_input.as_bytes())
        .map_err(|_| invalid("SAML signing setup failed"))?;
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::process::Command::new("openssl")
            .args(["dgst", "-sha256", "-sign", &key])
            .arg(file.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| (StatusCode::REQUEST_TIMEOUT, "SAML signing timeout".into()))?
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenSSL signer unavailable".into(),
        )
    })?;
    if !output.status.success() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "SAML signing failed".into(),
        ));
    }
    let signature = BASE64_STANDARD.encode(output.stdout);
    let encoded_sig =
        url::form_urlencoded::byte_serialize(signature.as_bytes()).collect::<String>();
    let mut location = url::Url::parse(sso).map_err(|_| invalid("invalid SSO URL"))?;
    // Original IdP query parameters are not retained: preserve only an allowlisted target
    // to avoid signed query injection or duplicate SAMLRequest parameters.
    location.set_query(Some(&format!("{signing_input}&Signature={encoded_sig}")));
    Ok(Redirect::to(location.as_str()))
}
fn key_info(base64_der: &str) -> String {
    format!(
        r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{base64_der}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#
    )
}
/// SP metadata: signing certificates (active first), the active encryption certificate
/// with the only algorithms the ACS accepts, and a bounded validUntil.
pub(crate) async fn metadata(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = provider(&s, realm, &alias).await?;
    let (entity, acs) = sp_urls(realm, &alias)?;
    let keys = crate::saml_keys::load()?;
    let mut descriptors = keys
        .signing_certs
        .iter()
        .map(|cert| {
            format!(
                r#"<md:KeyDescriptor use="signing">{}</md:KeyDescriptor>"#,
                key_info(cert)
            )
        })
        .collect::<String>();
    if let Some(cert) = &keys.encryption_cert {
        descriptors.push_str(&format!(
            r#"<md:KeyDescriptor use="encryption">{}<md:EncryptionMethod Algorithm="{XENC11}aes256-gcm"/><md:EncryptionMethod Algorithm="{XENC11}aes128-gcm"/><md:EncryptionMethod Algorithm="{XENC11}rsa-oaep"/></md:KeyDescriptor>"#,
            key_info(cert)
        ));
    }
    let slo = xml_escape(&slo_url(realm, &alias)?);
    let valid_until = keys.valid_until.format("%Y-%m-%dT%H:%M:%SZ");
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}" validUntil="{valid_until}"><md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{}<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{slo}"/><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{slo}"/><md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{}" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>"#,
        xml_escape(&entity),
        descriptors,
        xml_escape(&acs)
    );
    Ok((
        [
            (header::CONTENT_TYPE, "application/samlmetadata+xml"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        xml,
    ))
}
const BINDING_COOKIE: &str = "identity_saml_binding";
/// The ACS is reached by a cross-site POST from the IdP, so the binding cookie must be
/// `SameSite=None`, which browsers accept only with `Secure` (localhost counts as secure).
fn binding_cookie(
    realm: Uuid,
    alias: &str,
    value: &str,
    max_age: u32,
) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!(
        "{BINDING_COOKIE}={value}; Path=/realms/{realm}/broker/{alias}/saml/; HttpOnly; Secure; SameSite=None; Max-Age={max_age}"
    ))
    .map_err(|_| invalid("invalid cookie"))
}
pub(crate) async fn start(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    Query(q): Query<StartQuery>,
) -> Result<impl IntoResponse, ApiError> {
    if !browser::valid_return(&q.return_to)
        || !q.return_to.starts_with(&format!("/realms/{realm}/"))
    {
        return Err(invalid("invalid return URL"));
    }
    let (pid, idp_entity, sso) = provider(&s, realm, &alias).await?;
    let (sp_entity, acs) = sp_urls(realm, &alias)?;
    let request_id = format!("_{}", Uuid::new_v4().simple());
    let relay = random_url(24);
    let binding = random_url(32);
    federation_saml_transactions::Entity::insert(federation_saml_transactions::ActiveModel {
        relay_hash: Set(Sha256::digest(relay.as_bytes()).to_vec()),
        realm_id: Set(realm),
        provider_id: Set(pid),
        request_id: Set(request_id.clone()),
        return_to: Set(q.return_to.clone()),
        browser_binding: Set(Sha256::digest(binding.as_bytes()).to_vec()),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    let issue_time = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy AllowCreate="false"/></samlp:AuthnRequest>"#,
        xml_escape(&request_id),
        issue_time,
        xml_escape(&sso),
        xml_escape(&acs),
        xml_escape(&sp_entity)
    );
    // Fail closed if signing configuration is missing; never emit unsigned AuthnRequests.
    let _ = idp_entity;
    let mut response = signed_redirect(&sso, &xml, Some(&relay), "SAMLRequest")
        .await?
        .into_response();
    response
        .headers_mut()
        .insert(SET_COOKIE, binding_cookie(realm, &alias, &binding, 300)?);
    Ok(response)
}

// Only a directly contained, individually signed Assertion is trusted. The XMLSec
// executable is a hardened external cryptographic verifier; unverified XML is never
// allowed to mint a local identity session.
pub(super) const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub(super) const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub(super) const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
pub(super) fn elem<'a, 'input>(
    n: Node<'a, 'input>,
    ns: &str,
    local: &str,
) -> Option<Node<'a, 'input>> {
    n.children().find(|v| {
        v.is_element() && v.tag_name().namespace() == Some(ns) && v.tag_name().name() == local
    })
}
pub(super) fn children<'a, 'input>(
    n: Node<'a, 'input>,
    ns: &str,
    local: &str,
) -> Vec<Node<'a, 'input>> {
    n.children()
        .filter(|v| {
            v.is_element() && v.tag_name().namespace() == Some(ns) && v.tag_name().name() == local
        })
        .collect()
}
/// Value of a simple-content element. Exclusive c14n drops comments from the signed digest
/// while `text()` returns only the first text fragment, so `victim<!---->.evil` would be read
/// as `victim`. Anything other than a single text child is rejected.
pub(super) fn strict_text<'a>(n: Node<'a, '_>) -> Result<&'a str, ApiError> {
    if n.children().count() > 1 || n.children().any(|c| !c.is_text()) {
        return Err(invalid("SAML value must be plain text"));
    }
    Ok(n.text().unwrap_or("").trim())
}
fn strict_child_text<'a>(
    n: Node<'a, '_>,
    ns: &str,
    local: &str,
) -> Result<Option<&'a str>, ApiError> {
    elem(n, ns, local).map(strict_text).transpose()
}
pub(super) fn timestamp(t: &str) -> Result<chrono::DateTime<chrono::FixedOffset>, ApiError> {
    chrono::DateTime::parse_from_rfc3339(t).map_err(|_| invalid("invalid SAML timestamp"))
}
pub(super) fn trusted_cert_paths(alias: &str) -> Result<Vec<String>, ApiError> {
    if alias.is_empty()
        || alias.len() > 80
        || !alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(invalid("invalid provider alias"));
    }
    // Explicitly allow multiple administrator-managed trust anchors during IdP rollover.
    // Never trust certificates embedded in SAML responses.
    let key = format!(
        "SAML_IDP_CERTS_{}",
        alias.to_ascii_uppercase().replace('-', "_")
    );
    let legacy = format!(
        "SAML_IDP_CERT_{}",
        alias.to_ascii_uppercase().replace('-', "_")
    );
    let raw = std::env::var(&key)
        .or_else(|_| std::env::var(&legacy))
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "trusted SAML IdP certificates not configured".into(),
            )
        })?;
    let paths: Vec<String> = raw
        .split(',')
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .collect();
    if paths.is_empty() || paths.len() > 4 || paths.iter().any(|v| !FilePath::new(v).is_file()) {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "trusted IdP certificate set unavailable".into(),
        ));
    }
    Ok(paths)
}
const TRUSTED_KEY_NAME: &str = "identity-trusted-idp-key";
// KeyInfo is excluded by the required enveloped-signature transform. Replace
// only that unsigned hint with an operator-owned key name, retaining every byte
// of SignedInfo and the assertion content. Never let embedded keys/URLs choose
// a trust anchor, and do not use xmlsec's lax key-search fallback.
fn bind_verification_key(
    xml: &[u8],
    (ns, local): (&str, &str),
    id: &str,
) -> Result<Vec<u8>, ApiError> {
    let text = std::str::from_utf8(xml).map_err(|_| invalid("invalid signature XML"))?;
    let doc = Document::parse(text).map_err(|_| invalid("invalid signature XML"))?;
    let signed: Vec<_> = doc
        .descendants()
        .filter(|n| n.has_tag_name((ns, local)) && n.attribute("ID") == Some(id))
        .collect();
    if signed.len() != 1 {
        return Err(invalid("ambiguous signed element"));
    }
    let signatures = children(signed[0], DSIG, "Signature");
    if signatures.len() != 1 {
        return Err(invalid("ambiguous assertion signature"));
    }
    let keys = children(signatures[0], DSIG, "KeyInfo");
    if keys.len() > 1 {
        return Err(invalid("ambiguous signature key hints"));
    }
    let range = if let Some(key) = keys.first() {
        key.range()
    } else {
        let sig = signatures[0].range();
        let offset = text[sig.clone()]
            .rfind("</")
            .ok_or(invalid("invalid signature element"))?
            + sig.start;
        offset..offset
    };
    let key_info = format!(
        "<trusted:KeyInfo xmlns:trusted=\"{DSIG}\"><trusted:KeyName>{TRUSTED_KEY_NAME}</trusted:KeyName></trusted:KeyInfo>"
    );
    let mut result = Vec::with_capacity(xml.len() + key_info.len());
    result.extend_from_slice(&xml[..range.start]);
    result.extend_from_slice(key_info.as_bytes());
    result.extend_from_slice(&xml[range.end..]);
    Ok(result)
}
async fn verify_signature(
    xml: &[u8],
    target: (&str, &str),
    id: &str,
    cert: &str,
) -> Result<(), ApiError> {
    // xmlsec1 starts at the element with the selected ID; no embedded KeyInfo trust.
    // Disable external refs and network access through the xmlsec URI allowlist.
    let file =
        tempfile::NamedTempFile::new().map_err(|_| invalid("SAML verification setup failed"))?;
    let bound = bind_verification_key(xml, target, id)?;
    std::fs::write(file.path(), bound).map_err(|_| invalid("SAML verification setup failed"))?;
    let id_attr = format!("{}:{}", target.0, target.1);
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        xmlsec1_command()?
            .args([
                "--verify",
                "--enabled-reference-uris",
                "empty,same-doc",
                "--id-attr:ID",
                &id_attr,
                "--node-id",
                id,
                "--enabled-key-data",
                "key-name",
                "--pubkey-cert-pem:identity-trusted-idp-key",
                cert,
            ])
            .arg(file.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::REQUEST_TIMEOUT,
            "SAML signature verification timed out".into(),
        )
    })?
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "XML signature verifier unavailable".into(),
        )
    })?;
    if !out.status.success() {
        return Err((StatusCode::UNAUTHORIZED, "SAML signature rejected".into()));
    }
    Ok(())
}
/// Verify the enveloped signature of the element `target` with `id` against an explicit PEM
/// certificate (used for SP-signed AuthnRequests on the SAML IdP endpoint).
pub(super) async fn verify_enveloped_with_pem(
    xml: &[u8],
    target: (&str, &str),
    id: &str,
    cert_pem: &str,
) -> Result<(), ApiError> {
    let cert_file =
        tempfile::NamedTempFile::new().map_err(|_| invalid("SAML verification setup failed"))?;
    std::fs::write(cert_file.path(), cert_pem)
        .map_err(|_| invalid("SAML verification setup failed"))?;
    let cert_path = cert_file
        .path()
        .to_str()
        .ok_or_else(|| invalid("SAML verification setup failed"))?;
    verify_signature(xml, target, id, cert_path).await
}
/// Verify the enveloped signature of the element `target` with `id` against the
/// operator-pinned certificates for `alias`. Callers validate structure first.
pub(super) async fn verify_trusted(
    xml: &[u8],
    target: (&str, &str),
    id: &str,
    alias: &str,
) -> Result<(), ApiError> {
    for cert in trusted_cert_paths(alias)? {
        if verify_signature(xml, target, id, &cert).await.is_ok() {
            return Ok(());
        }
    }
    Err((
        StatusCode::UNAUTHORIZED,
        "SAML signature rejected by all trusted certificates".into(),
    ))
}
pub(super) fn valid_id(id: &str) -> bool {
    id.len() > 5
        && id.len() < 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}
/// Structural profile for one enveloped signature over the element with `id`.
pub(super) fn validate_enveloped_signature(
    signature: Node<'_, '_>,
    id: &str,
) -> Result<(), ApiError> {
    let signed_info = elem(signature, DSIG, "SignedInfo").ok_or(invalid("missing SignedInfo"))?;
    let refs = children(signed_info, DSIG, "Reference");
    if refs.len() != 1 || refs[0].attribute("URI") != Some(format!("#{id}").as_str()) {
        return Err(invalid("signature must reference the signed element"));
    }
    validate_signature_transforms(signed_info, refs[0])?;
    let method = elem(signed_info, DSIG, "SignatureMethod")
        .and_then(|n| n.attribute("Algorithm"))
        .unwrap_or("");
    if !matches!(
        method,
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
            | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
            | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
    ) {
        return Err(invalid("unsupported signature algorithm"));
    }
    let digest = elem(refs[0], DSIG, "DigestMethod")
        .and_then(|n| n.attribute("Algorithm"))
        .unwrap_or("");
    if !matches!(
        digest,
        "http://www.w3.org/2001/04/xmlenc#sha256"
            | "http://www.w3.org/2001/04/xmldsig-more#sha384"
            | "http://www.w3.org/2001/04/xmlenc#sha512"
    ) {
        return Err(invalid("unsupported digest algorithm"));
    }
    Ok(())
}
/// The optional Response-level signature: a direct child of Response that
/// precedes the assertion, so xmlsec1 starting at the Response finds it first.
fn response_signature<'a, 'input>(
    resp: Node<'a, 'input>,
) -> Result<Option<Node<'a, 'input>>, ApiError> {
    let signatures = children(resp, DSIG, "Signature");
    if signatures.len() > 1 {
        return Err(invalid("ambiguous response signature"));
    }
    let Some(signature) = signatures.first().copied() else {
        return Ok(None);
    };
    let assertion = resp.children().find(|n| {
        n.has_tag_name((SAML, "Assertion")) || n.has_tag_name((SAML, "EncryptedAssertion"))
    });
    if assertion.is_some_and(|a| a.range().start < signature.range().start) {
        return Err(invalid("response signature must precede the assertion"));
    }
    let id = resp.attribute("ID").ok_or(invalid("missing response ID"))?;
    validate_enveloped_signature(signature, id)?;
    Ok(Some(signature))
}
/// Verify a Response-level signature when the IdP sends one. It must be checked
/// on the bytes as received, because it covers the ciphertext of encrypted assertions.
async fn verify_response_signature(raw: &[u8], alias: &str) -> Result<(), ApiError> {
    let text = std::str::from_utf8(raw).map_err(|_| invalid("non-UTF8 SAML response"))?;
    let doc = Document::parse(text).map_err(|_| invalid("malformed SAML XML"))?;
    let resp = doc.root_element();
    if !resp.has_tag_name((SAMLP, "Response")) {
        return Err(invalid("invalid SAML response"));
    }
    if response_signature(resp)?.is_none() {
        return Ok(());
    }
    let id = resp.attribute("ID").ok_or(invalid("missing response ID"))?;
    verify_trusted(raw, (SAMLP, "Response"), id, alias).await
}
/// IdP session details used to correlate later LogoutRequests.
fn session_details(xml: &str) -> Result<(Option<String>, Option<String>), ApiError> {
    let doc = Document::parse(xml).map_err(|_| invalid("malformed SAML XML"))?;
    let assertion =
        elem(doc.root_element(), SAML, "Assertion").ok_or(invalid("missing assertion"))?;
    let format = elem(assertion, SAML, "Subject")
        .and_then(|s| elem(s, SAML, "NameID"))
        .and_then(|n| n.attribute("Format"));
    let index = elem(assertion, SAML, "AuthnStatement").and_then(|n| n.attribute("SessionIndex"));
    let bounded = |v: Option<&str>| match v {
        Some(v) if v.is_empty() || v.len() > 256 || v.chars().any(char::is_control) => {
            Err(invalid("invalid SAML session attribute"))
        }
        v => Ok(v.map(str::to_owned)),
    };
    Ok((bounded(format)?, bounded(index)?))
}
// A reference to the right ID is insufficient if XPath/XSLT can exclude the
// subject from the digest. Accept only transforms that cover the entire assertion
// except its enveloped signature, followed by exclusive canonicalization.
const EXCLUSIVE_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED_SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
fn validate_signature_transforms(
    signed_info: Node<'_, '_>,
    reference: Node<'_, '_>,
) -> Result<(), ApiError> {
    let canonicalization = children(signed_info, DSIG, "CanonicalizationMethod");
    if canonicalization.len() != 1
        || canonicalization[0].attribute("Algorithm") != Some(EXCLUSIVE_C14N)
    {
        return Err(invalid("unsupported signature canonicalization"));
    }
    let containers = children(reference, DSIG, "Transforms");
    if containers.len() != 1 {
        return Err(invalid("signature transforms required"));
    }
    let transforms: Vec<_> = containers[0].children().filter(Node::is_element).collect();
    if transforms.len() != 2
        || !transforms[0].has_tag_name((DSIG, "Transform"))
        || transforms[0].attribute("Algorithm") != Some(ENVELOPED_SIGNATURE)
        || !transforms[1].has_tag_name((DSIG, "Transform"))
        || transforms[1].attribute("Algorithm") != Some(EXCLUSIVE_C14N)
        || transforms
            .iter()
            .any(|node| node.children().any(|child| child.is_element()))
        || canonicalization[0]
            .children()
            .any(|child| child.is_element())
    {
        return Err(invalid("unsupported signature transform profile"));
    }
    Ok(())
}
fn validate_assertion(
    xml: &str,
    request_id: &str,
    issuer: &str,
    sp: &str,
    acs: &str,
) -> Result<(String, String, String), ApiError> {
    if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        return Err(invalid("DTD is forbidden"));
    }
    let doc = Document::parse(xml).map_err(|_| invalid("malformed SAML XML"))?;
    let resp = doc.root_element();
    if !resp.has_tag_name((SAMLP, "Response")) || resp.attribute("Version") != Some("2.0") {
        return Err(invalid("invalid SAML response"));
    }
    if resp.attribute("Destination") != Some(acs)
        || resp.attribute("InResponseTo") != Some(request_id)
    {
        return Err(invalid("unmatched SAML response"));
    }
    if children(resp, SAML, "Issuer").len() != 1
        || strict_child_text(resp, SAML, "Issuer")? != Some(issuer)
    {
        return Err(invalid("response issuer mismatch"));
    }
    let status = elem(resp, SAMLP, "Status")
        .and_then(|s| elem(s, SAMLP, "StatusCode"))
        .and_then(|s| s.attribute("Value"));
    if status != Some("urn:oasis:names:tc:SAML:2.0:status:Success") {
        return Err(invalid("SAML authentication unsuccessful"));
    }
    let assertions = children(resp, SAML, "Assertion");
    if assertions.len() != 1
        || resp
            .descendants()
            .filter(|n| n.has_tag_name((SAML, "Assertion")))
            .count()
            != 1
    {
        return Err(invalid("exactly one direct assertion required"));
    }
    let a = assertions[0];
    let id = a
        .attribute("ID")
        .filter(|v| valid_id(v))
        .ok_or(invalid("invalid assertion ID"))?;
    let response_id = resp
        .attribute("ID")
        .filter(|v| !v.is_empty() && v.len() < 256)
        .ok_or(invalid("missing response ID"))?;
    let ids: Vec<&str> = doc
        .descendants()
        .filter(|n| n.is_element())
        .filter_map(|n| n.attribute("ID"))
        .collect();
    let mut dedup = std::collections::HashSet::new();
    if ids.iter().any(|id| !dedup.insert(*id)) {
        return Err(invalid("duplicate XML IDs"));
    }
    if children(a, SAML, "Issuer").len() != 1
        || strict_child_text(a, SAML, "Issuer")? != Some(issuer)
    {
        return Err(invalid("assertion issuer mismatch"));
    }
    let signatures = children(a, DSIG, "Signature");
    let response_signed = response_signature(resp)?.is_some();
    if signatures.len() != 1
        || doc
            .descendants()
            .filter(|n| n.has_tag_name((DSIG, "Signature")))
            .count()
            != 1 + usize::from(response_signed)
    {
        return Err(invalid("expected exactly one assertion signature"));
    }
    validate_enveloped_signature(signatures[0], id)?;
    let now = chrono::Utc::now();
    let skew = chrono::Duration::seconds(60);
    let conditions = elem(a, SAML, "Conditions").ok_or(invalid("missing conditions"))?;
    let nb = timestamp(
        conditions
            .attribute("NotBefore")
            .ok_or(invalid("missing NotBefore"))?,
    )?;
    let na = timestamp(
        conditions
            .attribute("NotOnOrAfter")
            .ok_or(invalid("missing NotOnOrAfter"))?,
    )?;
    if now + skew < nb || now - skew >= na || na - nb > chrono::Duration::hours(1) {
        return Err(invalid("assertion outside valid window"));
    }
    let restrictions = children(conditions, SAML, "AudienceRestriction");
    if restrictions.len() != 1
        || children(restrictions[0], SAML, "Audience").len() != 1
        || strict_child_text(restrictions[0], SAML, "Audience")? != Some(sp)
    {
        return Err(invalid("invalid audience"));
    }
    let subject = elem(a, SAML, "Subject").ok_or(invalid("missing subject"))?;
    if children(subject, SAML, "NameID").len() != 1 {
        return Err(invalid("exactly one NameID required"));
    }
    let nameid = strict_child_text(subject, SAML, "NameID")?
        .filter(|v| !v.is_empty() && v.len() < 512)
        .ok_or(invalid("missing NameID"))?;
    let confirmations = children(subject, SAML, "SubjectConfirmation");
    if confirmations.len() != 1
        || confirmations[0].attribute("Method") != Some("urn:oasis:names:tc:SAML:2.0:cm:bearer")
    {
        return Err(invalid("unsupported confirmation"));
    }
    let data = elem(confirmations[0], SAML, "SubjectConfirmationData")
        .ok_or(invalid("missing confirmation data"))?;
    if data.attribute("InResponseTo") != Some(request_id)
        || data.attribute("Recipient") != Some(acs)
    {
        return Err(invalid("invalid subject recipient"));
    }
    let subject_exp = timestamp(
        data.attribute("NotOnOrAfter")
            .ok_or(invalid("missing subject expiry"))?,
    )?;
    if now - skew >= subject_exp
        || subject_exp.with_timezone(&chrono::Utc) - now > chrono::Duration::hours(1)
    {
        return Err(invalid("expired confirmation"));
    }
    if children(a, SAML, "AuthnStatement").len() != 1 {
        return Err(invalid("missing authentication statement"));
    }
    Ok((id.to_owned(), response_id.to_owned(), nameid.to_owned()))
}
// Decrypt exactly one response-level EncryptedAssertion, without treating the
// decrypted plaintext as authenticated. Signature and condition checks run below.
const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11: &str = "http://www.w3.org/2009/xmlenc11#";
fn is_encrypted_assertion(xml: &str) -> Result<bool, ApiError> {
    if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        return Err(invalid("DTD forbidden"));
    }
    let doc = Document::parse(xml).map_err(|_| invalid("malformed SAML response"))?;
    let root = doc.root_element();
    if !root.has_tag_name((SAMLP, "Response")) {
        return Err(invalid("SAML Response required"));
    }
    let encrypted = children(root, SAML, "EncryptedAssertion");
    let clear = children(root, SAML, "Assertion");
    let count = doc
        .descendants()
        .filter(|n| n.has_tag_name((SAML, "EncryptedAssertion")))
        .count();
    if count == 0 {
        return Ok(false);
    }
    if count != 1 || encrypted.len() != 1 || !clear.is_empty() {
        return Err(invalid("mixed or nested assertions forbidden"));
    }
    let ed = children(encrypted[0], XENC, "EncryptedData");
    if ed.len() != 1
        || encrypted[0]
            .descendants()
            .filter(|n| n.has_tag_name((XENC, "EncryptedData")))
            .count()
            != 1
    {
        return Err(invalid("one encrypted data element required"));
    }
    // Reject unsupported algorithms before calling the external decryptor.
    let method = elem(ed[0], XENC, "EncryptionMethod")
        .and_then(|n| n.attribute("Algorithm"))
        .unwrap_or("");
    if !matches!(
        method,
        "http://www.w3.org/2009/xmlenc11#aes128-gcm" | "http://www.w3.org/2009/xmlenc11#aes256-gcm"
    ) {
        return Err(invalid("unsupported assertion encryption algorithm"));
    }
    let keys: Vec<_> = encrypted[0]
        .descendants()
        .filter(|n| n.has_tag_name((XENC, "EncryptedKey")))
        .collect();
    if keys.len() != 1 {
        return Err(invalid("exactly one EncryptedKey required"));
    }
    let km = elem(keys[0], XENC, "EncryptionMethod")
        .and_then(|n| n.attribute("Algorithm"))
        .unwrap_or("");
    if km != format!("{XENC11}rsa-oaep") {
        return Err(invalid("RSA-OAEP required for key transport"));
    }
    // CipherReference may refer to remote/local resources and is not allowed.
    if encrypted[0]
        .descendants()
        .any(|n| n.has_tag_name((XENC, "CipherReference")))
    {
        return Err(invalid("external cipher references forbidden"));
    }
    Ok(true)
}
async fn decrypt_with(input: &FilePath, key: &str) -> Result<Option<Vec<u8>>, ApiError> {
    let output = tempfile::NamedTempFile::new().map_err(|_| invalid("decryption setup failed"))?;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        xmlsec1_command()?
            // IdPs such as Keycloak omit KeyInfo inside EncryptedKey; signature
            // verification still uses strict search against pinned certificates.
            .args([
                "--decrypt",
                "--lax-key-search",
                "--enabled-cipher-reference-uris",
                "empty,same-doc",
                "--privkey-pem",
                key,
                "--output",
            ])
            .arg(output.path())
            .arg(input)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::REQUEST_TIMEOUT,
            "SAML decryption timed out".into(),
        )
    })?
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "SAML decryption tool unavailable".into(),
        )
    })?;
    if !result.status.success() {
        return Ok(None);
    }
    std::fs::read(output.path())
        .map(Some)
        .map_err(|_| invalid("invalid decryption output"))
}
/// Try the active decryption key, then retiring keys. Each attempt loads exactly
/// one SP key, so `--lax-key-search` can never select a key from the message.
async fn decrypt_saml_response(raw: &[u8]) -> Result<Vec<u8>, ApiError> {
    let keys = crate::saml_keys::load()?.decryption_keys;
    if keys.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "SAML decryption key not configured".into(),
        ));
    }
    let input = tempfile::NamedTempFile::new().map_err(|_| invalid("decryption setup failed"))?;
    std::fs::write(input.path(), raw).map_err(|_| invalid("decryption input failed"))?;
    let mut plain = None;
    for key in &keys {
        if let Some(output) = decrypt_with(input.path(), key).await? {
            plain = Some(output);
            break;
        }
    }
    let plain = plain.ok_or((StatusCode::UNAUTHORIZED, "SAML decryption rejected".into()))?;
    if plain.len() > 512 * 1024 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "decrypted assertion too large".into(),
        ));
    }
    let text = std::str::from_utf8(&plain).map_err(|_| invalid("non-UTF8 decrypted SAML"))?;
    let unwrapped = unwrap_decrypted_assertion(text)?;
    if is_encrypted_assertion(&unwrapped)? {
        return Err(invalid("nested encrypted assertions forbidden"));
    }
    Ok(unwrapped.into_bytes())
}

/// xmlsec1 replaces only EncryptedData, leaving the plaintext Assertion inside
/// EncryptedAssertion. Lift it to a direct Response child so the normal
/// single-assertion validation and signature checks apply unchanged.
fn unwrap_decrypted_assertion(text: &str) -> Result<String, ApiError> {
    let doc = Document::parse(text).map_err(|_| invalid("malformed decrypted SAML"))?;
    let root = doc.root_element();
    let wrappers = children(root, SAML, "EncryptedAssertion");
    let total = doc
        .descendants()
        .filter(|n| n.has_tag_name((SAML, "EncryptedAssertion")))
        .count();
    if !root.has_tag_name((SAMLP, "Response")) || wrappers.len() != 1 || total != 1 {
        return Err(invalid("one decrypted assertion required"));
    }
    let wrapper = wrappers[0];
    let mut assertion = None;
    for child in wrapper.children() {
        if child.is_text() && child.text().is_some_and(|t| t.trim().is_empty()) {
            continue;
        }
        if child.has_tag_name((SAML, "Assertion")) && assertion.is_none() {
            assertion = Some(child);
        } else if !child.has_tag_name((XENC, "EncryptedKey")) {
            return Err(invalid("unexpected content in decrypted assertion"));
        }
    }
    let assertion = assertion.ok_or_else(|| invalid("decryption produced no assertion"))?;
    if doc
        .descendants()
        .any(|n| n.has_tag_name((XENC, "EncryptedData")))
    {
        return Err(invalid("undecrypted data remains"));
    }
    let outer = wrapper.range();
    Ok(format!(
        "{}{}{}",
        &text[..outer.start],
        &text[assertion.range()],
        &text[outer.end..]
    ))
}

pub(crate) async fn acs(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(req): Form<AcsForm>,
) -> Result<impl IntoResponse, ApiError> {
    // The response must arrive in the browser that started the login (login-CSRF protection).
    let binding = browser::cookie_value(&headers, BINDING_COOKIE)
        .filter(|v| v.len() == 43)
        .map(|v| Sha256::digest(v.as_bytes()).to_vec())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "login not started in this browser".into(),
        ))?;
    if req.saml_response.len() > 1024 * 1024 || req.relay_state.len() > 256 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "SAML payload too large".into(),
        ));
    }
    let raw = STANDARD
        .decode(&req.saml_response)
        .map_err(|_| invalid("invalid SAMLResponse encoding"))?;
    if raw.len() > 512 * 1024 {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "SAML XML too large".into()));
    }
    let incoming = std::str::from_utf8(&raw).map_err(|_| invalid("non-UTF8 SAML response"))?;
    let decrypted = if is_encrypted_assertion(incoming)? {
        Some(decrypt_saml_response(&raw).await?)
    } else {
        None
    };
    let validated_raw = decrypted.as_deref().unwrap_or(&raw);
    let xml = std::str::from_utf8(validated_raw).map_err(|_| invalid("non-UTF8 SAML response"))?;
    let (pid, issuer, _) = provider(&s, realm, &alias).await?;
    let row=db::raw("SELECT request_id,return_to FROM federation_saml_transactions WHERE relay_hash=$1 AND realm_id=$2 AND provider_id=$3 AND browser_binding=$4 AND expires_at>now()")
 .bind(Sha256::digest(req.relay_state.as_bytes()).to_vec()).bind(realm).bind(pid).bind(&binding).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or((StatusCode::UNAUTHORIZED,"unknown or expired relay state".into()))?;
    let request_id: String = row.col("request_id").map_err(db_error)?;
    let ret: String = row.col("return_to").map_err(db_error)?;
    let (sp, acs_url) = sp_urls(realm, &alias)?;
    let (assertion_id, response_id, external_sub) =
        validate_assertion(xml, &request_id, &issuer, &sp, &acs_url)?;
    verify_response_signature(&raw, &alias).await?;
    verify_trusted(validated_raw, (SAML, "Assertion"), &assertion_id, &alias).await?;
    let (name_id_format, session_index) = session_details(xml)?;
    // Atomic one-time transaction consumption and persistent replay guard.
    let tx = s.pool.begin().await.map_err(db_error)?;
    let consumed=db::raw("DELETE FROM federation_saml_transactions WHERE relay_hash=$1 AND realm_id=$2 AND provider_id=$3 AND browser_binding=$4 AND expires_at>now() RETURNING request_id")
 .bind(Sha256::digest(req.relay_state.as_bytes()).to_vec()).bind(realm).bind(pid).bind(&binding).fetch_optional(&tx).await.map_err(db_error)?;
    if consumed
        .as_ref()
        .and_then(|r| r.col::<String>("request_id").ok())
        .as_deref()
        != Some(request_id.as_str())
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            "SAML transaction already used".into(),
        ));
    }
    let replay=db::raw("INSERT INTO federation_saml_replay(provider_id,assertion_id,response_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
 .bind(pid).bind(&assertion_id).bind(&response_id).execute(&tx).await.map_err(db_error)?;
    if replay != 1 {
        return Err((StatusCode::UNAUTHORIZED, "replayed SAML assertion".into()));
    }
    let linked=db::raw("SELECT l.user_id FROM external_identity_links l JOIN users u ON u.id=l.user_id AND u.tenant_id=l.tenant_id WHERE l.provider_id=$1 AND l.realm_id=$2 AND l.issuer=$3 AND l.external_sub=$4 AND u.enabled")
 .bind(pid).bind(realm).bind(&issuer).bind(&external_sub).fetch_optional(&tx).await.map_err(db_error)?;
    let tenant = realms::Entity::find_by_id(realm)
        .one(&tx)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("record".into())))?
        .tenant_id;
    tx.commit().await.map_err(db_error)?;
    if !browser::valid_return(&ret) || !ret.starts_with(&format!("/realms/{realm}/")) {
        return Err(invalid("invalid saved return path"));
    }
    let is_transient_provider = external_identity_providers::Entity::find_by_id(pid)
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("record".into())))?
        .configuration["transient_users"]
        .as_bool()
        .unwrap_or(false);
    if is_transient_provider {
        let (transient_sub, token) = crate::transient::issue_broker_session(
            &s,
            crate::transient::TransientLogin {
                tenant,
                realm,
                provider_id: pid,
                provider_alias: &alias,
                protocol: "saml",
                username: Some(&external_sub),
                email: None,
                first_name: None,
                last_name: None,
            },
        )
        .await?;
        federation_saml_sessions::Entity::insert(federation_saml_sessions::ActiveModel {
            session_hash: Set(Sha256::digest(token.as_bytes()).to_vec()),
            realm_id: Set(realm),
            provider_id: Set(pid),
            tenant_id: Set(tenant),
            user_id: Set(None),
            transient_subject: Set(Some(transient_sub)),
            name_id: Set(external_sub.clone()),
            name_id_format: Set(name_id_format.clone()),
            session_index: Set(session_index.clone()),
            ..Default::default()
        })
        .exec_without_returning(&s.pool)
        .await
        .map_err(db_error)?;
        let suffix = if browser::secure_cookie() {
            "; Secure"
        } else {
            ""
        };
        let mut response = Redirect::to(&ret).into_response();
        response.headers_mut().insert(
            SET_COOKIE,
            HeaderValue::from_str(&format!(
                "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{suffix}"
            ))
            .map_err(|_| invalid("invalid session cookie"))?,
        );
        response
            .headers_mut()
            .append(SET_COOKIE, binding_cookie(realm, &alias, "", 0)?);
        return Ok(response);
    }
    let Some(linked) = linked else {
        // Same-NameID accounts are not matched: the user must prove ownership or create one.
        let (redirect, pending) = crate::first_broker_login::begin(
            &s,
            crate::first_broker_login::Unlinked {
                realm,
                provider: pid,
                tenant,
                protocol: "saml",
                issuer: &issuer,
                subject: &external_sub,
                username: None,
                email: None,
                first_name: None,
                last_name: None,
                session_data: serde_json::json!({ "name_id_format": name_id_format, "session_index": session_index }),
                return_to: &ret,
            },
        )
        .await?;
        let mut response = redirect.into_response();
        response.headers_mut().insert(SET_COOKIE, pending);
        response
            .headers_mut()
            .append(SET_COOKIE, binding_cookie(realm, &alias, "", 0)?);
        return Ok(response);
    };
    let user: Uuid = linked.col("user_id").map_err(db_error)?;
    let auth_version = current_auth_version(&s.pool, tenant, user).await?;
    let token = issue_session(
        &s,
        tenant,
        user,
        &assurance::Assurance {
            amr: vec!["federated".into()],
            acr: "urn:identity:loa:1".into(),
        },
        auth_version,
    )
    .await?;
    federation_saml_sessions::Entity::insert(federation_saml_sessions::ActiveModel {
        session_hash: Set(Sha256::digest(token.as_bytes()).to_vec()),
        realm_id: Set(realm),
        provider_id: Set(pid),
        tenant_id: Set(tenant),
        user_id: Set(Some(user)),
        name_id: Set(external_sub),
        name_id_format: Set(name_id_format),
        session_index: Set(session_index),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    let suffix = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let mut response = Redirect::to(&ret).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{suffix}"
        ))
        .map_err(|_| invalid("invalid session cookie"))?,
    );
    response
        .headers_mut()
        .append(SET_COOKIE, binding_cookie(realm, &alias, "", 0)?);
    Ok(response)
}
#[cfg(test)]
mod tests {
    use super::*;
    // Structural pre-verification fixtures only. These deliberately contain no
    // real signature and never stand in for xmlsec/IdP interoperability tests.
    fn structural_response() -> String {
        let before = (chrono::Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
        let after = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        format!(
            r##"<p:Response xmlns:p="{SAMLP}" xmlns:s="{SAML}" xmlns:ds="{DSIG}" ID="response-test" Version="2.0" Destination="https://sp.example/acs" InResponseTo="request-test">
<s:Issuer>https://idp.example</s:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
<s:Assertion ID="assertion-test" Version="2.0"><s:Issuer>https://idp.example</s:Issuer>
<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{EXCLUSIVE_C14N}"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
<ds:Reference URI="#assertion-test"><ds:Transforms><ds:Transform Algorithm="{ENVELOPED_SIGNATURE}"/><ds:Transform Algorithm="{EXCLUSIVE_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>
<s:Subject><s:NameID>synthetic-subject</s:NameID><s:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><s:SubjectConfirmationData Recipient="https://sp.example/acs" InResponseTo="request-test" NotOnOrAfter="{after}"/></s:SubjectConfirmation></s:Subject>
<s:Conditions NotBefore="{before}" NotOnOrAfter="{after}"><s:AudienceRestriction><s:Audience>https://sp.example/metadata</s:Audience></s:AudienceRestriction></s:Conditions>
<s:AuthnStatement AuthnInstant="{before}"><s:AuthnContext><s:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</s:AuthnContextClassRef></s:AuthnContext></s:AuthnStatement></s:Assertion></p:Response>"##
        )
    }
    fn structural_check(xml: &str) -> Result<(String, String, String), ApiError> {
        validate_assertion(
            xml,
            "request-test",
            "https://idp.example",
            "https://sp.example/metadata",
            "https://sp.example/acs",
        )
    }
    fn wrap_assertion(xml: &str, extra: &str) -> String {
        let start = xml.find("<s:Assertion").unwrap();
        let end = xml.find("</s:Assertion>").unwrap() + "</s:Assertion>".len();
        format!(
            "{}<s:EncryptedAssertion>{extra}{}</s:EncryptedAssertion>{}",
            &xml[..start],
            &xml[start..end],
            &xml[end..]
        )
    }
    #[test]
    fn decrypted_assertion_is_lifted_only_from_exact_shape() {
        let base = structural_response();
        let lifted = unwrap_decrypted_assertion(&wrap_assertion(&base, "")).unwrap();
        assert_eq!(lifted, base);
        assert!(structural_check(&lifted).is_ok());
        let key = format!(r#"<x:EncryptedKey xmlns:x="{XENC}"/>"#);
        assert!(unwrap_decrypted_assertion(&wrap_assertion(&base, &key)).is_ok());
        let data = format!(r#"<x:EncryptedData xmlns:x="{XENC}"/>"#);
        for extra in [
            "<s:Issuer>https://idp.example</s:Issuer>",
            "<!-- injected -->",
            "text",
            r#"<s:Assertion ID="second"/>"#,
            data.as_str(),
        ] {
            assert!(
                unwrap_decrypted_assertion(&wrap_assertion(&base, extra)).is_err(),
                "{extra}"
            );
        }
        let empty = wrap_assertion(&base, "").replace(
            &base[base.find("<s:Assertion").unwrap()..base.find("</s:Assertion>").unwrap() + 14],
            "",
        );
        assert!(unwrap_decrypted_assertion(&empty).is_err());
        assert!(unwrap_decrypted_assertion(&base).is_err());
        let other_root = wrap_assertion(&base, "").replace("p:Response", "p:LogoutResponse");
        assert!(unwrap_decrypted_assertion(&other_root).is_err());
    }
    fn response_sig(reference: &str, transform: &str) -> String {
        format!(
            r##"<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{EXCLUSIVE_C14N}"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#{reference}"><ds:Transforms><ds:Transform Algorithm="{ENVELOPED_SIGNATURE}"/><ds:Transform Algorithm="{transform}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>"##
        )
    }
    #[test]
    fn response_level_signature_profile() {
        let base = structural_response();
        let after_issuer =
            |sig: &str| base.replacen("</s:Issuer>", &format!("</s:Issuer>{sig}"), 1);
        let good = response_sig("response-test", EXCLUSIVE_C14N);
        assert!(structural_check(&after_issuer(&good)).is_ok());
        let wrong_ref = response_sig("assertion-test", EXCLUSIVE_C14N);
        let xslt = response_sig(
            "response-test",
            "http://www.w3.org/TR/1999/REC-xslt-19991116",
        );
        for bad in [
            after_issuer(&wrong_ref),
            after_issuer(&xslt),
            after_issuer(&format!("{good}{good}")),
            base.replace("</p:Response>", &format!("{good}</p:Response>")),
        ] {
            assert!(structural_check(&bad).is_err());
        }
    }
    #[test]
    fn saml_whole_assertion_transform_profile_is_accepted() {
        assert_eq!(
            structural_check(&structural_response()).unwrap(),
            (
                "assertion-test".into(),
                "response-test".into(),
                "synthetic-subject".into()
            )
        );
    }
    #[test]
    fn saml_xpath_and_xslt_cannot_exclude_signed_identity() {
        for algorithm in [
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
            "http://www.w3.org/TR/1999/REC-xslt-19991116",
            "http://www.w3.org/2002/06/xmldsig-filter2",
        ] {
            let xml = structural_response().replace(
                &format!("<ds:Transform Algorithm=\"{EXCLUSIVE_C14N}\"/>"),
                &format!("<ds:Transform Algorithm=\"{algorithm}\"><ds:XPath>not(ancestor-or-self::s:Subject)</ds:XPath></ds:Transform>"));
            assert!(
                structural_check(&xml).is_err(),
                "must reject identity-excluding transform"
            );
        }
    }
    #[test]
    fn saml_missing_and_reordered_transforms_reject() {
        let original = structural_response();
        let transforms = format!(
            "<ds:Transforms><ds:Transform Algorithm=\"{ENVELOPED_SIGNATURE}\"/><ds:Transform Algorithm=\"{EXCLUSIVE_C14N}\"/></ds:Transforms>"
        );
        assert!(structural_check(&original.replace(&transforms, "")).is_err());
        let reversed = format!(
            "<ds:Transforms><ds:Transform Algorithm=\"{EXCLUSIVE_C14N}\"/><ds:Transform Algorithm=\"{ENVELOPED_SIGNATURE}\"/></ds:Transforms>"
        );
        assert!(structural_check(&original.replace(&transforms, &reversed)).is_err());
    }
    #[test]
    fn saml_wrong_reference_duplicate_ids_and_audience_reject() {
        let xml = structural_response();
        assert!(
            structural_check(&xml.replace("URI=\"#assertion-test\"", "URI=\"#response-test\""))
                .is_err()
        );
        assert!(
            structural_check(&xml.replace("ID=\"response-test\"", "ID=\"assertion-test\""))
                .is_err()
        );
        assert!(
            structural_check(&xml.replace(
                "https://sp.example/metadata",
                "https://other.example/metadata"
            ))
            .is_err()
        );
    }
    #[test]
    fn saml_comment_truncation_and_mixed_content_reject() {
        let xml = structural_response();
        assert!(structural_check(&xml).is_ok());
        for (from, to) in [
            ("synthetic-subject", "synthetic-subject<!---->.evil"),
            ("synthetic-subject", "<!---->synthetic-subject"),
            ("synthetic-subject", "synthetic<?pi x?>-subject"),
            ("synthetic-subject", "synthetic-<s:X/>subject"),
            (
                "<s:Issuer>https://idp.example</s:Issuer><p:Status>",
                "<s:Issuer>https://idp.example<!---->.evil</s:Issuer><p:Status>",
            ),
            (
                "https://sp.example/metadata</s:Audience>",
                "https://sp.example/metadata<!---->.evil</s:Audience>",
            ),
        ] {
            let mutated = xml.replacen(from, to, 1);
            assert_ne!(mutated, xml, "fixture must contain {from}");
            assert!(structural_check(&mutated).is_err(), "{to} must reject");
        }
        let extra = xml.replacen(
            "</s:NameID>",
            "</s:NameID><s:NameID>other-subject</s:NameID>",
            1,
        );
        assert!(
            structural_check(&extra).is_err(),
            "second NameID must reject"
        );
    }
    #[test]
    fn xmlsec1_resolution_prefers_explicit_path_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("xmlsec1");
        std::fs::write(&fake, b"").unwrap();
        let explicit = Some(fake.display().to_string());
        assert_eq!(resolve_xmlsec1(explicit, None), Some(fake.clone()));
        let path_var = Some(dir.path().as_os_str().to_owned());
        assert_eq!(resolve_xmlsec1(None, path_var.clone()), Some(fake.clone()));
        // A wrong explicit setting never falls back to PATH or the standard directories.
        let missing = Some(dir.path().join("absent").display().to_string());
        assert_eq!(resolve_xmlsec1(missing, path_var.clone()), None);
        assert_eq!(resolve_xmlsec1(Some("xmlsec1".into()), path_var), None);
        // Relative PATH entries are ignored.
        assert!(
            resolve_xmlsec1(None, Some(".".into()))
                .is_none_or(|p| XMLSEC1_DIRS.iter().any(|d| p.starts_with(d)))
        );
    }
    #[tokio::test]
    async fn saml_real_xmlsec_verification_rejects_tamper_and_wrong_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut certs = Vec::new();
        let mut keys = Vec::new();
        for name in ["signer", "other"] {
            let key = dir.path().join(format!("{name}.key"));
            let cert = dir.path().join(format!("{name}.pem"));
            let result = tokio::process::Command::new("openssl")
                .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
                .arg(&key)
                .arg("-out")
                .arg(&cert)
                .args(["-subj", "/CN=synthetic-xmlsec-test", "-days", "1"])
                .output()
                .await
                .unwrap();
            assert!(
                result.status.success(),
                "ephemeral test certificate generation failed"
            );
            keys.push(key);
            certs.push(cert);
        }
        let template = structural_response().replace(
            "</ds:Signature>",
            "<ds:KeyInfo><ds:KeyName>fixture-key</ds:KeyName></ds:KeyInfo></ds:Signature>",
        );
        let input = dir.path().join("template.xml");
        let output = dir.path().join("signed.xml");
        std::fs::write(&input, template).unwrap();
        let result = xmlsec1_command()
            .expect("xmlsec1 runtime required for this test")
            .args([
                "--sign",
                "--id-attr:ID",
                "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
                "--privkey-pem:fixture-key",
            ])
            .arg(format!("{},{}", keys[0].display(), certs[0].display()))
            .arg("--output")
            .arg(&output)
            .arg(&input)
            .output()
            .await
            .unwrap();
        assert!(result.status.success(), "xmlsec1 test signing failed");
        let signed = std::fs::read_to_string(output).unwrap();
        assert!(structural_check(&signed).is_ok());
        assert!(
            verify_signature(
                signed.as_bytes(),
                (SAML, "Assertion"),
                "assertion-test",
                certs[0].to_str().unwrap()
            )
            .await
            .is_ok()
        );
        assert!(
            verify_signature(
                signed
                    .replace("synthetic-subject", "changed-subject")
                    .as_bytes(),
                (SAML, "Assertion"),
                "assertion-test",
                certs[0].to_str().unwrap()
            )
            .await
            .is_err()
        );
        assert!(
            verify_signature(
                signed.as_bytes(),
                (SAML, "Assertion"),
                "assertion-test",
                certs[1].to_str().unwrap()
            )
            .await
            .is_err()
        );
        let doc = Document::parse(&signed).unwrap();
        let key_info = doc
            .descendants()
            .find(|n| n.has_tag_name((DSIG, "KeyInfo")))
            .unwrap()
            .range();
        let mut malicious = signed.clone();
        malicious.replace_range(
            key_info,
            "<ds:KeyInfo><ds:RetrievalMethod URI=\"https://attacker.invalid/key\"/></ds:KeyInfo>",
        );
        let bound =
            bind_verification_key(malicious.as_bytes(), (SAML, "Assertion"), "assertion-test")
                .unwrap();
        assert!(
            !String::from_utf8(bound)
                .unwrap()
                .contains("attacker.invalid")
        );
        assert!(
            verify_signature(
                malicious.as_bytes(),
                (SAML, "Assertion"),
                "assertion-test",
                certs[0].to_str().unwrap()
            )
            .await
            .is_ok()
        );
    }
    #[test]
    fn xml_is_escaped() {
        assert_eq!(xml_escape("<a&\""), "&lt;a&amp;&quot;");
    }
}
