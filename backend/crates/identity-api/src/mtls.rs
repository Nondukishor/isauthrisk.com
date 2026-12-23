//! RFC 8705 OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens.
//!
//! Parses a client X.509 certificate forwarded by a trusted TLS-terminating proxy
//! (`MTLS_CLIENT_CERT_HEADER`, default `x-ssl-client-cert`), validates its validity window,
//! computes the RFC 8705 Section 3 `x5t#S256` SHA-256 thumbprint, and verifies `cnf` binding
//! and subject DN matching for `tls_client_auth` / `self_signed_tls_client_auth`.

use crate::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{asn1::Asn1Time, x509::X509};
use std::cmp::Ordering;

const MAX_CERT_HEADER_LEN: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct ClientCertificate {
    /// RFC 8705 Section 3 base64url(SHA-256(DER)) certificate thumbprint (`x5t#S256`).
    pub thumbprint_s256: String,
    /// Subject Distinguished Name (formatted as `CN=...,O=...`).
    pub subject_dn: String,
    /// DER-encoded certificate bytes.
    pub der: Vec<u8>,
}

#[allow(dead_code)]
pub(crate) fn client_cert_header_name() -> String {
    env::var("MTLS_CLIENT_CERT_HEADER")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "x-ssl-client-cert".to_owned())
}

/// Extracts and validates an X.509 client certificate from a URL-encoded or raw PEM header.
/// Fails closed on malformed PEM, expired/not-yet-valid certificates, or oversized headers.
#[allow(dead_code)]
pub(crate) fn extract_client_cert(
    headers: &HeaderMap,
) -> Result<Option<ClientCertificate>, ApiError> {
    let header_name = client_cert_header_name();
    let Some(raw_val) = headers.get(&header_name) else {
        return Ok(None);
    };
    if headers.get_all(&header_name).iter().count() != 1 {
        return Err((StatusCode::BAD_REQUEST, "invalid_client_certificate".into()));
    }
    let text = raw_val
        .to_str()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_client_certificate".into()))?;
    if text.is_empty() || text.len() > MAX_CERT_HEADER_LEN {
        return Err((StatusCode::BAD_REQUEST, "invalid_client_certificate".into()));
    }
    let decoded = urlencoding::decode(text)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_client_certificate".into()))?;
    parse_and_validate_pem(decoded.as_bytes()).map(Some)
}

/// Parses PEM bytes, enforces current validity (`not_before <= now < not_after`),
/// and computes the RFC 8705 `x5t#S256` thumbprint.
#[allow(dead_code)]
pub(crate) fn parse_and_validate_pem(pem: &[u8]) -> Result<ClientCertificate, ApiError> {
    let cert = X509::from_pem(pem)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_client_certificate".into()))?;
    let now = Asn1Time::days_from_now(0).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock unavailable".into(),
        )
    })?;
    if cert
        .not_before()
        .compare(&now)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_client_certificate".into()))?
        == Ordering::Greater
        || cert
            .not_after()
            .compare(&now)
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_client_certificate".into()))?
            != Ordering::Greater
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            "client_certificate_expired".into(),
        ));
    }
    let der = cert
        .to_der()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_client_certificate".into()))?;
    let thumbprint_s256 = URL_SAFE_NO_PAD.encode(Sha256::digest(&der));
    let mut parts = Vec::new();
    for entry in cert.subject_name().entries() {
        let key = entry.object().nid().short_name().unwrap_or("UNKNOWN");
        let val = String::from_utf8_lossy(entry.data().as_slice());
        parts.push(format!("{key}={val}"));
    }
    Ok(ClientCertificate {
        thumbprint_s256,
        subject_dn: parts.join(","),
        der,
    })
}

/// Verifies RFC 8705 certificate-bound token confirmation (`cnf.x5t#S256`) in constant time.
#[allow(dead_code)]
pub(crate) fn verify_thumbprint_binding(
    expected_x5t_s256: Option<&str>,
    presented: Option<&ClientCertificate>,
) -> Result<(), ApiError> {
    let Some(expected) = expected_x5t_s256 else {
        return Ok(());
    };
    let Some(cert) = presented else {
        return Err((StatusCode::UNAUTHORIZED, "mtls_certificate_required".into()));
    };
    if !bool::from(cert.thumbprint_s256.as_bytes().ct_eq(expected.as_bytes())) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "mtls_certificate_thumbprint_mismatch".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509Builder, X509NameBuilder},
    };

    fn make_self_signed_pem(cn: &str, days_before: u32, days_after: u32, expired: bool) -> Vec<u8> {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        if expired {
            builder
                .set_not_before(&Asn1Time::from_str("20200101000000Z").unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::from_str("20200102000000Z").unwrap())
                .unwrap();
        } else {
            let nb = Asn1Time::days_from_now(days_before).unwrap();
            let na = Asn1Time::days_from_now(days_after).unwrap();
            builder.set_not_before(&nb).unwrap();
            builder.set_not_after(&na).unwrap();
        }
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        builder.build().to_pem().unwrap()
    }

    #[test]
    fn valid_cert_computes_x5t_s256_and_verifies_binding() {
        let pem = make_self_signed_pem("mtls-client.example.test", 0, 30, false);
        let cert = parse_and_validate_pem(&pem).unwrap();
        assert_eq!(cert.thumbprint_s256.len(), 43);
        assert!(cert.subject_dn.contains("CN=mtls-client.example.test"));

        // Matching thumbprint succeeds
        assert!(verify_thumbprint_binding(Some(&cert.thumbprint_s256), Some(&cert)).is_ok());
        // Missing cert fails
        assert_eq!(
            verify_thumbprint_binding(Some(&cert.thumbprint_s256), None)
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
        // Mismatched thumbprint fails
        assert_eq!(
            verify_thumbprint_binding(
                Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                Some(&cert)
            )
            .unwrap_err()
            .0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn expired_and_malformed_certs_are_rejected() {
        let expired_pem = make_self_signed_pem("expired.example.test", 0, 0, true);
        assert_eq!(
            parse_and_validate_pem(&expired_pem).unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            parse_and_validate_pem(b"not-a-pem").unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }
}
