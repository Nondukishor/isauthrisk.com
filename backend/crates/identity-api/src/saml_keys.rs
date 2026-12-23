//! SAML SP key lifecycle.
//!
//! Signing: only the active key signs. Metadata publishes an optional next certificate
//! (before promotion, so IdPs can trust it in advance) and retiring certificates (after
//! promotion), with the active certificate last: importers that keep a single signing
//! certificate, such as Keycloak's, keep the last one.
//!
//! Encryption: metadata publishes only the active encryption certificate. Decryption
//! tries the active key, then retiring keys, so assertions encrypted to the previous
//! certificate still decrypt until every IdP has refreshed metadata.
//!
//! Every misconfiguration fails closed with 503; keys are never generated here.
use crate::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::{
    asn1::Asn1Time,
    pkey::{PKey, Private},
    x509::X509,
};
use std::cmp::Ordering;

const MAX_SIGNING_CERTS: usize = 5;
const MAX_RETIRING_DECRYPTION_KEYS: usize = 3;
const MIN_RSA_BITS: u32 = 2048;
const MAX_METADATA_VALIDITY_DAYS: i64 = 7;

pub(crate) struct SpKeys {
    /// Path of the active signing private key.
    pub signing_key: String,
    /// Base64 DER signing certificates for metadata, active last.
    pub signing_certs: Vec<String>,
    /// Paths of decryption private keys, active first.
    pub decryption_keys: Vec<String>,
    /// Base64 DER of the active encryption certificate, if configured.
    pub encryption_cert: Option<String>,
    /// Metadata expiry: one week, or sooner if an active certificate expires first.
    pub valid_until: chrono::DateTime<chrono::Utc>,
}

fn unavailable(message: &str) -> ApiError {
    (StatusCode::SERVICE_UNAVAILABLE, message.into())
}
fn paths(get: &impl Fn(&str) -> Option<String>, var: &str) -> Vec<String> {
    get(var)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}
fn read_key(path: &str) -> Result<PKey<Private>, ApiError> {
    let pem = std::fs::read(path).map_err(|_| unavailable("SAML SP key unavailable"))?;
    let key = PKey::private_key_from_pem(&pem).map_err(|_| unavailable("invalid SAML SP key"))?;
    let rsa = key
        .rsa()
        .map_err(|_| unavailable("SAML SP keys must be RSA"))?;
    if rsa.size() * 8 < MIN_RSA_BITS {
        return Err(unavailable("SAML SP RSA keys must be at least 2048 bits"));
    }
    Ok(key)
}
fn read_cert(path: &str) -> Result<X509, ApiError> {
    let pem = std::fs::read(path).map_err(|_| unavailable("SAML SP certificate unavailable"))?;
    X509::from_pem(&pem).map_err(|_| unavailable("invalid SAML SP certificate"))
}
fn compare_now(time: &openssl::asn1::Asn1TimeRef) -> Result<Ordering, ApiError> {
    let now = Asn1Time::days_from_now(0).map_err(|_| unavailable("clock unavailable"))?;
    time.compare(&now)
        .map_err(|_| unavailable("invalid certificate time"))
}
fn expired(cert: &X509) -> Result<bool, ApiError> {
    Ok(compare_now(cert.not_after())? != Ordering::Greater)
}
fn require_current(cert: &X509, role: &str) -> Result<(), ApiError> {
    if compare_now(cert.not_before())? == Ordering::Greater || expired(cert)? {
        return Err(unavailable(&format!(
            "SAML SP {role} certificate is not currently valid"
        )));
    }
    Ok(())
}
fn not_after(cert: &X509) -> Result<chrono::DateTime<chrono::Utc>, ApiError> {
    let now = Asn1Time::days_from_now(0).map_err(|_| unavailable("clock unavailable"))?;
    let diff = now
        .diff(cert.not_after())
        .map_err(|_| unavailable("invalid certificate time"))?;
    Ok(chrono::Utc::now()
        + chrono::Duration::days(i64::from(diff.days))
        + chrono::Duration::seconds(i64::from(diff.secs)))
}
fn der_base64(cert: &X509) -> Result<String, ApiError> {
    Ok(STANDARD.encode(
        cert.to_der()
            .map_err(|_| unavailable("invalid SAML SP certificate"))?,
    ))
}
fn pair(key: &PKey<Private>, cert: &X509, role: &str) -> Result<(), ApiError> {
    let matches = cert
        .public_key()
        .map(|public| public.public_eq(key))
        .unwrap_or(false);
    if !matches {
        return Err(unavailable(&format!(
            "SAML SP {role} key does not match its certificate"
        )));
    }
    require_current(cert, role)
}

pub(crate) fn load() -> Result<SpKeys, ApiError> {
    load_with(|var| std::env::var(var).ok())
}
fn load_with(get: impl Fn(&str) -> Option<String>) -> Result<SpKeys, ApiError> {
    let signing_key = get("SAML_SP_SIGNING_KEY_PEM")
        .ok_or_else(|| unavailable("SAML SP signing key not configured"))?;
    let signing_cert = get("SAML_SP_SIGNING_CERT_PEM")
        .ok_or_else(|| unavailable("SAML SP signing cert not configured"))?;
    let active = read_cert(&signing_cert)?;
    pair(&read_key(&signing_key)?, &active, "signing")?;
    let mut valid_until = chrono::Utc::now() + chrono::Duration::days(MAX_METADATA_VALIDITY_DAYS);
    valid_until = valid_until.min(not_after(&active)?);
    let active = der_base64(&active)?;
    let mut signing_certs = Vec::new();
    if let Some(path) = get("SAML_SP_NEXT_SIGNING_CERT_PEM") {
        let next = read_cert(&path)?;
        if expired(&next)? {
            return Err(unavailable("SAML SP next signing certificate has expired"));
        }
        signing_certs.push(der_base64(&next)?);
    }
    for path in paths(&get, "SAML_SP_RETIRING_CERTS_PEM") {
        let retiring = read_cert(&path)?;
        // An expired certificate verifies nothing; stop advertising it.
        if !expired(&retiring)? {
            signing_certs.push(der_base64(&retiring)?);
        }
    }
    let mut unique = std::collections::HashSet::from([active.clone()]);
    signing_certs.retain(|c| unique.insert(c.clone()));
    signing_certs.push(active);
    if signing_certs.len() > MAX_SIGNING_CERTS {
        return Err(unavailable("too many SAML SP signing certificates"));
    }

    let retiring_paths = paths(&get, "SAML_SP_RETIRING_DECRYPTION_KEYS_PEM");
    let mut decryption_keys = Vec::new();
    let mut encryption_cert = None;
    match get("SAML_SP_DECRYPTION_KEY_PEM") {
        Some(path) => {
            let active_key = read_key(&path)?;
            if let Some(cert_path) = get("SAML_SP_DECRYPTION_CERT_PEM") {
                let cert = read_cert(&cert_path)?;
                pair(&active_key, &cert, "decryption")?;
                valid_until = valid_until.min(not_after(&cert)?);
                encryption_cert = Some(der_base64(&cert)?);
            }
            if retiring_paths.len() > MAX_RETIRING_DECRYPTION_KEYS {
                return Err(unavailable("too many retiring SAML SP decryption keys"));
            }
            let mut seen = vec![active_key];
            for retiring in &retiring_paths {
                let key = read_key(retiring)?;
                if seen.iter().any(|k| k.public_eq(&key)) {
                    return Err(unavailable("duplicate SAML SP decryption key"));
                }
                seen.push(key);
            }
            decryption_keys.push(path);
            decryption_keys.extend(retiring_paths);
        }
        None if !retiring_paths.is_empty() => {
            return Err(unavailable(
                "retiring SAML SP decryption keys need an active decryption key",
            ));
        }
        None => {}
    }
    Ok(SpKeys {
        signing_key,
        signing_certs,
        decryption_keys,
        encryption_cert,
        valid_until,
    })
}

/// Startup summary for operators; never logs key material.
pub(crate) fn log_config() {
    if std::env::var("SAML_SP_SIGNING_KEY_PEM").is_err() {
        return;
    }
    match load() {
        Ok(keys) => println!(
            "SAML SP keys: {} published signing certificate(s), {} decryption key(s), encryption certificate {}",
            keys.signing_certs.len(),
            keys.decryption_keys.len(),
            if keys.encryption_cert.is_some() {
                "published"
            } else {
                "not published"
            }
        ),
        Err((_, message)) => eprintln!("warning: SAML SP key configuration rejected: {message}"),
    }
}

/// Seals a per-realm SAML SP private key PEM using AES-256-GCM with `realm_id` as AAD
/// so keys stored in PostgreSQL/KMS cannot be transplanted across realms.
#[allow(dead_code)]
pub(crate) fn seal_realm_sp_key(
    kek: &[u8; 32],
    realm_id: Uuid,
    key_pem: &[u8],
) -> Result<Vec<u8>, ApiError> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};
    use rand::RngCore;
    let cipher = Aes256Gcm::new_from_slice(kek)
        .map_err(|_| unavailable("invalid SAML SP key encryption key"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let aad = format!("saml-sp-key:{realm_id}");
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: key_pem,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| unavailable("failed to seal SAML SP key"))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Unseals a per-realm SAML SP private key PEM sealed with `seal_realm_sp_key`.
#[allow(dead_code)]
pub(crate) fn open_realm_sp_key(
    kek: &[u8; 32],
    realm_id: Uuid,
    sealed: &[u8],
) -> Result<Vec<u8>, ApiError> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};
    if sealed.len() <= 12 {
        return Err(unavailable("invalid sealed SAML SP key"));
    }
    let cipher = Aes256Gcm::new_from_slice(kek)
        .map_err(|_| unavailable("invalid SAML SP key encryption key"))?;
    let aad = format!("saml-sp-key:{realm_id}");
    cipher
        .decrypt(
            Nonce::from_slice(&sealed[..12]),
            Payload {
                msg: &sealed[12..],
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| unavailable("failed to decrypt SAML SP key"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1Integer, bn::BigNum, hash::MessageDigest, rsa::Rsa, x509::X509NameBuilder,
    };
    struct Material {
        dir: tempfile::TempDir,
    }
    impl Material {
        fn key(&self, name: &str, bits: u32) -> (String, PKey<Private>) {
            let key = PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap();
            let path = self.dir.path().join(format!("{name}.key"));
            std::fs::write(&path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
            (path.to_str().unwrap().to_owned(), key)
        }
        fn cert(&self, name: &str, key: &PKey<Private>, from_days: i64, to_days: i64) -> String {
            let mut subject = X509NameBuilder::new().unwrap();
            subject.append_entry_by_text("CN", name).unwrap();
            let subject = subject.build();
            let mut builder = X509::builder().unwrap();
            builder.set_version(2).unwrap();
            let serial = Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap();
            builder.set_serial_number(&serial).unwrap();
            builder.set_subject_name(&subject).unwrap();
            builder.set_issuer_name(&subject).unwrap();
            builder.set_pubkey(key).unwrap();
            let at = |days: i64| {
                Asn1Time::from_unix((chrono::Utc::now() + chrono::Duration::days(days)).timestamp())
                    .unwrap()
            };
            builder.set_not_before(&at(from_days)).unwrap();
            builder.set_not_after(&at(to_days)).unwrap();
            builder.sign(key, MessageDigest::sha256()).unwrap();
            let path = self.dir.path().join(format!("{name}.pem"));
            std::fs::write(&path, builder.build().to_pem().unwrap()).unwrap();
            path.to_str().unwrap().to_owned()
        }
    }
    fn with_env(vars: &[(&str, &str)], check: impl FnOnce(Result<SpKeys, ApiError>)) {
        let map: std::collections::HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        check(load_with(|var| map.get(var).cloned()));
    }

    #[test]
    fn rollover_sets_publish_and_decrypt_in_order() {
        let m = Material {
            dir: tempfile::tempdir().unwrap(),
        };
        let (s1_key, s1) = m.key("s1", 2048);
        let s1_cert = m.cert("s1", &s1, -1, 30);
        let (_, s2) = m.key("s2", 2048);
        let s2_cert = m.cert("s2", &s2, -1, 60);
        let (_, old) = m.key("old", 2048);
        let old_expired = m.cert("old", &old, -60, -1);
        let (e2_key, e2) = m.key("e2", 2048);
        let e2_cert = m.cert("e2", &e2, -1, 3);
        let (e1_key, _) = m.key("e1", 2048);
        let retiring = format!("{s1_cert},{old_expired}");
        with_env(
            &[
                ("SAML_SP_SIGNING_KEY_PEM", &s1_key),
                ("SAML_SP_SIGNING_CERT_PEM", &s1_cert),
                ("SAML_SP_NEXT_SIGNING_CERT_PEM", &s2_cert),
                ("SAML_SP_RETIRING_CERTS_PEM", &retiring),
                ("SAML_SP_DECRYPTION_KEY_PEM", &e2_key),
                ("SAML_SP_DECRYPTION_CERT_PEM", &e2_cert),
                ("SAML_SP_RETIRING_DECRYPTION_KEYS_PEM", &e1_key),
            ],
            |keys| {
                let keys = keys.unwrap();
                let b64 = |p: &str| der_base64(&read_cert(p).unwrap()).unwrap();
                // Next, then active last; a retiring copy of the active and an expired
                // retiring certificate are dropped.
                assert_eq!(keys.signing_certs, [b64(&s2_cert), b64(&s1_cert)]);
                assert_eq!(keys.decryption_keys, [e2_key.clone(), e1_key.clone()]);
                assert_eq!(keys.encryption_cert, Some(b64(&e2_cert)));
                // Bounded by the encryption certificate expiring in 3 days.
                assert!(keys.valid_until < chrono::Utc::now() + chrono::Duration::days(4));
            },
        );
    }

    #[test]
    fn misconfigured_keys_fail_closed() {
        let m = Material {
            dir: tempfile::tempdir().unwrap(),
        };
        let (s1_key, s1) = m.key("s1", 2048);
        let s1_cert = m.cert("s1", &s1, -1, 30);
        let (other_key, other) = m.key("other", 2048);
        let other_cert = m.cert("other", &other, -1, 30);
        let expired = m.cert("s1-expired", &s1, -30, -1);
        let future = m.cert("s1-future", &s1, 2, 30);
        let (weak_key, weak) = m.key("weak", 1024);
        let weak_cert = m.cert("weak", &weak, -1, 30);
        let signing = [
            ("SAML_SP_SIGNING_KEY_PEM", s1_key.as_str()),
            ("SAML_SP_SIGNING_CERT_PEM", s1_cert.as_str()),
        ];
        let cases: Vec<Vec<(&str, &str)>> = vec![
            vec![
                ("SAML_SP_SIGNING_KEY_PEM", &s1_key),
                ("SAML_SP_SIGNING_CERT_PEM", &other_cert),
            ],
            vec![
                ("SAML_SP_SIGNING_KEY_PEM", &s1_key),
                ("SAML_SP_SIGNING_CERT_PEM", &expired),
            ],
            vec![
                ("SAML_SP_SIGNING_KEY_PEM", &s1_key),
                ("SAML_SP_SIGNING_CERT_PEM", &future),
            ],
            vec![
                ("SAML_SP_SIGNING_KEY_PEM", &weak_key),
                ("SAML_SP_SIGNING_CERT_PEM", &weak_cert),
            ],
            [
                signing.as_slice(),
                &[("SAML_SP_NEXT_SIGNING_CERT_PEM", &expired)],
            ]
            .concat(),
            [
                signing.as_slice(),
                &[
                    ("SAML_SP_DECRYPTION_KEY_PEM", &other_key),
                    ("SAML_SP_DECRYPTION_CERT_PEM", &s1_cert),
                ],
            ]
            .concat(),
            [
                signing.as_slice(),
                &[
                    ("SAML_SP_DECRYPTION_KEY_PEM", &other_key),
                    ("SAML_SP_RETIRING_DECRYPTION_KEYS_PEM", &other_key),
                ],
            ]
            .concat(),
            [
                signing.as_slice(),
                &[("SAML_SP_RETIRING_DECRYPTION_KEYS_PEM", &other_key)],
            ]
            .concat(),
            [
                signing.as_slice(),
                &[
                    ("SAML_SP_DECRYPTION_KEY_PEM", &other_key),
                    ("SAML_SP_RETIRING_DECRYPTION_KEYS_PEM", &weak_key),
                ],
            ]
            .concat(),
        ];
        for (i, vars) in cases.iter().enumerate() {
            with_env(vars, |keys| {
                assert_eq!(
                    keys.err().map(|e| e.0),
                    Some(StatusCode::SERVICE_UNAVAILABLE),
                    "case {i}"
                )
            });
        }
        with_env(&signing, |keys| {
            let keys = keys.unwrap();
            assert!(keys.decryption_keys.is_empty() && keys.encryption_cert.is_none());
        });
    }

    #[test]
    fn kms_envelope_round_trips_sp_key_and_rejects_wrong_realm_or_tamper() {
        let kek = [0x11u8; 32];
        let realm_a = Uuid::new_v4();
        let realm_b = Uuid::new_v4();
        let pem = b"-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n";
        let sealed = seal_realm_sp_key(&kek, realm_a, pem).unwrap();
        let opened = open_realm_sp_key(&kek, realm_a, &sealed).unwrap();
        assert_eq!(opened, pem);
        // Cross-realm AAD mismatch must fail closed.
        assert!(open_realm_sp_key(&kek, realm_b, &sealed).is_err());
        // Tampered ciphertext must fail closed.
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 0xff;
        assert!(open_realm_sp_key(&kek, realm_a, &tampered).is_err());
    }
}
