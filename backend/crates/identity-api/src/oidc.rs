//! Minimal OIDC provider surface. Review and conformance testing required before deployment.
use super::*;
use axum::extract::Path;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use identity_entity::realm_signing_keys;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub(super) struct OidcConfig {
    pub issuer_base: String,
    encryption_key: [u8; 32],
    pub hostname: hostname::Hostname,
}
impl OidcConfig {
    pub fn from_env(key_override: Option<[u8; 32]>) -> Result<Self, String> {
        let base = env::var("OIDC_ISSUER_BASE").map_err(|_| "OIDC_ISSUER_BASE missing")?;
        if !base.starts_with("https://")
            || base.ends_with('/')
            || base.contains('?')
            || base.contains('#')
        {
            return Err("OIDC_ISSUER_BASE must be canonical HTTPS URL".into());
        }
        let key = if let Some(key) = key_override {
            key
        } else {
            let secret = env::var("OIDC_KEY_ENCRYPTION_KEY_HEX")
                .map_err(|_| "OIDC_KEY_ENCRYPTION_KEY_HEX missing")?;
            let raw = hex::decode(secret).map_err(|_| "invalid OIDC encryption key")?;
            let key: [u8; 32] = raw
                .try_into()
                .map_err(|_| "OIDC encryption key must contain 32 bytes")?;
            key
        };
        Ok(Self {
            issuer_base: base,
            encryption_key: key,
            hostname: hostname::Hostname::from_env()?,
        })
    }
    pub fn issuer(&self, realm: Uuid) -> String {
        format!("{}/realms/{}", self.issuer_base, realm)
    }
    /// Issuer-shaped base for server-to-server endpoints. It differs from [`Self::issuer`] only
    /// when `HOSTNAME_BACKCHANNEL_DYNAMIC` is on and a trusted proxy reported the request URL.
    pub fn backchannel_issuer(&self, realm: Uuid, headers: &HeaderMap) -> String {
        match headers
            .get(hostname::BACKCHANNEL_ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            Some(origin) => format!("{origin}/realms/{realm}"),
            None => self.issuer(realm),
        }
    }
}
impl OidcConfig {
    pub(crate) fn encrypt_provider_secret(
        &self,
        realm: Uuid,
        provider: Uuid,
        secret: &str,
    ) -> Result<Vec<u8>, ApiError> {
        if secret.is_empty() || secret.len() > 4096 {
            return Err(invalid("invalid provider secret"));
        }
        self.seal_bound(
            &format!("identity-federation-client-secret:v1:{realm}:{provider}"),
            secret.as_bytes(),
        )
    }

    pub(crate) fn decrypt_provider_secret(
        &self,
        realm: Uuid,
        provider: Uuid,
        encrypted: &[u8],
    ) -> Result<String, ApiError> {
        if encrypted.len() > 4125 {
            return Err(key_error());
        }
        let plaintext = self.open_bound(
            &format!("identity-federation-client-secret:v1:{realm}:{provider}"),
            encrypted,
        )?;
        String::from_utf8(plaintext).map_err(|_| key_error())
    }

    /// AES-256-GCM under the key-encryption key, with `aad` binding the ciphertext to its owner.
    /// Format: version byte 1, 12-byte nonce, ciphertext with tag.
    pub(crate) fn seal_bound(&self, aad: &str, secret: &[u8]) -> Result<Vec<u8>, ApiError> {
        let cipher = Aes256Gcm::new_from_slice(&self.encryption_key).map_err(|_| key_error())?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                aes_gcm::aead::Payload {
                    msg: secret,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| key_error())?;
        let mut output = Vec::with_capacity(1 + nonce.len() + ciphertext.len());
        output.push(1);
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }

    pub(crate) fn open_bound(&self, aad: &str, encrypted: &[u8]) -> Result<Vec<u8>, ApiError> {
        if encrypted.len() < 30 || encrypted[0] != 1 {
            return Err(key_error());
        }
        let cipher = Aes256Gcm::new_from_slice(&self.encryption_key).map_err(|_| key_error())?;
        cipher
            .decrypt(
                Nonce::from_slice(&encrypted[1..13]),
                aes_gcm::aead::Payload {
                    msg: &encrypted[13..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| key_error())
    }
}
use crate::db::{self, DbPool, DbRow, RowExt};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use rand::RngCore;
fn encrypted_seed(config: &OidcConfig, seed: &[u8]) -> Result<Vec<u8>, ApiError> {
    let cipher = Aes256Gcm::new_from_slice(&config.encryption_key).map_err(|_| key_error())?;
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let mut result = iv.to_vec();
    result.extend(
        cipher
            .encrypt(Nonce::from_slice(&iv), seed)
            .map_err(|_| key_error())?,
    );
    Ok(result)
}
pub(crate) fn decrypted_seed(config: &OidcConfig, data: &[u8]) -> Result<Vec<u8>, ApiError> {
    if data.len() < 28 {
        return Err(key_error());
    }
    let cipher = Aes256Gcm::new_from_slice(&config.encryption_key).map_err(|_| key_error())?;
    let bytes = cipher
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .map_err(|_| key_error())?;
    Ok(bytes)
}
fn key_error() -> ApiError {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "signing key unavailable".into(),
    )
}
fn kid_for(public: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(&Sha256::digest(public)[..12])
}
async fn new_rsa_key() -> Result<(Vec<u8>, Vec<u8>), ApiError> {
    tokio::task::spawn_blocking(|| {
        let key = openssl::rsa::Rsa::generate(2048).map_err(|_| key_error())?;
        Ok((
            key.private_key_to_der().map_err(|_| key_error())?,
            key.public_key_to_der().map_err(|_| key_error())?,
        ))
    })
    .await
    .map_err(|_| key_error())?
}
pub(super) async fn ensure_key(pool: &DbPool, c: &OidcConfig, realm: Uuid) -> Result<(), ApiError> {
    let tx = pool.begin().await.map_err(db_error)?;
    // Serialize initialization and rotation through the owning realm row.
    let exists = db::raw("SELECT id FROM realms WHERE id=$1 FOR UPDATE")
        .bind(realm)
        .fetch_optional(&tx)
        .await
        .map_err(db_error)?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let active = realm_signing_keys::Entity::find()
        .filter(realm_signing_keys::COLUMN.realm_id.eq(realm))
        .filter(realm_signing_keys::COLUMN.state.eq("active"))
        .filter(realm_signing_keys::COLUMN.algorithm.eq("RS256"))
        .one(&tx)
        .await
        .map_err(db_error)?;
    if let Some(row) = &active {
        let private = decrypted_seed(c, &row.encrypted_seed)?;
        let key = openssl::rsa::Rsa::private_key_from_der(&private).map_err(|_| key_error())?;
        if key.public_key_to_der().map_err(|_| key_error())? != row.public_key {
            return Err(key_error());
        }
    }
    if active.is_none() {
        db::raw("UPDATE realm_signing_keys SET state='retiring',publish_until=now()+interval '20 minutes' WHERE realm_id=$1 AND state='active'")
            .bind(realm).execute(&tx).await.map_err(db_error)?;
        let (private, public) = new_rsa_key().await?;
        realm_signing_keys::Entity::insert(realm_signing_keys::ActiveModel {
            id: Set(Uuid::new_v4()),
            realm_id: Set(realm),
            kid: Set(kid_for(&public)),
            encrypted_seed: Set(encrypted_seed(c, &private)?),
            public_key: Set(public),
            state: Set("active".to_owned()),
            algorithm: Set("RS256".to_owned()),
            ..Default::default()
        })
        .exec_without_returning(&tx)
        .await
        .map_err(db_error)?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(())
}
pub(super) async fn rotate(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Value>, ApiError> {
    let tx = s.pool.begin().await.map_err(db_error)?;
    let found = db::raw("SELECT tenant_id FROM realms WHERE id=$1 AND enabled FOR UPDATE")
        .bind(realm)
        .fetch_optional(&tx)
        .await
        .map_err(db_error)?;
    let Some(found) = found else {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    };
    let tenant_id: Uuid = found.col("tenant_id").map_err(db_error)?;
    // Keep previously issued 15-minute ID tokens verifiable, with clock-skew margin.
    db::raw("UPDATE realm_signing_keys SET state='retiring',publish_until=now()+interval '20 minutes' WHERE realm_id=$1 AND state='active'").bind(realm).execute(&tx).await.map_err(db_error)?;
    let (private, public) = new_rsa_key().await?;
    let kid = kid_for(&public);
    realm_signing_keys::Entity::insert(realm_signing_keys::ActiveModel {
        id: Set(Uuid::new_v4()),
        realm_id: Set(realm),
        kid: Set(kid.clone()),
        encrypted_seed: Set(encrypted_seed(&s.oidc, &private)?),
        public_key: Set(public),
        state: Set("active".to_owned()),
        algorithm: Set("RS256".to_owned()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant_id),
        actor_kind: Set("operator".to_owned()),
        action: Set("signing_key.rotated".to_owned()),
        resource_id: Set(Some(realm)),
        details: Set(json!({ "realm_id": realm, "active_kid": kid, "rollover_seconds": 1200 })),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(json!({"active_kid":kid,"rollover_seconds":1200})))
}
fn now() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "invalid clock")
}
#[cfg(test)]
fn sign_jwt(key: &SigningKey, kid: &str, claims: &Value) -> Result<String, &'static str> {
    let h = json!({"alg":"EdDSA","typ":"JWT","kid":kid});
    let data = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&h).map_err(|_| "header")?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).map_err(|_| "claims")?)
    );
    let signature = key.sign(data.as_bytes());
    Ok(format!(
        "{}.{}",
        data,
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}
pub(crate) async fn active_signing_key(
    pool: &DbPool,
    c: &OidcConfig,
    realm: Uuid,
) -> Result<(String, Vec<u8>), ApiError> {
    ensure_key(pool, c, realm).await?;
    let row = realm_signing_keys::Entity::find()
        .filter(realm_signing_keys::COLUMN.realm_id.eq(realm))
        .filter(realm_signing_keys::COLUMN.state.eq("active"))
        .filter(realm_signing_keys::COLUMN.algorithm.eq("RS256"))
        .one(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(key_error)?;
    let seed = decrypted_seed(c, &row.encrypted_seed)?;
    Ok((row.kid, seed))
}
pub(super) struct IdentityClaims<'a> {
    pub user: Uuid,
    pub client: &'a str,
    pub nonce: Option<&'a str>,
    pub auth_time: u64,
    pub amr: &'a [String],
    pub acr: &'a str,
    pub session_hash: &'a [u8],
}
pub(super) async fn id_token(
    pool: &DbPool,
    c: &OidcConfig,
    realm: Uuid,
    claims: IdentityClaims<'_>,
    extra: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, ApiError> {
    let IdentityClaims {
        user,
        client,
        nonce,
        auth_time,
        amr,
        acr,
        session_hash,
    } = claims;
    let row = realm_signing_keys::Entity::find()
        .filter(realm_signing_keys::COLUMN.realm_id.eq(realm))
        .filter(realm_signing_keys::COLUMN.state.eq("active"))
        .filter(realm_signing_keys::COLUMN.algorithm.eq("RS256"))
        .one(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(key_error)?;
    let seed = decrypted_seed(c, &row.encrypted_seed)?;
    let id_token_ttl: i64 = db::raw(
        "SELECT COALESCE(id_token_lifetime_seconds, 900)::bigint FROM oauth_clients WHERE realm_id=$1 AND client_id=$2",
    )
    .bind(realm)
    .bind(client)
    .fetch_scalar_optional(pool)
    .await
    .map_err(db_error)?
    .unwrap_or(900);
    let t = now().map_err(|_| key_error())?;
    let ttl_secs = u64::try_from(id_token_ttl.max(60)).unwrap_or(900);
    let mut claims = json!({"iss":c.issuer(realm),"sub":user.to_string(),"aud":client,"iat":t,"exp":t+ttl_secs,"auth_time":auth_time,"amr":amr,"acr":acr,"sid":rp_logout::sid(session_hash)});
    if let Some(n) = nonce {
        claims["nonce"] = json!(n);
    }
    if let Some(obj) = claims.as_object_mut() {
        for (key, value) in extra {
            if !matches!(
                key.as_str(),
                "iss"
                    | "sub"
                    | "aud"
                    | "exp"
                    | "iat"
                    | "auth_time"
                    | "nonce"
                    | "amr"
                    | "acr"
                    | "azp"
                    | "sid"
            ) {
                obj.insert(key.clone(), value.clone());
            }
        }
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(row.kid);
    jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_der(&seed),
    )
    .map_err(|_| key_error())
}
async fn active_realm(pool: &DbPool, id: Uuid) -> Result<(), ApiError> {
    let row = realms::Entity::find_by_id(id)
        .filter(realms::COLUMN.enabled.eq(true))
        .one(pool)
        .await
        .map_err(db_error)?;
    if row.is_some() {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "realm not found".into()))
    }
}
pub(super) async fn discovery(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    active_realm(&s.pool, realm).await?;
    let issuer = s.oidc.issuer(realm);
    // Browser-facing endpoints use the frontend URL; the rest may follow the backchannel URL.
    let back = s.oidc.backchannel_issuer(realm, &headers);
    let (scopes, claims) = client_scopes::discovery_lists(&s.pool, realm).await?;
    let policy = client_policy::load(&s.pool, realm).await?;
    let dcr_enabled = dcr::is_enabled(&s.pool, realm).await?;
    let mut doc = json!({
     "issuer":issuer,
     "authorization_endpoint":format!("{issuer}/protocol/openid-connect/auth"),
     "token_endpoint":format!("{back}/protocol/openid-connect/token"),
     "pushed_authorization_request_endpoint":format!("{back}/protocol/openid-connect/ext/par/request"),
     "require_pushed_authorization_requests":policy.require_par,
     "request_parameter_supported":true,
     "request_uri_parameter_supported":false,
     "request_object_signing_alg_values_supported":jar::SIGNING_ALGS,
     "require_signed_request_object":policy.require_jar,
     "device_authorization_endpoint":format!("{back}/protocol/openid-connect/auth/device"),
     "end_session_endpoint":format!("{issuer}/protocol/openid-connect/logout"),
     "backchannel_logout_supported":true,
     "backchannel_logout_session_supported":true,
     "revocation_endpoint":format!("{back}/protocol/openid-connect/revoke"),
     "introspection_endpoint":format!("{back}/protocol/openid-connect/token/introspect"),
     "introspection_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","client_secret_jwt","private_key_jwt","federated_jwt","spiffe_jwt","kubernetes_jwt"],
     "introspection_endpoint_auth_signing_alg_values_supported":client_assertion::SIGNING_ALGS,
     "revocation_endpoint_auth_methods_supported":["none","client_secret_basic","client_secret_post","client_secret_jwt","private_key_jwt","federated_jwt","spiffe_jwt","kubernetes_jwt"],
     "revocation_endpoint_auth_signing_alg_values_supported":client_assertion::SIGNING_ALGS,
     "jwks_uri":format!("{back}/protocol/openid-connect/certs"),
     "userinfo_endpoint":format!("{back}/protocol/openid-connect/userinfo"),
     "response_types_supported":["code"],
     "grant_types_supported":["authorization_code","refresh_token","client_credentials","urn:ietf:params:oauth:grant-type:device_code","urn:openid:params:grant-type:ciba","urn:ietf:params:oauth:grant-type:token-exchange","urn:ietf:params:oauth:grant-type:pre-authorized_code"],
     "subject_types_supported":["public"],
     "id_token_signing_alg_values_supported":["RS256"],
     "scopes_supported":scopes,
     "token_endpoint_auth_methods_supported":["none","client_secret_basic","client_secret_post","client_secret_jwt","private_key_jwt","federated_jwt","spiffe_jwt","kubernetes_jwt"],
     "token_endpoint_auth_signing_alg_values_supported":client_assertion::SIGNING_ALGS,
     "code_challenge_methods_supported":["S256"],
     "dpop_signing_alg_values_supported":["ES256"],
     "backchannel_authentication_endpoint":format!("{back}/protocol/openid-connect/ext/ciba/auth"),
     "backchannel_token_delivery_modes_supported":["poll"],
     "backchannel_user_code_parameter_supported":false,
     "claims_supported":claims,
     "response_modes_supported":["query"]
    });
    if dcr_enabled && let Some(obj) = doc.as_object_mut() {
        obj.insert(
            "registration_endpoint".into(),
            json!(format!("{back}/protocol/openid-connect/register")),
        );
    }
    Ok(Json(doc))
}
pub(super) async fn jwks(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Value>, ApiError> {
    active_realm(&s.pool, realm).await?;
    let rows=db::raw("SELECT kid,public_key,algorithm FROM realm_signing_keys WHERE realm_id=$1 AND (state='active' OR (state='retiring' AND publish_until>now())) ORDER BY created_at DESC")
 .bind(realm).fetch_all(&s.pool).await.map_err(db_error)?;
    let keys: Result<Vec<Value>, ApiError> = rows.into_iter().map(|r| {
        let kid: String = r.col("kid").map_err(db_error)?;
        let public: Vec<u8> = r.col("public_key").map_err(db_error)?;
        let algorithm: String = r.col("algorithm").map_err(db_error)?;
        if algorithm == "RS256" {
            let key = openssl::rsa::Rsa::public_key_from_der(&public).map_err(|_| key_error())?;
            Ok(json!({"kty":"RSA","alg":"RS256","use":"sig","kid":kid,
                "n":URL_SAFE_NO_PAD.encode(key.n().to_vec()),"e":URL_SAFE_NO_PAD.encode(key.e().to_vec())}))
        } else {
            Ok(json!({"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":kid,"x":URL_SAFE_NO_PAD.encode(public)}))
        }
    }).collect();
    Ok(Json(json!({"keys":keys?})))
}
/// A live, unrevoked user access token of this realm whose client, user, session and (for an
/// exchanged token) parent are all still valid. Columns: `dpop_jkt`, `user_id`, `is_transient`,
/// `tenant_id`, `client_pk`, `scope`, `session_hash`.
pub(crate) async fn active_user_token(
    pool: &DbPool,
    realm: Uuid,
    token: &str,
) -> Result<Option<DbRow>, ApiError> {
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    db::raw("SELECT t.dpop_jkt,COALESCE(t.user_id,t.transient_subject) AS user_id,t.transient_subject IS NOT NULL AS is_transient,t.tenant_id,t.client_pk,t.scope,t.session_hash FROM oauth_tokens t LEFT JOIN users u ON u.id=t.user_id AND u.tenant_id=t.tenant_id AND u.realm_id=t.realm_id JOIN oauth_clients own_client ON own_client.id=t.client_pk AND own_client.realm_id=t.realm_id AND own_client.enabled WHERE t.token_hash=$1 AND t.realm_id=$2 AND t.kind='access' AND (t.user_id IS NOT NULL OR t.transient_subject IS NOT NULL) AND (t.transient_subject IS NOT NULL OR COALESCE(u.enabled,false)) AND t.revoked_at IS NULL AND t.expires_at>now() AND (t.parent_token_hash IS NULL OR EXISTS (SELECT 1 FROM oauth_tokens parent JOIN oauth_clients source ON source.id=parent.client_pk AND source.enabled WHERE parent.token_hash=t.parent_token_hash AND parent.revoked_at IS NULL AND parent.consumed_at IS NULL AND parent.expires_at>now())) AND EXISTS (SELECT 1 FROM user_sessions ss WHERE ss.token_hash=t.session_hash AND ss.tenant_id=t.tenant_id AND COALESCE(ss.user_id,ss.transient_subject)=COALESCE(t.user_id,t.transient_subject) AND ss.realm_id=t.realm_id AND ss.expires_at>now())")
        .bind(hash)
        .bind(realm)
        .fetch_optional(pool)
        .await
        .map_err(db_error)
}
pub(super) async fn userinfo(
    method: axum::http::Method,
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    active_realm(&s.pool, realm).await?;
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("DPoP "))
        })
        .filter(|x| x.len() == 96)
        .ok_or((StatusCode::UNAUTHORIZED, "invalid_token".into()))?;
    let row = active_user_token(&s.pool, realm, token)
        .await?
        .ok_or((StatusCode::UNAUTHORIZED, "invalid_token".into()))?;
    let bound: Option<String> = row.col("dpop_jkt").map_err(db_error)?;
    let scheme = headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| v.starts_with("DPoP "));
    if bound.is_some() != scheme {
        return Err((StatusCode::UNAUTHORIZED, "invalid_token".into()));
    }
    if bound.is_some() {
        let proof = dpop::check(
            &s,
            realm,
            &headers,
            method.as_str(),
            "userinfo",
            Some(token),
        )
        .await
        .map_err(|(_, e)| (StatusCode::UNAUTHORIZED, e))?;
        dpop::require(bound.as_deref(), proof.as_deref())
            .map_err(|(_, e)| (StatusCode::UNAUTHORIZED, e))?;
    }
    let scope: String = row.col("scope").map_err(db_error)?;
    if !scope.split_ascii_whitespace().any(|x| x == "openid") {
        return Err((StatusCode::FORBIDDEN, "insufficient_scope".into()));
    }
    let sub: Uuid = row.col("user_id").map_err(db_error)?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let client: Uuid = row.col("client_pk").map_err(db_error)?;
    let session_hash: Option<Vec<u8>> = row.col("session_hash").map_err(db_error)?;
    let extra = client_scopes::claims_for_session(
        &s.pool,
        realm,
        client,
        (tenant, sub),
        session_hash.as_deref(),
        &scope,
        false,
    )
    .await?;
    let mut body = json!({"sub": sub.to_string()});
    if let Some(obj) = body.as_object_mut() {
        for (key, value) in extra {
            if key != "sub" {
                obj.insert(key, value);
            }
        }
    }
    Ok(Json(body))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signing_and_public_key_identifier() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let kid = kid_for(&key.verifying_key().to_bytes());
        let jwt = sign_jwt(&key, &kid, &json!({"sub":"test"})).unwrap();
        assert_eq!(jwt.split('.').count(), 3);
    }
    #[test]
    fn encrypt_round_trip() {
        let config = OidcConfig {
            issuer_base: "https://identity.example".into(),
            encryption_key: [4u8; 32],
            hostname: Default::default(),
        };
        let mut cipher = encrypted_seed(&config, &[7u8; 32]).unwrap();
        assert_eq!(decrypted_seed(&config, &cipher).unwrap(), [7u8; 32]);
        cipher[12] ^= 1;
        assert!(decrypted_seed(&config, &cipher).is_err());
        assert!(decrypted_seed(&config, &[0; 12]).is_err());
    }
}
