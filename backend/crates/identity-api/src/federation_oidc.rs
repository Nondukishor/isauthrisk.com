//! External OIDC broker. Credentials are provisioned through environment variables.
//! Never auto-link by email: only an existing explicit provider-subject link is accepted.
use crate::db::{self, RowExt};
use crate::federation_net::{bounded_json, client, remote_url};
use crate::*;
use axum::{
    extract::{Path, Query},
    http::{HeaderValue, header::SET_COOKIE},
    response::{IntoResponse, Redirect},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_entity::{
    external_identity_providers, federation_oidc_logout_transactions, federation_oidc_sessions,
    federation_oidc_transactions,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use rand::{RngCore, rngs::OsRng};
use serde_json::Value;

const BINDING_COOKIE: &str = "identity_broker_binding";

#[derive(Deserialize)]
pub(crate) struct StartQuery {
    pub return_to: String,
}
#[derive(Deserialize)]
pub(crate) struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}
#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: Option<String>,
}
#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}
fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(&b)
}
fn sha_b64(v: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes()))
}
pub(crate) fn browser_base() -> Result<String, ApiError> {
    let base = env::var("BROWSER_ORIGIN").map_err(|_| invalid("BROWSER_ORIGIN required"))?;
    let u = url::Url::parse(&base).map_err(|_| invalid("invalid browser origin"))?;
    if u.host_str().is_none()
        || (u.scheme() != "https" && u.host_str() != Some("localhost"))
        || u.path() != "/"
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(invalid("browser origin must be HTTPS origin"));
    }
    Ok(base.trim_end_matches('/').to_owned())
}
fn callback_url(realm: Uuid, alias: &str) -> Result<String, ApiError> {
    Ok(format!(
        "{}/realms/{realm}/broker/{alias}/endpoint",
        browser_base()?
    ))
}
fn binding_cookie(
    realm: Uuid,
    alias: &str,
    value: &str,
    max_age: u32,
) -> Result<HeaderValue, ApiError> {
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{BINDING_COOKIE}={value}; Path=/realms/{realm}/broker/{alias}/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
    .map_err(|_| invalid("invalid cookie"))
}
async fn discovery(issuer: &str) -> Result<Discovery, ApiError> {
    let base = remote_url(issuer)?;
    let url = format!(
        "{}/.well-known/openid-configuration",
        base.as_str().trim_end_matches('/')
    );
    let resp = client()?.get(url).send().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "provider discovery unavailable".into(),
        )
    })?;
    let d: Discovery = bounded_json(resp, "discovery").await?;
    // OIDC Discovery 1.0 section 4.3: the issuer must be identical to the configured one.
    if d.issuer != issuer {
        return Err(invalid("issuer mismatch"));
    }
    for u in [&d.authorization_endpoint, &d.token_endpoint, &d.jwks_uri] {
        remote_url(u)?;
    }
    Ok(d)
}
pub(crate) async fn validate_discovery(issuer: &str) -> Result<(), ApiError> {
    discovery(issuer).await.map(|_| ())
}

async fn secret(
    s: &AppState,
    realm: Uuid,
    provider: Uuid,
    alias: &str,
) -> Result<String, ApiError> {
    let encrypted = db::raw(
        "SELECT encrypted_client_secret FROM external_identity_provider_secrets z
         JOIN external_identity_providers p ON p.id=z.provider_id
         JOIN realms r ON r.id=p.realm_id
         WHERE z.provider_id=$1 AND p.realm_id=$2 AND r.enabled",
    )
    .bind(provider)
    .bind(realm)
    .fetch_scalar_optional::<Vec<u8>, _>(&s.pool)
    .await
    .map_err(db_error)?;
    if let Some(encrypted) = encrypted {
        return s.oidc.decrypt_provider_secret(realm, provider, &encrypted);
    }
    let name = format!(
        "FEDERATION_OIDC_SECRET_{}",
        alias.to_ascii_uppercase().replace('-', "_")
    );
    env::var(name)
        .ok()
        .filter(|value| (16..=4096).contains(&value.len()))
        .ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "provider secret not configured".into(),
            )
        })
}

async fn enforce_application_assignment(
    s: &AppState,
    realm: Uuid,
    provider: Uuid,
    return_to: &str,
) -> Result<(), ApiError> {
    let buyer_managed = external_identity_providers::Entity::find_by_id(provider)
        .filter(external_identity_providers::COLUMN.realm_id.eq(realm))
        .filter(external_identity_providers::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some_and(|p| p.buyer_managed);
    if !buyer_managed {
        return Ok(());
    }
    let query = return_to.split_once('?').map(|(_, query)| query).ok_or((
        StatusCode::FORBIDDEN,
        "connection is not enabled for this application".into(),
    ))?;
    let mut client_id = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "client_id" && client_id.replace(value.into_owned()).is_some() {
            return Err(invalid("duplicate application context"));
        }
    }
    let client_id = client_id
        .filter(|value| !value.is_empty() && value.len() <= 250)
        .ok_or((
            StatusCode::FORBIDDEN,
            "connection is not enabled for this application".into(),
        ))?;
    let allowed: bool = db::raw(
        "SELECT EXISTS(
           SELECT 1 FROM external_identity_provider_clients a
           JOIN oauth_clients c ON c.id=a.client_pk AND c.realm_id=a.realm_id
           JOIN external_identity_providers p ON p.id=a.provider_id AND p.realm_id=a.realm_id
           WHERE a.provider_id=$1 AND a.realm_id=$2 AND p.enabled AND p.buyer_managed
             AND c.client_id=$3 AND c.enabled AND c.buyer_deleted_at IS NULL
         )",
    )
    .bind(provider)
    .bind(realm)
    .bind(client_id)
    .fetch_scalar_one(&s.pool)
    .await
    .map_err(db_error)?;
    if !allowed {
        return Err((
            StatusCode::FORBIDDEN,
            "connection is not enabled for this application".into(),
        ));
    }
    Ok(())
}
/// A brokered connection: custom OIDC, or a social preset (`social.rs`).
struct Provider {
    id: Uuid,
    tenant: Uuid,
    /// Canonical issuer (OIDC) or provider identifier (OAuth 2.0); stored on account links.
    issuer: String,
    client_id: String,
    preset: Option<social::Preset>,
    apple_team_id: Option<String>,
    apple_key_id: Option<String>,
    transient_users: bool,
}
impl Provider {
    /// The issuer that discovery and ID tokens must match (differs only under the test origin).
    fn effective_issuer(&self) -> Result<String, ApiError> {
        match self.preset {
            Some(preset) => social::effective(preset, &self.issuer),
            None => Ok(self.issuer.clone()),
        }
    }
    fn scope(&self) -> &'static str {
        self.preset
            .map_or("openid profile email", social::Preset::scope)
    }
    fn oauth2(&self) -> Option<(social::Preset, social::OAuth2Endpoints)> {
        let preset = self.preset?;
        Some((preset, preset.oauth2_endpoints()?))
    }
}
async fn provider(s: &AppState, realm: Uuid, alias: &str) -> Result<Provider, ApiError> {
    let row=db::raw("SELECT p.id,r.tenant_id,p.configuration FROM external_identity_providers p JOIN realms r ON r.id=p.realm_id WHERE p.realm_id=$1 AND p.alias=$2 AND p.protocol IN ('oidc','oauth2') AND p.enabled AND r.enabled")
 .bind(realm).bind(alias).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or((StatusCode::NOT_FOUND,"identity provider unavailable".into()))?;
    let configuration: Value = row.col("configuration").map_err(db_error)?;
    let text = |key: &str| configuration[key].as_str().map(str::to_owned);
    let preset = match configuration["preset"].as_str() {
        Some(value) => {
            Some(social::Preset::parse(value).ok_or(invalid("unknown connection preset"))?)
        }
        None => None,
    };
    Ok(Provider {
        id: row.col("id").map_err(db_error)?,
        tenant: row.col("tenant_id").map_err(db_error)?,
        issuer: text("issuer").ok_or(invalid("provider issuer not configured"))?,
        client_id: text("client_id").ok_or(invalid("provider client not configured"))?,
        preset,
        apple_team_id: text("apple_team_id"),
        apple_key_id: text("apple_key_id"),
        transient_users: configuration["transient_users"].as_bool().unwrap_or(false),
    })
}
/// Token request authenticated the way the provider expects.
async fn token_request(
    s: &AppState,
    realm: Uuid,
    alias: &str,
    p: &Provider,
    url: &str,
    mut form: Vec<(&'static str, String)>,
) -> Result<reqwest::Response, ApiError> {
    let secret = secret(s, realm, p.id, alias).await?;
    let auth = p
        .preset
        .map_or(social::TokenAuth::Basic, social::Preset::token_auth);
    let request = client()?
        .post(url)
        .header(axum::http::header::ACCEPT, "application/json");
    let request = match auth {
        social::TokenAuth::Basic => request.basic_auth(&p.client_id, Some(secret)),
        social::TokenAuth::Post => {
            form.push(("client_id", p.client_id.clone()));
            form.push(("client_secret", secret));
            request
        }
        social::TokenAuth::AppleJwt => {
            let (Some(team), Some(key)) = (&p.apple_team_id, &p.apple_key_id) else {
                return Err(invalid("Apple team and key IDs are not configured"));
            };
            let jwt = social::apple_client_secret(
                &secret,
                team,
                key,
                &p.client_id,
                &p.effective_issuer()?,
            )?;
            form.push(("client_id", p.client_id.clone()));
            form.push(("client_secret", jwt));
            request
        }
    };
    request
        .form(&form)
        .send()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "token exchange unavailable".into()))
}
pub(crate) async fn start(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    Query(q): Query<StartQuery>,
) -> Result<impl IntoResponse, ApiError> {
    if !browser::valid_return(&q.return_to)
        || !q.return_to.starts_with(&format!("/realms/{realm}/"))
    {
        return Err(invalid("invalid OAuth return URL"));
    }
    let p = provider(&s, realm, &alias).await?;
    let pid = p.id;
    enforce_application_assignment(&s, realm, pid, &q.return_to).await?;
    let _secret = secret(&s, realm, pid, &alias).await?;
    let authorization_endpoint = match p.oauth2() {
        Some((preset, endpoints)) => social::effective(preset, endpoints.authorize)?,
        None => {
            discovery(&p.effective_issuer()?)
                .await?
                .authorization_endpoint
        }
    };
    let callback = callback_url(realm, &alias)?;
    let state = random_b64(32);
    let nonce = random_b64(32);
    let verifier = random_b64(32);
    let binding = random_b64(32);
    federation_oidc_transactions::Entity::insert(federation_oidc_transactions::ActiveModel {
        state_hash: Set(Sha256::digest(state.as_bytes()).to_vec()),
        realm_id: Set(realm),
        provider_id: Set(pid),
        nonce: Set(nonce.clone()),
        verifier: Set(verifier.clone()),
        return_to: Set(q.return_to.clone()),
        browser_binding: Set(Sha256::digest(binding.as_bytes()).to_vec()),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    let mut u = remote_url(&authorization_endpoint)?;
    {
        let mut query = u.query_pairs_mut();
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", &p.client_id)
            .append_pair("redirect_uri", &callback)
            .append_pair("scope", p.scope())
            .append_pair("state", &state)
            .append_pair("code_challenge", &sha_b64(&verifier))
            .append_pair("code_challenge_method", "S256");
        // OAuth 2.0 presets have no ID token to carry a nonce.
        if p.oauth2().is_none() {
            query.append_pair("nonce", &nonce);
        }
        if p.preset == Some(social::Preset::Apple) {
            query.append_pair("response_mode", "query");
        }
    }
    let mut response = Redirect::to(u.as_str()).into_response();
    response
        .headers_mut()
        .insert(SET_COOKIE, binding_cookie(realm, &alias, &binding, 300)?);
    Ok(response)
}
pub(crate) async fn callback(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<impl IntoResponse, ApiError> {
    if q.error.is_some() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "external authentication rejected".into(),
        ));
    }
    let state = q
        .state
        .as_deref()
        .filter(|v| v.len() > 30 && v.len() < 150)
        .ok_or(invalid("invalid state"))?;
    let code = q
        .code
        .as_deref()
        .filter(|v| !v.is_empty() && v.len() < 4096)
        .ok_or(invalid("invalid code"))?;
    // The state must come back to the browser that started the login (login-CSRF protection).
    let binding = browser::cookie_value(&headers, BINDING_COOKIE)
        .filter(|v| v.len() == 43)
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "login not started in this browser".into(),
        ))?;
    let p = provider(&s, realm, &alias).await?;
    let pid = p.id;
    let row=db::raw("DELETE FROM federation_oidc_transactions WHERE state_hash=$1 AND realm_id=$2 AND provider_id=$3 AND browser_binding=$4 AND expires_at>now() RETURNING nonce,verifier,return_to")
 .bind(Sha256::digest(state.as_bytes()).to_vec()).bind(realm).bind(pid).bind(Sha256::digest(binding.as_bytes()).to_vec())
 .fetch_optional(&s.pool).await.map_err(db_error)?.ok_or((StatusCode::UNAUTHORIZED,"expired login state".into()))?;
    let nonce: String = row.col("nonce").map_err(db_error)?;
    let verifier: String = row.col("verifier").map_err(db_error)?;
    let ret: String = row.col("return_to").map_err(db_error)?;
    let callback = callback_url(realm, &alias)?;
    let form = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", callback),
        ("code_verifier", verifier),
    ];
    if let Some((preset, endpoints)) = p.oauth2() {
        let profile = oauth2_profile(&s, realm, &alias, &p, preset, &endpoints, form).await?;
        return finish(
            &s,
            realm,
            &alias,
            &p,
            Authenticated {
                protocol: "oauth2",
                subject: &profile.subject,
                username: profile.username.as_deref(),
                email: profile.email.as_deref(),
                first_name: profile.first_name.as_deref(),
                last_name: profile.last_name.as_deref(),
                id_token: None,
                upstream_sid: None,
            },
            &ret,
        )
        .await;
    }
    let issuer = p.effective_issuer()?;
    let client_id = p.client_id.clone();
    let d = discovery(&issuer).await?;
    let r = token_request(&s, realm, &alias, &p, &d.token_endpoint, form).await?;
    if !r.status().is_success() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "identity provider token exchange failed".into(),
        ));
    }
    let tokens: TokenResponse = bounded_json(r, "token").await?;
    let claims =
        &verify_upstream_jwt(&d, &issuer, &client_id, &tokens.id_token, Some(&nonce)).await?;
    let sub = subject(claims)?;
    let upstream_sid = claims["sid"].as_str().filter(|s| s.len() <= 512);
    finish(
        &s,
        realm,
        &alias,
        &p,
        Authenticated {
            protocol: "oidc",
            subject: sub,
            username: claims["preferred_username"].as_str(),
            email: claims["email"].as_str(),
            first_name: claims["given_name"].as_str(),
            last_name: claims["family_name"].as_str(),
            id_token: Some(&tokens.id_token),
            upstream_sid,
        },
        &ret,
    )
    .await
}

/// Verifies an RS256 JWT issued by the provider: signature with a key from its discovered JWKS,
/// issuer, audience (this broker's client id), `exp`/`iat`, `azp` and, for a browser login, the
/// nonce. Used for the login callback and for external-to-internal token exchange.
async fn verify_upstream_jwt(
    d: &Discovery,
    issuer: &str,
    client_id: &str,
    jwt: &str,
    nonce: Option<&str>,
) -> Result<Value, ApiError> {
    if jwt.len() > 16384 {
        return Err(invalid("oversized ID token"));
    }
    let resp = client()?
        .get(&d.jwks_uri)
        .send()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "JWKS unavailable".into()))?;
    let jwks: Value = bounded_json(resp, "JWKS").await?;
    let h = decode_header(jwt).map_err(|_| invalid("malformed ID token"))?;
    if h.alg != Algorithm::RS256 {
        return Err(invalid("unsupported upstream signature algorithm"));
    }
    let kid = h.kid.ok_or(invalid("missing key identifier"))?;
    let k = jwks["keys"]
        .as_array()
        .and_then(|a| {
            a.iter().find(|k| {
                k["kid"].as_str() == Some(&kid)
                    && k["kty"] == "RSA"
                    && k["use"].as_str().is_none_or(|v| v == "sig")
                    && k["alg"].as_str().is_none_or(|v| v == "RS256")
            })
        })
        .ok_or(invalid("verification key not found"))?;
    let n = k["n"].as_str().ok_or(invalid("missing RSA modulus"))?;
    let e = k["e"].as_str().ok_or(invalid("missing RSA exponent"))?;
    let key = DecodingKey::from_rsa_components(n, e).map_err(|_| invalid("invalid RSA key"))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client_id]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
    validation.leeway = 60;
    let token = decode::<Value>(jwt, &key, &validation)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid upstream ID token".into()))?;
    let claims = token.claims;
    // `iat` is mandatory in OIDC Core 2 but not enforced by jsonwebtoken's required claims.
    let now = chrono::Utc::now().timestamp();
    if claims["iat"].as_i64().is_none_or(|iat| iat > now + 60) {
        return Err((StatusCode::UNAUTHORIZED, "invalid upstream ID token".into()));
    }
    if let Some(nonce) = nonce
        && claims["nonce"].as_str() != Some(nonce)
    {
        return Err((StatusCode::UNAUTHORIZED, "nonce mismatch".into()));
    }
    // OIDC Core 3.1.3.7: with several audiences the token must be authorized for this client.
    let multi_aud = claims["aud"].as_array().is_some_and(|a| a.len() > 1);
    if (multi_aud || !claims["azp"].is_null()) && claims["azp"].as_str() != Some(client_id) {
        return Err((StatusCode::UNAUTHORIZED, "invalid authorized party".into()));
    }
    Ok(claims)
}

fn subject(claims: &Value) -> Result<&str, ApiError> {
    claims["sub"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .ok_or(invalid("invalid external subject"))
}

/// An external identity proven by a provider-signed JWT and resolved through an explicit link.
pub(crate) struct ExchangedSubject {
    pub provider: Uuid,
    pub tenant: Uuid,
    pub user: Uuid,
    pub expires_at: i64,
}

/// External-to-internal token exchange (KC-TOKEN-EXCHANGE-EXTERNAL-INTERNAL-V2): verifies `jwt`
/// against the enabled OIDC provider `alias` and returns the explicitly linked local user.
/// An unlinked subject is refused; there is no first broker login and no email matching here.
/// OAuth 2.0 social presets issue no verifiable JWT and are refused.
pub(crate) async fn exchanged_subject(
    s: &AppState,
    realm: Uuid,
    alias: &str,
    jwt: &str,
) -> Result<Option<ExchangedSubject>, ApiError> {
    let p = provider(s, realm, alias).await?;
    if p.oauth2().is_some() {
        return Err(invalid("provider issues no verifiable token"));
    }
    let issuer = p.effective_issuer()?;
    let d = discovery(&issuer).await?;
    let claims = verify_upstream_jwt(&d, &issuer, &p.client_id, jwt, None).await?;
    let sub = subject(&claims)?;
    let expires_at = claims["exp"].as_i64().ok_or(invalid("missing expiry"))?;
    let user: Option<Uuid> = db::raw("SELECT l.user_id FROM external_identity_links l JOIN users u ON u.id=l.user_id AND u.tenant_id=l.tenant_id WHERE l.provider_id=$1 AND l.realm_id=$2 AND l.issuer=$3 AND l.external_sub=$4 AND l.tenant_id=$5 AND u.enabled")
        .bind(p.id).bind(realm).bind(&p.issuer).bind(sub).bind(p.tenant)
        .fetch_scalar_optional(&s.pool).await.map_err(db_error)?;
    Ok(user.map(|user| ExchangedSubject {
        provider: p.id,
        tenant: p.tenant,
        user,
        expires_at,
    }))
}

/// Validates an enabled OIDC identity provider in `realm` for `federated_jwt` client registration
/// (`KC-CLIENT-AUTH-FEDERATED`), verifying its OIDC discovery document over the guarded client.
pub(crate) async fn resolve_federated_client_idp(
    s: &AppState,
    realm: Uuid,
    alias: &str,
) -> Result<Uuid, ApiError> {
    let row = db::raw(
        "SELECT p.id, p.protocol, p.enabled, p.configuration
         FROM external_identity_providers p
         JOIN realms r ON r.id = p.realm_id
         WHERE p.realm_id = $1 AND p.alias = $2 AND r.enabled",
    )
    .bind(realm)
    .bind(alias)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| invalid("federated identity provider not found in realm"))?;
    let protocol: String = row.col("protocol").map_err(db_error)?;
    let enabled: bool = row.col("enabled").map_err(db_error)?;
    if protocol != "oidc" {
        return Err(invalid(
            "federated client authentication requires an OIDC identity provider",
        ));
    }
    if !enabled {
        return Err(invalid("federated identity provider must be enabled"));
    }
    let p = provider(s, realm, alias).await?;
    if p.oauth2().is_some() {
        return Err(invalid(
            "federated client authentication requires an OIDC provider with JWKS",
        ));
    }
    let issuer = p.effective_issuer()?;
    let d = discovery(&issuer).await?;
    let resp = client()?
        .get(remote_url(&d.jwks_uri)?)
        .header(axum::http::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "provider jwks unavailable".into()))?;
    let jwks: Value = bounded_json(resp, "jwks").await?;
    if jwks
        .get("keys")
        .and_then(Value::as_array)
        .is_none_or(|k| k.is_empty())
    {
        return Err(invalid("provider jwks contains no keys"));
    }
    Ok(p.id)
}

/// Resolves the canonical issuer and live JWKS of an enabled OIDC provider for `federated_jwt`
/// client authentication. Fails closed if the provider or realm is disabled or unreachable.
pub(crate) async fn provider_issuer_and_jwks(
    s: &AppState,
    realm: Uuid,
    provider_id: Uuid,
) -> Result<(String, Value), ApiError> {
    let alias: String = db::raw(
        "SELECT p.alias FROM external_identity_providers p
         JOIN realms r ON r.id = p.realm_id
         WHERE p.id = $1 AND p.realm_id = $2 AND p.protocol = 'oidc' AND p.enabled AND r.enabled",
    )
    .bind(provider_id)
    .bind(realm)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::UNAUTHORIZED, "invalid_client".into()))?;
    let p = provider(s, realm, &alias)
        .await
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid_client".into()))?;
    if p.oauth2().is_some() {
        return Err((StatusCode::UNAUTHORIZED, "invalid_client".into()));
    }
    let issuer = p
        .effective_issuer()
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid_client".into()))?;
    let d = discovery(&issuer)
        .await
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid_client".into()))?;
    let resp = client()?
        .get(
            remote_url(&d.jwks_uri)
                .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid_client".into()))?,
        )
        .header(axum::http::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid_client".into()))?;
    let jwks: Value = bounded_json(resp, "jwks")
        .await
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid_client".into()))?;
    Ok((issuer, jwks))
}

/// Exchanges the code at the pinned token endpoint and reads the pinned profile endpoint.
async fn oauth2_profile(
    s: &AppState,
    realm: Uuid,
    alias: &str,
    p: &Provider,
    preset: social::Preset,
    endpoints: &social::OAuth2Endpoints,
    form: Vec<(&'static str, String)>,
) -> Result<social::Profile, ApiError> {
    let token_url = social::effective(preset, endpoints.token)?;
    remote_url(&token_url)?;
    let r = token_request(s, realm, alias, p, &token_url, form).await?;
    let rejected = || {
        (
            StatusCode::UNAUTHORIZED,
            "identity provider token exchange failed".into(),
        )
    };
    if !r.status().is_success() {
        return Err(rejected());
    }
    // GitHub reports some failures as 200 with an `error` member.
    let tokens: Value = bounded_json(r, "token").await?;
    let access = tokens["access_token"]
        .as_str()
        .filter(|t| !t.is_empty() && t.len() <= 4096)
        .ok_or_else(rejected)?;
    if tokens["token_type"]
        .as_str()
        .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
    {
        return Err(rejected());
    }
    let profile_url = social::effective(preset, endpoints.profile)?;
    let response = client()?
        .get(remote_url(&profile_url)?)
        .bearer_auth(access)
        .header(axum::http::header::ACCEPT, "application/json")
        .header(axum::http::header::USER_AGENT, "identity-broker")
        .send()
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "provider profile unavailable".into(),
            )
        })?;
    let profile: Value = bounded_json(response, "profile").await?;
    social::oauth2_profile(preset, &profile)
}

/// An external identity that passed every protocol check.
struct Authenticated<'a> {
    protocol: &'static str,
    subject: &'a str,
    username: Option<&'a str>,
    email: Option<&'a str>,
    first_name: Option<&'a str>,
    last_name: Option<&'a str>,
    id_token: Option<&'a str>,
    upstream_sid: Option<&'a str>,
}

/// Signs in the explicitly linked account, or starts first broker login. Never links by email.
async fn finish(
    s: &Shared,
    realm: Uuid,
    alias: &str,
    p: &Provider,
    a: Authenticated<'_>,
    ret: &str,
) -> Result<axum::response::Response, ApiError> {
    let (pid, tenant, issuer) = (p.id, p.tenant, p.issuer.as_str());
    if p.transient_users {
        let (transient_sub, session) = crate::transient::issue_broker_session(
            s,
            crate::transient::TransientLogin {
                tenant,
                realm,
                provider_id: pid,
                provider_alias: alias,
                protocol: a.protocol,
                username: a.username,
                email: a.email,
                first_name: a.first_name,
                last_name: a.last_name,
            },
        )
        .await?;
        if let Some(id_token) = a.id_token {
            federation_oidc_sessions::Entity::insert(federation_oidc_sessions::ActiveModel {
                session_hash: Set(Sha256::digest(session.as_bytes()).to_vec()),
                realm_id: Set(realm),
                provider_id: Set(pid),
                tenant_id: Set(tenant),
                user_id: Set(None),
                transient_subject: Set(Some(transient_sub)),
                id_token: Set(id_token.to_owned()),
                upstream_sid: Set(a.upstream_sid.map(str::to_owned)),
                ..Default::default()
            })
            .exec_without_returning(&s.pool)
            .await
            .map_err(db_error)?;
        }
        let suffix = if browser::secure_cookie() {
            "; Secure"
        } else {
            ""
        };
        let mut response = Redirect::to(ret).into_response();
        let h = response.headers_mut();
        h.insert(
            SET_COOKIE,
            HeaderValue::from_str(&format!(
                "identity_session={session}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{suffix}"
            ))
            .map_err(|_| invalid("invalid cookie"))?,
        );
        h.append(SET_COOKIE, binding_cookie(realm, alias, "", 0)?);
        return Ok(response);
    }
    // Explicit link only: do not silently create or merge accounts by email.
    let linked=db::raw("SELECT l.user_id FROM external_identity_links l JOIN users u ON u.id=l.user_id AND u.tenant_id=l.tenant_id WHERE l.provider_id=$1 AND l.realm_id=$2 AND l.issuer=$3 AND l.external_sub=$4 AND l.tenant_id=$5 AND u.enabled")
 .bind(pid).bind(realm).bind(issuer).bind(a.subject).bind(tenant).fetch_optional(&s.pool).await.map_err(db_error)?;
    let Some(linked) = linked else {
        let (redirect, pending) = crate::first_broker_login::begin(
            s,
            crate::first_broker_login::Unlinked {
                realm,
                provider: pid,
                tenant,
                protocol: a.protocol,
                issuer,
                subject: a.subject,
                username: a.username,
                email: a.email,
                first_name: a.first_name,
                last_name: a.last_name,
                session_data: serde_json::json!({ "id_token": a.id_token, "sid": a.upstream_sid }),
                return_to: ret,
            },
        )
        .await?;
        let mut response = redirect.into_response();
        response.headers_mut().insert(SET_COOKIE, pending);
        response
            .headers_mut()
            .append(SET_COOKIE, binding_cookie(realm, alias, "", 0)?);
        return Ok(response);
    };
    let user: Uuid = linked.col("user_id").map_err(db_error)?;
    let auth_version = current_auth_version(&s.pool, tenant, user).await?;
    let session = issue_session(
        s,
        tenant,
        user,
        &assurance::Assurance {
            amr: vec!["federated".into()],
            acr: "urn:identity:loa:1".into(),
        },
        auth_version,
    )
    .await?;
    // Only OIDC sessions carry an upstream ID token for RP-initiated logout.
    if let Some(id_token) = a.id_token {
        federation_oidc_sessions::Entity::insert(federation_oidc_sessions::ActiveModel {
            session_hash: Set(Sha256::digest(session.as_bytes()).to_vec()),
            realm_id: Set(realm),
            provider_id: Set(pid),
            tenant_id: Set(tenant),
            user_id: Set(Some(user)),
            id_token: Set(id_token.to_owned()),
            upstream_sid: Set(a.upstream_sid.map(str::to_owned)),
            ..Default::default()
        })
        .exec_without_returning(&s.pool)
        .await
        .map_err(db_error)?;
    }
    let suffix = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let mut response = Redirect::to(ret).into_response();
    let h = response.headers_mut();
    h.insert(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "identity_session={session}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{suffix}"
        ))
        .map_err(|_| invalid("invalid cookie"))?,
    );
    h.append(SET_COOKIE, binding_cookie(realm, alias, "", 0)?);
    Ok(response)
}

/// RP-initiated broker logout: ends the local session, then sends the browser to the upstream
/// provider's `end_session_endpoint` (OIDC RP-Initiated Logout 1.0) when it advertises one.
pub(crate) async fn logout_start(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid origin".into()));
    }
    let (_, _, hash, _) = browser::browser_identity(&s, &headers).await?;
    let p = provider(&s, realm, &alias).await?;
    let (pid, client_id) = (p.id, p.client_id.clone());
    let issuer = p.effective_issuer()?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("SELECT set_config('identity.bcl_initiator','idp_logout',true)")
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let row = db::raw(
        "DELETE FROM user_sessions ss USING federation_oidc_sessions f WHERE ss.token_hash=$1 AND f.session_hash=ss.token_hash AND f.realm_id=$2 AND f.provider_id=$3 RETURNING f.id_token",
    )
    .bind(&hash)
    .bind(realm)
    .bind(pid)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::FORBIDDEN,
        "session was not established through this provider".into(),
    ))?;
    tx.commit().await.map_err(db_error)?;
    let id_token: String = row.col("id_token").map_err(db_error)?;
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let cleared = HeaderValue::from_str(&format!(
        "identity_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"
    ))
    .map_err(|_| invalid("cookie"))?;
    // Local sign-out is already committed; upstream propagation is best effort.
    let end_session = discovery(&issuer)
        .await
        .ok()
        .and_then(|d| d.end_session_endpoint)
        .and_then(|u| remote_url(&u).ok());
    let target = match end_session {
        Some(mut u) => {
            let state = random_b64(32);
            federation_oidc_logout_transactions::Entity::insert(
                federation_oidc_logout_transactions::ActiveModel {
                    state_hash: Set(Sha256::digest(state.as_bytes()).to_vec()),
                    realm_id: Set(realm),
                    provider_id: Set(pid),
                    ..Default::default()
                },
            )
            .exec_without_returning(&s.pool)
            .await
            .map_err(db_error)?;
            u.query_pairs_mut()
                .append_pair("id_token_hint", &id_token)
                .append_pair("client_id", &client_id)
                .append_pair(
                    "post_logout_redirect_uri",
                    &format!(
                        "{}/realms/{realm}/broker/{alias}/logout/callback",
                        browser_base()?
                    ),
                )
                .append_pair("state", &state);
            u.to_string()
        }
        None => "/browser/login".into(),
    };
    let mut response = Redirect::to(&target).into_response();
    response.headers_mut().insert(SET_COOKIE, cleared);
    Ok(response)
}

#[derive(Deserialize)]
pub(crate) struct LogoutCallbackQuery {
    state: Option<String>,
}
pub(crate) async fn logout_callback(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    Query(q): Query<LogoutCallbackQuery>,
) -> Result<Redirect, ApiError> {
    let state = q
        .state
        .filter(|v| v.len() == 43)
        .ok_or(invalid("invalid state"))?;
    let pid = provider(&s, realm, &alias).await?.id;
    db::raw("DELETE FROM federation_oidc_logout_transactions WHERE state_hash=$1 AND realm_id=$2 AND provider_id=$3 AND expires_at>now() RETURNING state_hash")
        .bind(Sha256::digest(state.as_bytes()).to_vec()).bind(realm).bind(pid)
        .fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or(invalid("unknown or expired logout state"))?;
    Ok(Redirect::to("/browser/login"))
}

#[derive(Deserialize)]
pub(crate) struct LinkExternal {
    realm_id: Uuid,
    alias: String,
    tenant_id: Uuid,
    user_id: Uuid,
    issuer: String,
    external_sub: String,
}
pub(crate) async fn link(
    State(s): State<Shared>,
    Json(q): Json<LinkExternal>,
) -> Result<StatusCode, ApiError> {
    if q.external_sub.is_empty() || q.external_sub.len() > 512 {
        return Err(invalid("invalid external subject"));
    }
    // OIDC providers are keyed by `issuer`, SAML providers by the IdP entity ID.
    let row = db::raw("SELECT p.id,r.tenant_id,COALESCE((p.configuration->>'transient_users')::boolean,false) AS transient_users,CASE p.protocol WHEN 'saml' THEN p.configuration->>'idp_entity_id' ELSE p.configuration->>'issuer' END AS issuer FROM external_identity_providers p JOIN realms r ON r.id=p.realm_id WHERE p.realm_id=$1 AND p.alias=$2 AND p.protocol IN ('oidc','oauth2','saml') AND p.enabled AND r.enabled")
        .bind(q.realm_id).bind(&q.alias).fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "identity provider unavailable".into()))?;
    if row.col::<bool>("transient_users").map_err(db_error)? {
        return Err(invalid(
            "cannot link accounts to a transient_users identity provider",
        ));
    }
    let pid: Uuid = row.col("id").map_err(db_error)?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let issuer: Option<String> = row.col("issuer").map_err(db_error)?;
    let issuer = issuer.ok_or(invalid("provider issuer not configured"))?;
    if tenant != q.tenant_id || issuer != q.issuer {
        return Err(invalid("realm or issuer mismatch"));
    }
    let linked = db::raw("INSERT INTO external_identity_links(realm_id,provider_id,issuer,external_sub,tenant_id,user_id) SELECT $1,$2,$3,$4,$5,u.id FROM users u WHERE u.id=$6 AND u.tenant_id=$5 AND u.realm_id=$1 AND u.enabled")
 .bind(q.realm_id).bind(pid).bind(issuer).bind(q.external_sub).bind(tenant).bind(q.user_id).execute(&s.pool).await.map_err(db_error)?;
    if linked != 1 {
        return Err((
            StatusCode::FORBIDDEN,
            "user is not in this environment".into(),
        ));
    }
    Ok(StatusCode::CREATED)
}

const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

#[derive(Deserialize)]
pub(crate) struct BackchannelLogoutForm {
    logout_token: String,
}

#[derive(Deserialize)]
struct UpstreamLogoutClaims {
    iss: String,
    sub: Option<String>,
    sid: Option<String>,
    aud: Value,
    iat: i64,
    jti: String,
    nonce: Option<Value>,
    events: Value,
}

fn validate_upstream_logout_claims(
    claims: &UpstreamLogoutClaims,
    expected_issuer: &str,
    expected_client_id: &str,
    now: i64,
) -> Result<(), ApiError> {
    // OIDC Back-Channel Logout 1.0 Section 2.4 / 2.6:
    // - `nonce` MUST NOT be present
    // - `events` MUST contain `http://schemas.openid.net/event/backchannel-logout` object
    // - At least one of `sub` or `sid` MUST be present
    // - `iss` and `aud` must match provider issuer and broker client_id
    if claims.nonce.is_some() {
        return Err(invalid("logout_token must not contain nonce"));
    }
    if claims.iss != expected_issuer {
        return Err(invalid("logout_token issuer mismatch"));
    }
    let aud_ok = match &claims.aud {
        Value::String(a) => a == expected_client_id,
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .any(|a| a == expected_client_id),
        _ => false,
    };
    if !aud_ok {
        return Err(invalid("logout_token audience mismatch"));
    }
    if claims.jti.trim().is_empty() || claims.jti.len() > 256 {
        return Err(invalid("invalid logout_token jti"));
    }
    if now.abs_diff(claims.iat) > 300 {
        return Err(invalid("logout_token iat out of window"));
    }
    if claims
        .events
        .as_object()
        .and_then(|m| m.get(BACKCHANNEL_LOGOUT_EVENT))
        .and_then(Value::as_object)
        .is_none()
    {
        return Err(invalid("missing backchannel-logout event"));
    }
    let has_sub = claims.sub.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_sid = claims.sid.as_deref().is_some_and(|s| !s.trim().is_empty());
    if !has_sub && !has_sid {
        return Err(invalid("logout_token requires sub or sid"));
    }
    Ok(())
}

/// Receives upstream OIDC Back-Channel Logout 1.0 notifications (`POST /realms/{realm_id}/broker/{alias}/backchannel-logout`)
/// and immediately revokes matching local brokered user sessions.
pub(crate) async fn backchannel_logout(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    axum::extract::Form(form): axum::extract::Form<BackchannelLogoutForm>,
) -> Result<StatusCode, ApiError> {
    let p = provider(&s, realm, &alias).await?;
    if p.oauth2().is_some() {
        return Err(invalid(
            "provider does not support OIDC back-channel logout",
        ));
    }
    let issuer = p.effective_issuer()?;
    let disc = discovery(&issuer).await?;
    let resp = client()?
        .get(remote_url(&disc.jwks_uri)?)
        .header(axum::http::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "failed to fetch provider jwks".into(),
            )
        })?;
    let jwks: Value = bounded_json(resp, "jwks").await?;
    let header = jsonwebtoken::decode_header(&form.logout_token)
        .map_err(|_| invalid("invalid logout_token header"))?;
    if !matches!(
        header.alg,
        jsonwebtoken::Algorithm::RS256
            | jsonwebtoken::Algorithm::PS256
            | jsonwebtoken::Algorithm::ES256
    ) {
        return Err(invalid("unsupported logout_token alg"));
    }
    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| invalid("invalid provider jwks"))?;
    let jwk_val = keys
        .iter()
        .find(|k| {
            header
                .kid
                .as_deref()
                .is_none_or(|kid| k["kid"].as_str() == Some(kid))
        })
        .ok_or_else(|| invalid("matching signing key not found"))?;
    let jwk: jsonwebtoken::jwk::Jwk =
        serde_json::from_value(jwk_val.clone()).map_err(|_| invalid("invalid jwk"))?;
    let mut validation = jsonwebtoken::Validation::new(header.alg);
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let claims = jsonwebtoken::decode::<UpstreamLogoutClaims>(
        &form.logout_token,
        &jsonwebtoken::DecodingKey::from_jwk(&jwk).map_err(|_| invalid("invalid jwk"))?,
        &validation,
    )
    .map_err(|_| invalid("invalid logout_token signature"))?
    .claims;
    let now = chrono::Utc::now().timestamp();
    validate_upstream_logout_claims(&claims, &issuer, &p.client_id, now)?;

    if let Some(sub) = claims.sub.as_deref() {
        db::raw(
            "DELETE FROM user_sessions us
             USING external_identity_links l
             WHERE l.realm_id = $1 AND l.provider_id = $2 AND l.external_sub = $3
               AND us.tenant_id = l.tenant_id AND us.realm_id = l.realm_id AND us.user_id = l.user_id",
        )
        .bind(realm)
        .bind(p.id)
        .bind(sub)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    }
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(p.tenant),
        actor_kind: Set("system".to_owned()),
        actor_id: Set(None),
        action: Set("broker.backchannel_logout".to_owned()),
        resource_id: Set(Some(p.id)),
        details: Set(serde_json::json!({"realm_id": realm, "alias": alias})),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod backchannel_logout_tests {
    use super::*;

    #[test]
    fn upstream_logout_token_forbids_nonce_and_requires_event_and_subject() {
        let now = 1_700_000_000i64;
        let base = || UpstreamLogoutClaims {
            iss: "https://idp.example.com".into(),
            sub: Some("user-123".into()),
            sid: None,
            aud: serde_json::json!("broker-client"),
            iat: now,
            jti: "jti-abc-123".into(),
            nonce: None,
            events: serde_json::json!({ BACKCHANNEL_LOGOUT_EVENT: {} }),
        };
        assert!(
            validate_upstream_logout_claims(
                &base(),
                "https://idp.example.com",
                "broker-client",
                now
            )
            .is_ok()
        );
        // Nonce forbidden
        let mut with_nonce = base();
        with_nonce.nonce = Some(serde_json::json!("bad"));
        assert!(
            validate_upstream_logout_claims(
                &with_nonce,
                "https://idp.example.com",
                "broker-client",
                now
            )
            .is_err()
        );
        // Missing event rejected
        let mut no_event = base();
        no_event.events = serde_json::json!({});
        assert!(
            validate_upstream_logout_claims(
                &no_event,
                "https://idp.example.com",
                "broker-client",
                now
            )
            .is_err()
        );
        // Missing both sub and sid rejected
        let mut no_sub = base();
        no_sub.sub = None;
        assert!(
            validate_upstream_logout_claims(
                &no_sub,
                "https://idp.example.com",
                "broker-client",
                now
            )
            .is_err()
        );
    }
}
