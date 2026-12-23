//! Kerberos sign-in over HTTP Negotiate (SPNEGO). MIT Kerberos GSSAPI validates the ticket,
//! including the mechanism MIC and the replay cache. This module then refuses anything that
//! did not negotiate Kerberos, and refuses to map a principal that an administrator has not linked.
//! The negotiate endpoints never read a password, so a failed ticket cannot fall back to one.
use crate::db::{self, RowExt};
use crate::*;
use axum::{
    Json,
    http::{HeaderValue, header::WWW_AUTHENTICATE},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use libgssapi::{
    context::{CtxFlags, SecurityContext, ServerCtx},
    credential::{Cred, CredUsage},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_MECH_SPNEGO, GSS_NT_KRB5_PRINCIPAL, OidSet},
};

const KRB5_OID: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";
const NTLM_OID: &[u8] = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a";

fn unauth() -> ApiError {
    (StatusCode::UNAUTHORIZED, "invalid credentials".into())
}
fn unavailable(message: &'static str) -> ApiError {
    (StatusCode::SERVICE_UNAVAILABLE, message.into())
}

/// True when the clear header of the token offers NTLM and not Kerberos. Windows lists both;
/// that is not a downgrade and is left for GSSAPI, which is then required to finish on Kerberos.
pub(crate) fn downgrade_token(token: &[u8]) -> bool {
    if token.starts_with(b"NTLMSSP\0") {
        return true;
    }
    let head = &token[..token.len().min(96)];
    let ntlm = head.windows(NTLM_OID.len()).any(|w| w == NTLM_OID);
    let krb5 = head.windows(KRB5_OID.len()).any(|w| w == KRB5_OID);
    ntlm && !krb5
}

/// `dns_lookup_kdc` and `dns_lookup_realm` must both be present and false. A KDC discovered
/// through DNS is a downgrade of the configured realm.
pub(crate) fn dns_lookups_disabled(text: &str) -> bool {
    let mut kdc = None;
    let mut realm = None;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "dns_lookup_kdc" => kdc = Some(value == "false"),
            "dns_lookup_realm" => realm = Some(value == "false"),
            _ => {}
        }
    }
    kdc == Some(true) && realm == Some(true)
}

fn absolute_file(value: &str) -> bool {
    let path = std::path::Path::new(value);
    path.is_absolute()
        && path.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
        && path.is_file()
}
fn runtime_ready() -> Result<(), ApiError> {
    let config = env::var("KRB5_CONFIG").map_err(|_| unavailable("kerberos is not configured"))?;
    let keytab = env::var("KRB5_KTNAME").map_err(|_| unavailable("kerberos is not configured"))?;
    let Some(path) = keytab.strip_prefix("FILE:") else {
        return Err(unavailable("kerberos is not configured"));
    };
    if !absolute_file(&config) || !absolute_file(path) {
        return Err(unavailable("kerberos is not configured"));
    }
    let text =
        std::fs::read_to_string(&config).map_err(|_| unavailable("kerberos is not configured"))?;
    if !dns_lookups_disabled(&text) {
        return Err(unavailable(
            "kerberos configuration must disable DNS lookups",
        ));
    }
    Ok(())
}
pub(crate) fn log_config() {
    match runtime_ready() {
        Ok(()) => eprintln!("kerberos: keytab configured, DNS lookups disabled"),
        Err((_, message)) => eprintln!("kerberos: disabled ({message})"),
    }
}

pub(crate) struct Config {
    kerberos_realm: String,
    service_principal: String,
}
fn valid_realm(v: &str) -> bool {
    let n = v.len();
    (2..=128).contains(&n)
        && v.is_ascii()
        && v.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '.' || c == '-')
        && !v.starts_with(['.', '-'])
        && !v.ends_with(['.', '-'])
        && !v.contains("..")
}
fn valid_hostname(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 253
        && v.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}
/// A user principal: one component, no service instance, realm matched exactly.
pub(crate) fn user_principal(name: &str, realm: &str) -> bool {
    let Some((user, got)) = name.split_once('@') else {
        return false;
    };
    got == realm
        && !user.is_empty()
        && user.len() <= 128
        && !name.contains('/')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        && !user.starts_with(['.', '-'])
}
fn valid_service_principal(name: &str, realm: &str) -> bool {
    let Some((body, got)) = name.split_once('@') else {
        return false;
    };
    let Some((service, host)) = body.split_once('/') else {
        return false;
    };
    got == realm
        && (1..=32).contains(&service.len())
        && service.chars().all(|c| c.is_ascii_alphabetic())
        && !body[service.len() + 1..].contains('/')
        && valid_hostname(host)
}
pub(crate) fn validate_config(value: &serde_json::Value) -> Result<Config, ApiError> {
    let obj = value.as_object().filter(|m| m.len() == 2).ok_or(invalid(
        "kerberos configuration must name only the realm and the service principal",
    ))?;
    let realm = obj
        .get("kerberos_realm")
        .and_then(|v| v.as_str())
        .filter(|v| valid_realm(v))
        .ok_or(invalid("invalid kerberos realm"))?;
    let service = obj
        .get("service_principal")
        .and_then(|v| v.as_str())
        .filter(|v| valid_service_principal(v, realm))
        .ok_or(invalid("invalid kerberos service principal"))?;
    Ok(Config {
        kerberos_realm: realm.to_string(),
        service_principal: service.to_string(),
    })
}

fn display(name: &Name) -> Result<String, ApiError> {
    let buf = name.display_name().map_err(|_| unauth())?;
    let text = String::from_utf8(buf.to_vec()).map_err(|_| unauth())?;
    Ok(text.trim_matches('\0').trim().to_string())
}

/// Accept one Negotiate token. A context that still needs another leg is rejected, so a client
/// cannot steer a later leg onto a weaker mechanism. The second value is the mutual-auth token.
fn accept_with_mutual(
    token: &[u8],
    service: &str,
    realm: &str,
) -> Result<(String, String), ApiError> {
    if token.is_empty() || token.len() > 12_000 || downgrade_token(token) {
        return Err(unauth());
    }
    let name = Name::new(service.as_bytes(), Some(&GSS_NT_KRB5_PRINCIPAL)).map_err(|_| unauth())?;
    let mut mechs = OidSet::new().map_err(|_| unauth())?;
    mechs.add(&GSS_MECH_KRB5).map_err(|_| unauth())?;
    mechs.add(&GSS_MECH_SPNEGO).map_err(|_| unauth())?;
    let cred =
        Cred::acquire(Some(&name), None, CredUsage::Accept, Some(&mechs)).map_err(|_| unauth())?;
    let mut ctx = ServerCtx::new(Some(cred));
    let output = ctx.step(token).map_err(|_| unauth())?;
    if !ctx.is_complete() {
        return Err(unauth());
    }
    let flags = ctx.flags().map_err(|_| unauth())?;
    if flags.contains(CtxFlags::GSS_C_ANON_FLAG)
        || !flags.contains(CtxFlags::GSS_C_MUTUAL_FLAG)
        || !flags.contains(CtxFlags::GSS_C_REPLAY_FLAG)
    {
        return Err(unauth());
    }
    if *ctx.mechanism().map_err(|_| unauth())? != GSS_MECH_KRB5 {
        return Err(unauth());
    }
    let target = display(&ctx.target_name().map_err(|_| unauth())?)?;
    if target != service {
        return Err(unauth());
    }
    let client = display(&ctx.source_name().map_err(|_| unauth())?)?;
    if !user_principal(&client, realm) {
        return Err(unauth());
    }
    let mutual = output.ok_or_else(unauth)?;
    if mutual.is_empty() {
        return Err(unauth());
    }
    Ok((client, STANDARD.encode(&*mutual)))
}

struct Provider {
    id: Uuid,
    tenant: Uuid,
    config: Config,
}
async fn provider(s: &AppState, realm: Uuid, alias: &str) -> Result<Provider, ApiError> {
    let row=db::raw("SELECT p.id,r.tenant_id,p.configuration FROM external_identity_providers p JOIN realms r ON r.id=p.realm_id AND r.enabled WHERE p.realm_id=$1 AND p.alias=$2 AND p.protocol='kerberos' AND p.enabled")
        .bind(realm).bind(alias).fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "provider not found".into()))?;
    Ok(Provider {
        id: row.col("id").map_err(db_error)?,
        tenant: row.col("tenant_id").map_err(db_error)?,
        config: validate_config(&row.col("configuration").map_err(db_error)?)?,
    })
}

fn negotiate_header(token: Option<&str>) -> HeaderValue {
    match token {
        None => HeaderValue::from_static("Negotiate"),
        Some(token) => format!("Negotiate {token}")
            .parse()
            .unwrap_or_else(|_| HeaderValue::from_static("Negotiate")),
    }
}
fn token_from(headers: &HeaderMap) -> Result<Option<Vec<u8>>, ApiError> {
    let Some(value) = headers.get(AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| unauth())?;
    let Some(rest) = value.strip_prefix("Negotiate ") else {
        return Err(unauth());
    };
    if rest.len() > 16_000 || rest.as_bytes().iter().any(|b| b.is_ascii_whitespace()) {
        return Err(unauth());
    }
    let raw = STANDARD.decode(rest).map_err(|_| unauth())?;
    if raw.is_empty() || raw.len() > 12_000 {
        return Err(unauth());
    }
    Ok(Some(raw))
}

#[derive(Serialize)]
struct TicketLogin {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}
enum Admitted {
    Session(String),
    Challenge(String),
}
async fn admit(
    s: &AppState,
    p: &Provider,
    principal: &str,
    return_to: Option<&str>,
) -> Result<Admitted, ApiError> {
    let row=db::raw("SELECT u.id,u.enabled FROM kerberos_identity_links l JOIN users u ON u.tenant_id=l.tenant_id AND u.id=l.user_id WHERE l.provider_id=$1 AND l.principal=$2 AND l.tenant_id=$3")
        .bind(p.id).bind(principal).bind(p.tenant).fetch_optional(&s.pool).await.map_err(db_error)?;
    let Some(row) = row else {
        return Err((
            StatusCode::FORBIDDEN,
            "kerberos principal is not linked".into(),
        ));
    };
    if !row.col::<bool>("enabled").map_err(db_error)? {
        return Err(unauth());
    }
    let user: Uuid = row.col("id").map_err(db_error)?;
    let auth_version = current_auth_version(&s.pool, p.tenant, user).await?;
    let totp = db::raw(mfa::has_totp_query())
        .bind(p.tenant)
        .bind(user)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(p.tenant),
        actor_kind: Set("user".into()),
        actor_id: Set(Some(user)),
        action: Set("kerberos.login".into()),
        resource_id: Set(Some(user)),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    if totp {
        return Ok(Admitted::Challenge(
            mfa::pending_factor(s, p.tenant, user, return_to, "kerberos", auth_version, None)
                .await?,
        ));
    }
    Ok(Admitted::Session(
        issue_session(
            s,
            p.tenant,
            user,
            &assurance::Assurance::kerberos(),
            auth_version,
        )
        .await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NegotiateLogin {
    realm_id: Uuid,
    alias: String,
}
pub(crate) async fn login(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(req): Json<NegotiateLogin>,
) -> Result<Response, ApiError> {
    let p = provider(&s, req.realm_id, &req.alias).await?;
    runtime_ready()?;
    let Some(token) = token_from(&headers)? else {
        let mut response = (StatusCode::UNAUTHORIZED, "negotiate required").into_response();
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, negotiate_header(None));
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        return Ok(response);
    };
    let service = p.config.service_principal.clone();
    let realm = p.config.kerberos_realm.clone();
    let (principal, mutual) =
        tokio::task::spawn_blocking(move || accept_with_mutual(&token, &service, &realm))
            .await
            .map_err(|_| unauth())??;
    let body = match admit(&s, &p, &principal, None).await? {
        Admitted::Session(token) => TicketLogin {
            access_token: token,
            token_type: "Bearer",
            expires_in: security_policy::session_lifetime_seconds(&s.pool, p.tenant).await? as u64,
        },
        Admitted::Challenge(token) => TicketLogin {
            access_token: token,
            token_type: "MFAChallenge",
            expires_in: 300,
        },
    };
    let mut response = (StatusCode::OK, Json(body)).into_response();
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, negotiate_header(Some(&mutual)));
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

/// Body of the Negotiate challenge. It must be served on this protocol URL with the 401 that
/// prompts the browser for a ticket, so it uses the minimal server rendering, not Next.js.
fn page(return_to: &str) -> Response {
    let href = format!(
        "/browser/login?return_to={}",
        urlencoding::encode(return_to)
    );
    screen::show(
        &HeaderMap::new(),
        screen::Screen::new("Kerberos sign-in")
            .text("This sign-in accepts only a Kerberos ticket presented by the browser.")
            .link("Choose password sign-in", href),
    )
}
#[derive(Deserialize)]
pub(crate) struct ReturnTo {
    return_to: String,
}
pub(crate) async fn browser(
    State(s): State<Shared>,
    headers: HeaderMap,
    Path((realm, alias)): Path<(Uuid, String)>,
    axum::extract::Query(q): axum::extract::Query<ReturnTo>,
) -> Result<Response, ApiError> {
    if !browser::valid_return(&q.return_to) {
        return Err(invalid("invalid return URL"));
    }
    let p = provider(&s, realm, &alias).await?;
    runtime_ready()?;
    let Some(token) = token_from(&headers)? else {
        let mut response = page(&q.return_to);
        *response.status_mut() = StatusCode::UNAUTHORIZED;
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, negotiate_header(None));
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        return Ok(response);
    };
    let service = p.config.service_principal.clone();
    let kerberos_realm = p.config.kerberos_realm.clone();
    let accepted =
        tokio::task::spawn_blocking(move || accept_with_mutual(&token, &service, &kerberos_realm))
            .await
            .map_err(|_| unauth())?;
    let (principal, mutual) = match accepted {
        Ok(v) => v,
        Err(error) => {
            let mut response = page(&q.return_to);
            *response.status_mut() = error.0;
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            return Ok(response);
        }
    };
    let admitted = match admit(&s, &p, &principal, Some(&q.return_to)).await {
        Ok(v) => v,
        Err((status, _)) => {
            let mut response = page(&q.return_to);
            *response.status_mut() = status;
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            return Ok(response);
        }
    };
    let mut response = match admitted {
        Admitted::Challenge(challenge) => {
            let secure = if browser::secure_cookie() {
                "; Secure"
            } else {
                ""
            };
            let mut response = Redirect::to("/browser/mfa").into_response();
            response.headers_mut().insert(
                axum::http::header::SET_COOKIE,
                format!("identity_mfa={challenge}; Path=/browser/mfa; HttpOnly; SameSite=Strict; Max-Age=300{secure}")
                    .parse()
                    .map_err(|_| invalid("cookie"))?,
            );
            response
        }
        Admitted::Session(token) => {
            let secure = if browser::secure_cookie() {
                "; Secure"
            } else {
                ""
            };
            let mut response = Redirect::to(&q.return_to).into_response();
            response.headers_mut().insert(
                axum::http::header::SET_COOKIE,
                format!(
                    "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{secure}"
                )
                .parse()
                .map_err(|_| invalid("cookie"))?,
            );
            response
        }
    };
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, negotiate_header(Some(&mutual)));
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewLink {
    realm_id: Uuid,
    alias: String,
    user_id: Uuid,
    principal: String,
}
pub(crate) async fn link(
    State(s): State<Shared>,
    Json(req): Json<NewLink>,
) -> Result<StatusCode, ApiError> {
    let row=db::raw("SELECT p.id,r.tenant_id,p.configuration FROM external_identity_providers p JOIN realms r ON r.id=p.realm_id WHERE p.realm_id=$1 AND p.alias=$2 AND p.protocol='kerberos'")
        .bind(req.realm_id).bind(&req.alias).fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "provider not found".into()))?;
    let config = validate_config(&row.col("configuration").map_err(db_error)?)?;
    if !user_principal(&req.principal, &config.kerberos_realm) {
        return Err(invalid("invalid kerberos principal"));
    }
    let provider_id: Uuid = row.col("id").map_err(db_error)?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let done=db::raw("INSERT INTO kerberos_identity_links(provider_id,realm_id,tenant_id,principal,user_id) SELECT $1,$2,$3,$4,u.id FROM users u WHERE u.tenant_id=$3 AND u.id=$5 AND u.enabled")
        .bind(provider_id).bind(req.realm_id).bind(tenant).bind(&req.principal).bind(req.user_id)
        .execute(&s.pool).await.map_err(db_error)?;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("operator".into()),
        action: Set("kerberos.linked".into()),
        resource_id: Set(Some(req.user_id)),
        details: Set(serde_json::json!({"provider_id": provider_id})),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(StatusCode::CREATED)
}

/// Resolves an isolated per-tenant Kerberos keytab path under an absolute base directory,
/// rejecting relative paths or traversal segments.
#[allow(dead_code)]
pub(crate) fn resolve_tenant_keytab_path(
    base_dir: &str,
    tenant_id: Uuid,
) -> Result<String, ApiError> {
    let trimmed = base_dir.trim().trim_end_matches('/');
    if trimmed.is_empty() || !trimmed.starts_with('/') || trimmed.contains("..") {
        return Err(invalid("invalid kerberos keytab directory"));
    }
    Ok(format!("{trimmed}/{tenant_id}.keytab"))
}

/// Computes RFC 5929 `tls-server-end-point` channel binding data (`"tls-server-end-point:" || SHA-256(cert_der)`).
#[allow(dead_code)]
pub(crate) fn tls_server_end_point_binding(server_cert_der: &[u8]) -> Vec<u8> {
    let digest = Sha256::digest(server_cert_der);
    let mut out = Vec::with_capacity(b"tls-server-end-point:".len() + digest.len());
    out.extend_from_slice(b"tls-server-end-point:");
    out.extend_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kerberos_downgrade_tokens_and_dns() {
        assert!(downgrade_token(b"NTLMSSP\0rest"));
        let ntlm = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a";
        assert!(downgrade_token(ntlm));
        let mut both = KRB5_OID.to_vec();
        both.extend_from_slice(ntlm);
        assert!(!downgrade_token(&both));
        assert!(!downgrade_token(b"\x6e\x00kerberos"));
        assert!(dns_lookups_disabled(
            "[libdefaults]\ndns_lookup_kdc = false\ndns_lookup_realm = false\n"
        ));
        assert!(!dns_lookups_disabled(
            "dns_lookup_kdc = false\ndns_lookup_realm = true\n"
        ));
        assert!(!dns_lookups_disabled(
            "dns_lookup_kdc = false\n# dns_lookup_realm = false\n"
        ));
        assert!(!dns_lookups_disabled(
            "dns_lookup_kdc = false\ndns_lookup_realm = false\ndns_lookup_kdc = true\n"
        ));
    }
    #[test]
    fn tenant_keytab_resolution_and_channel_binding_hash() {
        let tid = Uuid::new_v4();
        let path = resolve_tenant_keytab_path("/etc/isauthrisk/keytabs", tid).unwrap();
        assert_eq!(path, format!("/etc/isauthrisk/keytabs/{tid}.keytab"));
        assert!(resolve_tenant_keytab_path("../relative", tid).is_err());
        assert!(resolve_tenant_keytab_path("", tid).is_err());

        let cb = tls_server_end_point_binding(b"sample-der-cert");
        assert!(cb.starts_with(b"tls-server-end-point:"));
        assert_eq!(cb.len(), b"tls-server-end-point:".len() + 32);
    }

    #[test]
    fn kerberos_names_and_configuration() {
        let cfg = validate_config(&serde_json::json!({
            "kerberos_realm": "TEST.LOCAL",
            "service_principal": "HTTP/localhost@TEST.LOCAL"
        }))
        .unwrap();
        assert_eq!(cfg.kerberos_realm, "TEST.LOCAL");
        assert!(user_principal("alice@TEST.LOCAL", "TEST.LOCAL"));
        assert!(!user_principal("alice@OTHER.LOCAL", "TEST.LOCAL"));
        assert!(!user_principal("svc/host@TEST.LOCAL", "TEST.LOCAL"));
        assert!(!user_principal("alice@test.local", "TEST.LOCAL"));
        assert!(validate_config(&serde_json::json!({"kerberos_realm":"TEST.LOCAL","service_principal":"HTTP/localhost@TEST.LOCAL","keytab":"/tmp/x"})).is_err());
        assert!(validate_config(&serde_json::json!({"kerberos_realm":"test.local","service_principal":"HTTP/localhost@test.local"})).is_err());
        assert!(validate_config(&serde_json::json!({"kerberos_realm":"TEST.LOCAL","service_principal":"HTTP/localhost@OTHER.LOCAL"})).is_err());
    }
}
