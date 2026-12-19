//! Minimal server-rendered browser authentication and consent. Review CSP, TLS and CSRF before deployment.
use super::*;
use crate::db::{self, DbRow, RowExt};
use axum::{
    extract::{Form, Query},
    http::{
        HeaderValue,
        header::{
            CACHE_CONTROL, COOKIE, HeaderName, ORIGIN, SET_COOKIE, USER_AGENT,
            X_CONTENT_TYPE_OPTIONS,
        },
    },
    response::{Html, IntoResponse, Redirect},
};
use hmac::{Hmac, Mac};
use identity_entity::{browser_csrf, buyer_login_throttle, user_credentials};

type HmacSha256 = Hmac<Sha256>;

pub(super) fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
/// JSON for a `<script type='application/json'>` block. HTML entities are not decoded inside
/// script elements, so escape markup-significant characters as JSON escapes instead.
fn json_for_script(value: &serde_json::Value) -> String {
    value
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}
pub(super) fn authorize_return(s: &str) -> bool {
    s.starts_with("/realms/")
        && s.contains("/protocol/openid-connect/auth?")
        && !s.starts_with("//")
        && !s.contains('\n')
        && !s.contains('\r')
        && s.len() < 4096
}
fn dashboard_return_realm(s: &str) -> Option<Uuid> {
    let value = s.strip_prefix("/dashboard?realm=")?;
    let realm = Uuid::parse_str(value).ok()?;
    (realm.to_string() == value).then_some(realm)
}
/// Where a completed browser login may continue: an authorization request or, exactly, a
/// realm's account or admin console.
pub(super) fn valid_return(s: &str) -> bool {
    s == "/workspaces"
        || authorize_return(s)
        || console::parse_path(s).is_some()
        || dashboard_return_realm(s).is_some()
        || device::valid_return(s)
        || ciba::valid_return(s)
        || federation_saml_idp::valid_return(s)
}
pub(super) fn secure_cookie() -> bool {
    env::var("ALLOW_INSECURE_BROWSER_COOKIES").ok().as_deref() != Some("true")
}
pub(super) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|piece| piece.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}
fn allowed_origin(origin: &str, configured: &str, additional: &str) -> bool {
    (!configured.is_empty() && origin == configured)
        || additional
            .split(',')
            .map(str::trim)
            .any(|allowed| !allowed.is_empty() && origin == allowed)
}
pub(super) fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(ORIGIN).and_then(|x| x.to_str().ok()) else {
        return false;
    };
    let configured = env::var("BROWSER_ORIGIN").unwrap_or_default();
    let additional = env::var("BROWSER_ORIGINS").unwrap_or_default();
    allowed_origin(origin, &configured, &additional)
}

/// The client address from the header the deployment names in `TRUSTED_CLIENT_IP_HEADER`, which
/// its trusted ingress overwrites. Arbitrary `X-Forwarded-For` values are never interpreted.
pub(super) fn trusted_client_ip(headers: &HeaderMap) -> Option<std::net::IpAddr> {
    env::var("TRUSTED_CLIENT_IP_HEADER")
        .ok()
        .and_then(|name| HeaderName::from_bytes(name.as_bytes()).ok())
        .and_then(|name| headers.get(name))
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<std::net::IpAddr>().ok())
}

pub(super) fn session_activity_details(headers: &HeaderMap, acr: &str) -> serde_json::Value {
    let mut details = serde_json::json!({"acr": acr});
    if let Some(user_agent) = headers
        .get(USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .chars()
                .filter(|character| !character.is_control())
                .take(512)
                .collect::<String>()
        })
        .filter(|value| !value.is_empty())
    {
        details["user_agent"] = serde_json::Value::String(user_agent);
    }

    if let Some(client_ip) = trusted_client_ip(headers).map(|address| address.to_string()) {
        details["client_ip"] = serde_json::Value::String(client_ip);
    }
    details
}

pub(super) async fn browser_identity(
    s: &AppState,
    headers: &HeaderMap,
) -> Result<(Uuid, Uuid, Vec<u8>, i64), ApiError> {
    let token = cookie_value(headers, "identity_session")
        .ok_or((StatusCode::UNAUTHORIZED, "browser login required".into()))?;
    if !session_refresh::valid_token(&token) {
        return Err((StatusCode::UNAUTHORIZED, "invalid browser session".into()));
    }
    // The cookie rotates; resolve it to the stable session key the rest of the server uses.
    let hash = session_refresh::binding_hash(s, &token, true)
        .await?
        .ok_or((StatusCode::UNAUTHORIZED, "session expired".into()))?;
    let row=db::raw("SELECT ss.id,ss.tenant_id,COALESCE(ss.user_id,ss.transient_subject) AS user_id,floor(extract(epoch FROM ss.created_at))::bigint AS auth_time FROM user_sessions ss LEFT JOIN users u ON u.id=ss.user_id AND u.tenant_id=ss.tenant_id WHERE ss.token_hash=$1 AND ss.expires_at>now() AND (ss.transient_subject IS NOT NULL OR COALESCE(u.enabled,false))")
 .bind(&hash).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or((StatusCode::UNAUTHORIZED,"session expired".into()))?;
    record_session_mdc(&row)?;
    Ok((
        row.col("tenant_id").map_err(db_error)?,
        row.col("user_id").map_err(db_error)?,
        hash,
        row.col("auth_time").map_err(db_error)?,
    ))
}
/// Put the resolved session's ids (never its token or hash) into the request's log context.
pub(super) fn record_session_mdc(row: &DbRow) -> Result<(), ApiError> {
    use crate::telemetry::{MdcKey, mdc_put};
    mdc_put(MdcKey::Session, row.col::<Uuid>("id").map_err(db_error)?);
    mdc_put(
        MdcKey::Tenant,
        row.col::<Uuid>("tenant_id").map_err(db_error)?,
    );
    mdc_put(MdcKey::User, row.col::<Uuid>("user_id").map_err(db_error)?);
    Ok(())
}
#[derive(Deserialize)]
pub(super) struct LoginQuery {
    return_to: String,
}
#[derive(Deserialize)]
pub(super) struct LoginPageQuery {
    return_to: Option<String>,
}

fn signup_realm() -> Option<Uuid> {
    env::var("SELF_SIGNUP_REALM").ok()?.parse().ok()
}

#[derive(Serialize)]
struct LoginConfig {
    tenant_id: Uuid,
    signup_enabled: bool,
    password_reset_allowed: bool,
    passwordless_email: bool,
    theme_layout: &'static str,
    branding: buyer::LoginBranding,
    branding_scope: String,
    /// Login-page text overrides from the realm's theme: `{locale: {english text: replacement}}`.
    messages: serde_json::Value,
}

#[derive(Deserialize)]
pub(super) struct ThemeContextQuery {
    return_to: Option<String>,
    realm_id: Option<Uuid>,
    key: Option<String>,
}

#[derive(Serialize)]
struct ThemeContext {
    resolved: bool,
    realm_id: Option<Uuid>,
    theme_layout: &'static str,
    branding: Option<buyer::LoginBranding>,
    branding_scope: Option<String>,
    messages: serde_json::Value,
}

async fn resolve_theme_target(
    s: &AppState,
    headers: &HeaderMap,
    q: &ThemeContextQuery,
) -> Result<Option<(Uuid, Uuid, String)>, ApiError> {
    if let Some(rt) = q.return_to.as_deref().filter(|r| valid_return(r))
        && let Ok(realm) = flows::realm_of(rt)
        && let Some(tenant) = realms::Entity::find()
            .filter(realms::COLUMN.id.eq(realm))
            .filter(realms::COLUMN.enabled.eq(true))
            .one(&s.pool)
            .await
            .map_err(db_error)?
            .map(|r| r.tenant_id)
    {
        return Ok(Some((tenant, realm, rt.to_owned())));
    }
    if let Some(realm) = q.realm_id
        && let Some(tenant) = realms::Entity::find()
            .filter(realms::COLUMN.id.eq(realm))
            .filter(realms::COLUMN.enabled.eq(true))
            .one(&s.pool)
            .await
            .map_err(db_error)?
            .map(|r| r.tenant_id)
    {
        return Ok(Some((tenant, realm, String::new())));
    }
    if let Some(key) = q.key.as_deref().filter(|k| flows::valid_token(k))
        && let Some(row) = db::raw(
            "SELECT t.tenant_id,t.realm_id,t.return_to FROM action_tokens t
             JOIN realms r ON r.tenant_id=t.tenant_id AND r.id=t.realm_id AND r.enabled
             WHERE t.token_hash=$1 AND t.expires_at>now()",
        )
        .bind(Sha256::digest(key.as_bytes()).to_vec())
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
    {
        let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
        let realm: Uuid = row.col("realm_id").map_err(db_error)?;
        let rt: String = row.col("return_to").map_err(db_error)?;
        let safe_rt = if valid_return(&rt) { rt } else { String::new() };
        return Ok(Some((tenant, realm, safe_rt)));
    }
    if let Some(mfa_tok) = cookie_value(headers, "identity_mfa")
        .filter(|v| v.len() == 96 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        && let Some(row) = db::raw(
            "SELECT m.tenant_id,u.realm_id,m.return_to FROM mfa_pending m
             JOIN users u ON u.tenant_id=m.tenant_id AND u.id=m.user_id AND u.enabled
             JOIN realms r ON r.tenant_id=u.tenant_id AND r.id=u.realm_id AND r.enabled
             WHERE m.token_hash=$1 AND m.expires_at>now()",
        )
        .bind(Sha256::digest(mfa_tok.as_bytes()).to_vec())
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
    {
        let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
        let user_realm: Uuid = row.col("realm_id").map_err(db_error)?;
        let rt: Option<String> = row.col("return_to").map_err(db_error)?;
        if let Some(rt) = rt.filter(|r| valid_return(r))
            && let Ok(rt_realm) = flows::realm_of(&rt)
            && realms::Entity::find()
                .filter(realms::COLUMN.tenant_id.eq(tenant))
                .filter(realms::COLUMN.id.eq(rt_realm))
                .filter(realms::COLUMN.enabled.eq(true))
                .one(&s.pool)
                .await
                .map_err(db_error)?
                .is_some()
        {
            return Ok(Some((tenant, rt_realm, rt)));
        }
        return Ok(Some((tenant, user_realm, String::new())));
    }
    if let Some(pl_tok) =
        cookie_value(headers, "identity_passwordless").filter(|v| flows::valid_token(v))
        && let Some(row) = db::raw(
            "SELECT p.tenant_id,p.realm_id,p.return_to FROM passwordless_pending p
             JOIN realms r ON r.tenant_id=p.tenant_id AND r.id=p.realm_id AND r.enabled
             WHERE p.browser_hash=$1 AND p.expires_at>now()",
        )
        .bind(Sha256::digest(pl_tok.as_bytes()).to_vec())
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
    {
        let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
        let realm: Uuid = row.col("realm_id").map_err(db_error)?;
        let rt: String = row.col("return_to").map_err(db_error)?;
        let safe_rt = if valid_return(&rt) { rt } else { String::new() };
        return Ok(Some((tenant, realm, safe_rt)));
    }
    if let Ok((tenant, _, session_hash, _)) = browser_identity(s, headers).await
        && let Some(realm) = db::raw(
            "SELECT ss.realm_id FROM user_sessions ss
             JOIN realms r ON r.tenant_id=ss.tenant_id AND r.id=ss.realm_id AND r.enabled
             WHERE ss.token_hash=$1 AND ss.tenant_id=$2 AND ss.expires_at>now()",
        )
        .bind(&session_hash)
        .bind(tenant)
        .fetch_scalar_optional::<Uuid, _>(&s.pool)
        .await
        .map_err(db_error)?
    {
        return Ok(Some((tenant, realm, String::new())));
    }
    Ok(None)
}

pub(super) async fn theme_context(
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<ThemeContextQuery>,
) -> Result<Response, ApiError> {
    let context = match resolve_theme_target(&s, &headers, &q).await? {
        Some((tenant_id, realm, return_to)) => {
            let (branding, branding_scope, messages) =
                match buyer::resolve_login_branding(&s, tenant_id, realm, &return_to).await {
                    Ok(resolved) => resolved,
                    Err(_) => buyer::resolve_login_branding(&s, tenant_id, realm, "").await?,
                };
            let theme_layout = themes::layout_of(&s, tenant_id, realm).await?;
            ThemeContext {
                resolved: true,
                realm_id: Some(realm),
                theme_layout,
                branding: Some(branding),
                branding_scope: Some(branding_scope),
                messages,
            }
        }
        None => ThemeContext {
            resolved: false,
            realm_id: None,
            theme_layout: "keycloak.v2",
            branding: None,
            branding_scope: None,
            messages: serde_json::json!({}),
        },
    };
    Ok((
        [
            (CACHE_CONTROL, "no-store"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Json(context),
    )
        .into_response())
}

pub(super) async fn login_config(
    State(s): State<Shared>,
    Query(q): Query<LoginQuery>,
) -> Result<Response, ApiError> {
    if !valid_return(&q.return_to) {
        return Err(invalid("invalid return URL"));
    }
    let realm = flows::realm_of(&q.return_to)?;
    let tenant_id = realms::Entity::find()
        .filter(realms::COLUMN.id.eq(realm))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .map(|r| r.tenant_id)
        .ok_or(invalid("realm unavailable"))?;
    let policy = flows::policy(&s.pool, realm).await?;
    let (branding, branding_scope, messages) =
        buyer::resolve_login_branding(&s, tenant_id, realm, &q.return_to).await?;
    let theme_layout = themes::layout_of(&s, tenant_id, realm).await?;
    let config = LoginConfig {
        tenant_id,
        signup_enabled: signup_realm() == Some(realm),
        password_reset_allowed: policy.reset_password_allowed,
        passwordless_email: policy.passwordless_email
            && passwordless::eligible_return(&q.return_to),
        theme_layout,
        branding,
        branding_scope,
        messages,
    };
    Ok((
        [
            (CACHE_CONTROL, "no-store"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Json(config),
    )
        .into_response())
}

pub(super) async fn login_page(
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<LoginPageQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let q = LoginQuery {
        return_to: q
            .return_to
            .or_else(|| signup_realm().map(|realm| format!("/realms/{realm}/console/account")))
            .ok_or_else(|| invalid("open sign-in from your organization's account page"))?,
    };
    if !valid_return(&q.return_to) {
        return Err(invalid("invalid return URL"));
    }
    let realm = flows::realm_of(&q.return_to)?;
    let tenant = realms::Entity::find()
        .filter(realms::COLUMN.id.eq(realm))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or(invalid("realm unavailable"))?
        .tenant_id;
    let forgot = if flows::policy(&s.pool, realm).await?.reset_password_allowed {
        format!(
            "<p><a href='/browser/reset-password?return_to={}'>Forgot password?</a></p>",
            esc(&urlencoding::encode(&q.return_to))
        )
    } else {
        String::new()
    };
    let passkey_management = match browser_identity(&s, &headers).await {
        Ok((session_tenant, _, _, _)) if session_tenant == tenant => {
            "<a href='/browser/passkeys'>Manage passkeys</a>"
        }
        Ok(_) | Err((StatusCode::UNAUTHORIZED, _)) => "<p>Sign in to manage your passkeys.</p>",
        Err(error) => return Err(error),
    };
    let signup = if signup_realm() == Some(realm) {
        format!(
            "<p>New here? <a href='/browser/signup?return_to={}'>Create an account</a></p>",
            esc(&urlencoding::encode(&q.return_to))
        )
    } else {
        String::new()
    };
    let content = format!(
        r#"    <header><h1>Sign in</h1><p>Use your account credentials to continue.</p></header>
    <form action='/browser/login' method='post'>
      <input type='hidden' name='return_to' value='{return_to}'>
      <div class='field'><label for='login-username'>Username</label><input id='login-username' name='username' required maxlength='200' autocomplete='username' autocapitalize='none' spellcheck='false'></div>
      <div class='field'><label for='login-password'>Password</label><input id='login-password' type='password' name='password' required autocomplete='current-password'></div>
      {forgot}
      <button class='primary' type='submit'>Sign in</button>
    </form>
    <section class='passkey' aria-labelledby='passkey-title'>
      <h2 id='passkey-title'>Sign in with a passkey</h2>
      <div class='field'><label for='pk-user'>Username for passkey</label><input id='pk-user' autocomplete='username webauthn' maxlength='200' autocapitalize='none' spellcheck='false'></div>
      <button class='secondary' id='pk-signin' type='button'>Use passkey</button>
      <p role='alert' id='pk-message'></p>
    </section>
    <footer>{signup}{passkey_management}</footer>
"#,
        return_to = esc(&q.return_to),
    );
    let scripts = format!(
        r#"<script type='module' src='/browser/passkey.js'></script><script type='application/json' id='passkey-config'>{config}</script>"#,
        config = json_for_script(&serde_json::json!({"tenantId": tenant, "returnTo": q.return_to}))
    );
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        access_page("Sign in", &content, &scripts),
    ))
}

pub(super) fn access_page(title: &str, content: &str, scripts: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='referrer' content='same-origin'><meta name='viewport' content='width=device-width,initial-scale=1'><title>{title} · Identity</title><link rel='stylesheet' href='/browser/login.css'></head><body>
<div class='login-layout'>
<aside class='brand-panel' aria-label='Identity'>
  <div class='wordmark'><svg aria-hidden='true' width='32' height='32' viewBox='0 0 32 32' fill='none'><rect x='1' y='1' width='30' height='30' rx='8' stroke='currentColor'/><path d='M16 7l8 5v8l-8 5-8-5v-8l8-5zm0 0v18M8 12l8 5 8-5' stroke='currentColor' stroke-linejoin='round'/></svg>Identity</div>
  <div class='brand-copy'><span>ACCOUNT ACCESS</span><p>One account.<br>Simple access.</p></div>
  <div class='brand-grid' aria-hidden='true'></div>
</aside>
<main class='login-main'>
  <div class='login-content'>
    {content}
  </div>
</main>
</div>
{scripts}
</body></html>"#,
        title = esc(title),
    ))
}
async fn signup_tenant(s: &AppState, return_to: &str) -> Result<Uuid, ApiError> {
    let realm = flows::realm_of(return_to)?;
    if signup_realm() != Some(realm) {
        return Err((StatusCode::NOT_FOUND, "Sign-up is unavailable".into()));
    }
    realms::Entity::find()
        .filter(realms::COLUMN.id.eq(realm))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .map(|r| r.tenant_id)
        .ok_or((StatusCode::NOT_FOUND, "Sign-up is unavailable".into()))
}

pub(super) async fn signup_page(
    State(s): State<Shared>,
    Query(q): Query<LoginQuery>,
) -> Result<Html<String>, ApiError> {
    let tenant = signup_tenant(&s, &q.return_to).await?;
    let minimum = security_policy::load(&s.pool, tenant)
        .await?
        .password_min_bytes;
    Ok(access_page(
        "Create an account",
        &format!(
            "<header><h1>Create an account</h1><p>Choose a username and a password with at least {minimum} bytes.</p></header>
            <form method='post' action='/browser/signup'>
              <input type='hidden' name='return_to' value='{}'>
              <div class='field'><label for='signup-name'>Username</label><input id='signup-name' name='username' required maxlength='200' autocomplete='username' autocapitalize='none' spellcheck='false'></div>
              <div class='field'><label for='signup-password'>Password</label><input id='signup-password' name='password' type='password' required minlength='{minimum}' maxlength='1024' autocomplete='new-password'></div>
              <div class='field'><label for='signup-confirm'>Confirm password</label><input id='signup-confirm' name='password_confirm' type='password' required minlength='{minimum}' maxlength='1024' autocomplete='new-password'></div>
              <button class='primary' type='submit'>Create account</button>
            </form><footer><a href='/browser/login?return_to={}'>Back to sign in</a></footer>",
            esc(&q.return_to), esc(&urlencoding::encode(&q.return_to)),
        ),
        "",
    ))
}

#[derive(Deserialize)]
pub(super) struct SignupForm {
    return_to: String,
    username: String,
    password: String,
    password_confirm: String,
}

pub(super) async fn signup_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<SignupForm>,
) -> Result<Redirect, ApiError> {
    if !origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid origin".into()));
    }
    let tenant = signup_tenant(&s, &q.return_to).await?;
    let username = q.username.trim();
    if username.is_empty() || username.len() > 200 || username.chars().any(char::is_control) {
        return Err(invalid("invalid username"));
    }
    if q.password != q.password_confirm {
        return Err(invalid("passwords do not match"));
    }
    security_policy::check_password(
        &s.pool,
        tenant,
        None,
        security_policy::PasswordSource::SignUp,
        &q.password,
    )
    .await?;
    let realm = flows::realm_of(&q.return_to)?;
    if hooks::decide(
        &s,
        tenant,
        realm,
        hooks::Trigger::PreRegistration,
        None,
        serde_json::json!({ "user": { "username": username } }),
    )
    .await?
    .is_none()
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Sign-up is not available for this account.".into(),
        ));
    }
    let hash = flows::hash_password(&q.password)?;
    let user = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    users::Entity::insert(users::ActiveModel {
        id: Set(user),
        tenant_id: Set(tenant),
        realm_id: Set(realm),
        username: Set(username.to_owned()),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    user_credentials::Entity::insert(user_credentials::ActiveModel {
        tenant_id: Set(tenant),
        user_id: Set(user),
        password_hash: Set(hash),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    audit_user(
        &tx,
        tenant,
        user,
        "user.self_registered",
        user,
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    hooks::notify(
        s.clone(),
        tenant,
        Some(realm),
        hooks::Trigger::PostRegistration,
        user,
        serde_json::json!({ "user": { "id": user, "username": username } }),
    );
    Ok(Redirect::to(&format!(
        "/browser/login?return_to={}",
        urlencoding::encode(&q.return_to)
    )))
}

pub(super) async fn login_stylesheet() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("login.css"),
    )
}

#[derive(Deserialize)]
pub(super) struct BrowserLogin {
    username: String,
    password: String,
    return_to: String,
}

#[derive(Deserialize)]
pub(super) struct BuyerBrowserLogin {
    email: String,
    password: String,
}

fn buyer_email_fingerprint(s: &AppState, email: &str) -> Result<Vec<u8>, ApiError> {
    let mut mac = HmacSha256::new_from_slice(&s.admin_token_hash).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "login unavailable".into(),
        )
    })?;
    mac.update(b"identity-buyer-login-v1\0");
    mac.update(email.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

async fn buyer_login_blocked(s: &AppState, fingerprint: &[u8]) -> Result<bool, ApiError> {
    db::raw("DELETE FROM buyer_login_throttle WHERE updated_at<now()-interval '24 hours'")
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    db::raw("SELECT EXISTS(SELECT 1 FROM buyer_login_throttle WHERE email_fingerprint=$1 AND blocked_until>now())")
        .bind(fingerprint)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)
}

async fn buyer_login_failed(s: &AppState, fingerprint: &[u8]) -> Result<(), ApiError> {
    db::raw("INSERT INTO buyer_login_throttle(email_fingerprint,failures) VALUES($1,1) ON CONFLICT(email_fingerprint) DO UPDATE SET failures=CASE WHEN buyer_login_throttle.window_started_at<now()-interval '15 minutes' OR (buyer_login_throttle.blocked_until IS NOT NULL AND buyer_login_throttle.blocked_until<=now()) THEN 1 ELSE buyer_login_throttle.failures+1 END,window_started_at=CASE WHEN buyer_login_throttle.window_started_at<now()-interval '15 minutes' OR (buyer_login_throttle.blocked_until IS NOT NULL AND buyer_login_throttle.blocked_until<=now()) THEN now() ELSE buyer_login_throttle.window_started_at END,blocked_until=CASE WHEN buyer_login_throttle.window_started_at<now()-interval '15 minutes' OR (buyer_login_throttle.blocked_until IS NOT NULL AND buyer_login_throttle.blocked_until<=now()) THEN NULL WHEN buyer_login_throttle.failures+1>=8 THEN now()+interval '15 minutes' ELSE buyer_login_throttle.blocked_until END,updated_at=now()")
        .bind(fingerprint)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(())
}

async fn buyer_login_succeeded(s: &AppState, fingerprint: &[u8]) -> Result<(), ApiError> {
    buyer_login_throttle::Entity::delete_many()
        .filter(
            buyer_login_throttle::COLUMN
                .email_fingerprint
                .eq(fingerprint.to_vec()),
        )
        .exec(&s.pool)
        .await
        .map_err(db_error)?;
    Ok(())
}

pub(super) async fn buyer_login_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<BuyerBrowserLogin>,
) -> Result<impl IntoResponse, ApiError> {
    let invalid_credentials = || (StatusCode::UNAUTHORIZED, "invalid credentials".into());
    if !origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let email = q.email.trim().to_ascii_lowercase();
    if email.is_empty()
        || email.len() > 254
        || !flows::valid_email(&email)
        || q.password.is_empty()
        || q.password.len() > 1024
    {
        return Err(invalid_credentials());
    }
    let fingerprint = buyer_email_fingerprint(&s, &email)?;
    if buyer_login_blocked(&s, &fingerprint).await? {
        return Err(invalid_credentials());
    }

    // A single verified email must identify exactly one active buyer account. If a
    // customer reused the same email across tenants, fail closed rather than selecting
    // a tenant or revealing which accounts exist. Workspaces within the authenticated
    // tenant are listed only after the session is established.
    let candidates = db::raw("SELECT u.tenant_id,u.id AS user_id,u.username,u.auth_version,c.password_hash,r.id AS realm_id FROM users u JOIN user_credentials c ON c.tenant_id=u.tenant_id AND c.user_id=u.id JOIN realms r ON r.tenant_id=u.tenant_id AND r.id=u.realm_id AND r.enabled WHERE lower(u.email)=lower($1) AND u.email_verified AND u.enabled AND EXISTS (SELECT 1 FROM user_grant_organizations(u.tenant_id,u.id) g JOIN LATERAL effective_permissions(u.tenant_id,u.id,g.organization_id) p ON true WHERE p.permission='admin:subscription:read') LIMIT 2")
        .bind(&email)
        .fetch_all(&s.pool)
        .await
        .map_err(db_error)?;
    if candidates.len() != 1 {
        // Burn comparable password-hash work for missing and ambiguous addresses.
        let _ = flows::hash_password("identity-buyer-login-dummy")?;
        buyer_login_failed(&s, &fingerprint).await?;
        return Err(invalid_credentials());
    }

    let candidate = &candidates[0];
    let tenant: Uuid = candidate.col("tenant_id").map_err(db_error)?;
    let realm_id: Uuid = candidate.col("realm_id").map_err(db_error)?;
    let user: Uuid = candidate.col("user_id").map_err(db_error)?;
    let username: String = candidate.col("username").map_err(db_error)?;
    let auth_version: i64 = candidate.col("auth_version").map_err(db_error)?;
    match login_security::check_throttle(&s, tenant, &username).await {
        Ok(()) => {}
        Err((StatusCode::TOO_MANY_REQUESTS, _)) => {
            buyer_login_failed(&s, &fingerprint).await?;
            return Err(invalid_credentials());
        }
        Err(error) => return Err(error),
    }
    let hash: String = candidate.col("password_hash").map_err(db_error)?;
    let parsed = PasswordHash::new(&hash).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid stored credential".into(),
        )
    })?;
    if Argon2::default()
        .verify_password(q.password.as_bytes(), &parsed)
        .is_err()
    {
        login_security::failed(&s, tenant, Some(realm_id), &username).await?;
        buyer_login_failed(&s, &fingerprint).await?;
        return Err(invalid_credentials());
    }
    login_security::successful(&s, tenant, &username).await?;
    buyer_login_succeeded(&s, &fingerprint).await?;

    let return_to = "/workspaces";
    if db::raw(mfa::has_totp_query())
        .bind(tenant)
        .bind(user)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .is_some()
    {
        let challenge = mfa::pending(&s, tenant, user, Some(return_to), auth_version).await?;
        let suffix = if secure_cookie() { "; Secure" } else { "" };
        let mut response = Redirect::to("/browser/mfa").into_response();
        response.headers_mut().insert(
            SET_COOKIE,
            HeaderValue::from_str(&format!("identity_mfa={challenge}; Path=/browser/mfa; HttpOnly; SameSite=Strict; Max-Age=300{suffix}"))
                .map_err(|_| invalid("bad cookie"))?,
        );
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(response);
    }

    let token = issue_browser_session(
        &s,
        tenant,
        user,
        &assurance::Assurance::password(),
        auth_version,
        &headers,
    )
    .await?;
    let suffix = if secure_cookie() { "; Secure" } else { "" };
    let mut response = Redirect::to(return_to).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{suffix}"
        ))
        .map_err(|_| invalid("bad cookie"))?,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) async fn login_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<BrowserLogin>,
) -> Result<impl IntoResponse, ApiError> {
    if !origin_ok(&headers) || !valid_return(&q.return_to) {
        return Err((
            StatusCode::FORBIDDEN,
            "invalid request origin or return URL".into(),
        ));
    }
    let realm = flows::realm_of(&q.return_to)?;
    let tenant = realms::Entity::find()
        .filter(realms::COLUMN.id.eq(realm))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::UNAUTHORIZED, "invalid credentials".into()))?
        .tenant_id;
    let identity = password_identity(&s, tenant, Some(realm), &q.username, &q.password)
        .await
        .inspect_err(|e| {
            if e.0 == StatusCode::UNAUTHORIZED {
                telemetry::record_auth("password", "failure", None);
            }
        })?;
    let user = identity.user;
    let enabled = db::raw(mfa::has_totp_query())
        .bind(tenant)
        .bind(user)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if enabled {
        let challenge =
            mfa::pending(&s, tenant, user, Some(&q.return_to), identity.auth_version).await?;
        telemetry::record_mfa("totp", "pending");
        let suffix = if secure_cookie() { "; Secure" } else { "" };
        let mut response = Redirect::to("/browser/mfa").into_response();
        response.headers_mut().insert(SET_COOKIE,HeaderValue::from_str(&format!("identity_mfa={challenge}; Path=/browser/mfa; HttpOnly; SameSite=Strict; Max-Age=300{suffix}")).map_err(|_|invalid("bad cookie"))?);
        return Ok(response);
    }
    let token = issue_browser_session(
        &s,
        tenant,
        user,
        &assurance::Assurance::password(),
        identity.auth_version,
        &headers,
    )
    .await?;
    telemetry::record_auth("password", "success", None);
    telemetry::record_session_event("created");
    let suffix = if secure_cookie() { "; Secure" } else { "" };
    let cookie = format!(
        "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{suffix}"
    );
    let mut response = Redirect::to(&q.return_to).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| invalid("bad cookie"))?,
    );
    Ok(response)
}
#[derive(Deserialize)]
pub(super) struct ConsentQuery {
    return_to: String,
}
pub(super) async fn consent_page(
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<ConsentQuery>,
) -> Result<Response, ApiError> {
    let (tenant, user, session_hash, _) = browser_identity(&s, &headers).await?;
    if !authorize_return(&q.return_to) {
        return Err(invalid("invalid return URL"));
    }
    let realm = q
        .return_to
        .split('/')
        .nth(2)
        .and_then(|x| Uuid::parse_str(x).ok())
        .ok_or(invalid("invalid realm"))?;
    let (client_id, requested) =
        oauth::consent_parameters(&s, realm, &q.return_to, &session_hash).await?;
    let client=db::raw("SELECT c.id FROM oauth_clients c JOIN realms r ON r.id=c.realm_id WHERE r.id=$1 AND r.tenant_id=$2 AND c.client_id=$3 AND c.enabled")
 .bind(realm).bind(tenant).bind(&client_id).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or(invalid("invalid client"))?;
    let pk: Uuid = client.col("id").map_err(db_error)?;
    let prepared = client_scopes::prepare_for_session(
        &s.pool,
        realm,
        pk,
        tenant,
        user,
        Some(&session_hash),
        &requested,
    )
    .await?;
    let scope = prepared.scope;
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    browser_csrf::Entity::insert(browser_csrf::ActiveModel {
        token_hash: Set(Sha256::digest(token.as_bytes()).to_vec()),
        session_hash: Set(session_hash.clone()),
        realm_id: Set(realm),
        client_pk: Set(pk),
        request_uri: Set(q.return_to.clone()),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    let page = screen::themed(
        &s,
        tenant,
        realm,
        &q.return_to,
        screen::Screen::new(format!("Authorize {client_id}"))
            .page_type("consent")
            .text(format!("Requested scope: {scope}"))
            .form(
                screen::Form::post("/browser/consent")
                    .hidden("csrf", token)
                    .decision("Approve", "approve")
                    .decision("Deny", "deny"),
            ),
    )
    .await?;
    Ok(screen::show(&headers, page))
}
#[derive(Deserialize)]
pub(super) struct ConsentPost {
    csrf: String,
    decision: String,
}
pub(super) async fn consent_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<ConsentPost>,
) -> Result<impl IntoResponse, ApiError> {
    if !origin_ok(&headers) || q.csrf.len() != 64 {
        return Err((StatusCode::FORBIDDEN, "invalid consent request".into()));
    }
    let (tenant, user, session_hash, _) = browser_identity(&s, &headers).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row=db::raw("DELETE FROM browser_csrf WHERE token_hash=$1 AND session_hash=$2 AND expires_at>now() RETURNING realm_id,client_pk,request_uri")
 .bind(Sha256::digest(q.csrf.as_bytes()).to_vec()).bind(&session_hash).fetch_optional(&tx).await.map_err(db_error)?.ok_or((StatusCode::FORBIDDEN,"consent expired".into()))?;
    let uri: String = row.col("request_uri").map_err(db_error)?;
    let realm: Uuid = row.col("realm_id").map_err(db_error)?;
    let (_, requested) = oauth::consent_parameters(&s, realm, &uri, &session_hash).await?;
    let client_pk: Uuid = row.col("client_pk").map_err(db_error)?;
    let prepared = client_scopes::prepare_for_session(
        &s.pool,
        realm,
        client_pk,
        tenant,
        user,
        Some(&session_hash),
        &requested,
    )
    .await?;
    let is_transient = crate::transient::session_claims(&s.pool, &session_hash)
        .await?
        .is_some();
    if q.decision == "approve" {
        for scope in prepared.scope.split_ascii_whitespace() {
            if is_transient {
                db::raw("INSERT INTO transient_session_consents(session_hash,realm_id,client_pk,scope) VALUES($1,$2,$3,$4) ON CONFLICT (session_hash,client_pk,scope) DO UPDATE SET granted_at=now()")
                    .bind(&session_hash).bind(realm).bind(client_pk).bind(scope).execute(&tx).await.map_err(db_error)?;
            } else {
                db::raw("INSERT INTO oauth_consents(realm_id,client_pk,tenant_id,user_id,scope) VALUES($1,$2,$3,$4,$5) ON CONFLICT (realm_id,client_pk,tenant_id,user_id,scope) DO UPDATE SET granted_at=now()")
                    .bind(realm).bind(client_pk).bind(tenant).bind(user).bind(scope).execute(&tx).await.map_err(db_error)?;
            }
        }
        let details = serde_json::json!({ "realm_id": realm, "scope": prepared.scope, "transient": is_transient });
        if is_transient {
            audit_events::Entity::insert(audit_events::ActiveModel {
                tenant_id: Set(tenant),
                actor_kind: Set("system".to_owned()),
                action: Set("oauth.consent_granted".to_owned()),
                resource_id: Set(Some(client_pk)),
                details: Set(details),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;
        } else {
            audit_user(
                &tx,
                tenant,
                user,
                "oauth.consent_granted",
                client_pk,
                details,
            )
            .await?;
        }
    } else if q.decision != "deny" {
        return Err(invalid("invalid consent decision"));
    } else {
        oauth::deny_pushed_request(&tx, &uri, &session_hash).await?;
        let details = serde_json::json!({ "realm_id": realm, "scope": prepared.scope, "transient": is_transient });
        if is_transient {
            audit_events::Entity::insert(audit_events::ActiveModel {
                tenant_id: Set(tenant),
                actor_kind: Set("system".to_owned()),
                action: Set("oauth.consent_denied".to_owned()),
                resource_id: Set(Some(client_pk)),
                details: Set(details),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;
        } else {
            audit_user(
                &tx,
                tenant,
                user,
                "oauth.consent_denied",
                client_pk,
                details,
            )
            .await?;
        }
    }
    tx.commit().await.map_err(db_error)?;
    if q.decision == "deny" {
        return Ok(Redirect::to("/browser/denied"));
    }
    Ok(Redirect::to(&uri))
}
pub(super) async fn denied() -> Html<&'static str> {
    Html(
        "<!doctype html><html><body><h1>Access denied</h1><p>You declined this application's permission request.</p></body></html>",
    )
}
/// Registration UI is accessible only to an authenticated browser session.
pub(super) async fn passkey_manage(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Html<&'static str>, ApiError> {
    let (_, _, session_hash, _) = browser_identity(&s, &headers).await?;
    crate::transient::reject_transient(&s.pool, &session_hash).await?;
    Ok(Html(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Manage passkeys</title></head><body><h1>Add a passkey</h1><button id='pk-enroll' type='button'>Create passkey</button><p role='alert' id='pk-message'></p><script type='module' src='/browser/passkey.js'></script></body></html>",
    ))
}
/// Static same-origin script. Must not accept third-party script URLs.
pub(super) async fn passkey_script() -> impl IntoResponse {
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/javascript; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "no-store"),
            (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!("passkey-browser.js"),
    )
}

/// Step-up binds a fresh TOTP challenge to the server-side user and the original
/// validated relative OAuth URI. An old password-only session is not upgraded.
pub(super) async fn step_up(
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Result<impl IntoResponse, ApiError> {
    use axum::http::header::SET_COOKIE;
    if !valid_return(&q.return_to) {
        return Err(invalid("invalid return URL"));
    }
    let (tenant, user, session_hash, _) = browser_identity(&s, &headers).await?;
    let realm = q
        .return_to
        .split('/')
        .nth(2)
        .and_then(|x| Uuid::parse_str(x).ok())
        .ok_or(invalid("invalid realm"))?;
    let belongs = realms::Entity::find()
        .filter(realms::COLUMN.id.eq(realm))
        .filter(realms::COLUMN.tenant_id.eq(tenant))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if !belongs {
        return Err((StatusCode::FORBIDDEN, "realm mismatch".into()));
    }
    let active = db::raw(mfa::has_totp_query())
        .bind(tenant)
        .bind(user)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if !active {
        return Err((
            StatusCode::FORBIDDEN,
            "higher assurance requires enrolled TOTP; enrollment must happen outside OAuth".into(),
        ));
    }
    let (amr, auth_version): (serde_json::Value, i64) = db::raw(
        "SELECT ss.amr,u.auth_version FROM user_sessions ss JOIN users u ON u.tenant_id=ss.tenant_id AND u.id=ss.user_id AND u.enabled WHERE ss.token_hash=$1 AND ss.expires_at>now()",
    )
    .bind(&session_hash)
    .fetch_tuple_one(&s.pool)
    .await
    .map_err(db_error)?;
    let methods: Vec<String> =
        serde_json::from_value(amr).map_err(|_| invalid("invalid authentication context"))?;
    let factor = if methods.iter().any(|v| v == "pwd") {
        "pwd"
    } else if methods.iter().any(|v| v == "kerberos") {
        "kerberos"
    } else {
        return Err((
            StatusCode::FORBIDDEN,
            "Password or Kerberos authentication is required before TOTP step-up.".into(),
        ));
    };
    let challenge = mfa::pending_factor(
        &s,
        tenant,
        user,
        Some(&q.return_to),
        factor,
        auth_version,
        Some(&session_hash),
    )
    .await?;
    let secure = if secure_cookie() { "; Secure" } else { "" };
    let mut response = Redirect::to("/browser/mfa").into_response();
    response.headers_mut().insert(SET_COOKIE,format!("identity_mfa={challenge}; Path=/browser/mfa; HttpOnly; SameSite=Strict; Max-Age=300{secure}").parse().map_err(|_|invalid("cookie"))?);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_return_urls() {
        assert!(valid_return("/workspaces"));
        assert!(!valid_return("/workspaces?tenant=foreign"));
        assert!(valid_return(
            "/realms/00000000-0000-0000-0000-000000000000/protocol/openid-connect/auth?client_id=a"
        ));
        assert!(!valid_return("//evil.com"));
        assert!(!valid_return("https://evil.com"));
        assert!(valid_return(&format!("/dashboard?realm={}", Uuid::nil())));
        assert!(!valid_return(&format!(
            "/dashboard?realm={}&next=//evil.test",
            Uuid::nil()
        )));
        assert!(!valid_return(&format!(
            "/dashboard?realm={}",
            Uuid::nil().simple()
        )));
        let console = "/realms/00000000-0000-0000-0000-000000000000/console/admin";
        assert!(valid_return(console) && !authorize_return(console));
        assert!(!valid_return(&format!("{console}?next=//evil.com")));
        assert!(!valid_return(
            "/realms/00000000-0000-0000-0000-000000000000/console/other"
        ));
    }

    #[test]
    fn browser_origin_allowlist_is_exact() {
        let configured = "http://localhost:3000";
        let additional = " https://identity.example, http://127.0.0.1:3000 ";
        assert!(allowed_origin(configured, configured, additional));
        assert!(allowed_origin(
            "http://127.0.0.1:3000",
            configured,
            additional
        ));
        assert!(allowed_origin(
            "https://identity.example",
            configured,
            additional
        ));
        assert!(!allowed_origin(
            "http://127.0.0.1:3001",
            configured,
            additional
        ));
        assert!(!allowed_origin(
            "http://evil.example",
            configured,
            additional
        ));
        assert!(!allowed_origin("", configured, additional));
    }

    #[test]
    fn script_json_round_trips_without_markup() {
        let value = serde_json::json!({"returnTo": "/realms/x/protocol/openid-connect/auth?a=1&b=</script><script>"});
        let encoded = json_for_script(&value);
        assert!(!encoded.contains('<') && !encoded.contains('>') && !encoded.contains('&'));
        let decoded: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, value);
    }
}
