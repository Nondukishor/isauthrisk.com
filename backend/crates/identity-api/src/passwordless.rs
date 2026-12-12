//! Passwordless email sign-in for OAuth authorization requests (GAP-PASSWORDLESS).
//!
//! A realm opts in with `passwordless_email` in its authentication policy. The browser asks for a
//! sign-in at `/browser/passwordless` with the authorization request as `return_to`; that request
//! must carry a client of the realm and a PKCE S256 challenge, and the pending sign-in is bound
//! to it: completing it continues exactly that request. The server sets an HttpOnly cookie that
//! binds the pending sign-in to this browser, and mails a 6-digit code and a link that both
//! redeem it once, within 5 minutes, only in that browser. The response is the same whether or
//! not an account matched (no mail is sent when none does). Sends are limited per tenant-scoped
//! email fingerprint and, when a trusted client-IP header is configured, per client IP.
//! The session's `amr` is `["otp"]` (`["otp","mfa"]` after an authenticator challenge).
use crate::db::RowExt;
use crate::*;
use axum::{
    extract::{Form, Query, State},
    http::{
        HeaderValue,
        header::{CACHE_CONTROL, SET_COOKIE},
    },
    response::{IntoResponse, Redirect, Response},
};
use hmac::{Hmac, Mac};
use rand::Rng;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const COOKIE: &str = "identity_passwordless";
const LIFETIME_SECONDS: f64 = 300.0;
const MAX_ATTEMPTS: i16 = 5;
const EMAIL_SENDS_PER_WINDOW: i32 = 3;
const IP_SENDS_PER_WINDOW: i32 = 10;
const WINDOW_MINUTES: i32 = 15;

/// The client and PKCE challenge of an authorization request this flow may complete.
struct Request {
    realm: Uuid,
    client_id: String,
    code_challenge: String,
}

fn request_of(return_to: &str) -> Option<Request> {
    if !browser::authorize_return(return_to) {
        return None;
    }
    let realm = flows::realm_of(return_to).ok()?;
    let (_, query) = return_to.split_once('?')?;
    let params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
    let client_id = params
        .get("client_id")
        .filter(|v| !v.is_empty() && v.len() <= 255)?;
    let challenge = params
        .get("code_challenge")
        .filter(|v| (43..=128).contains(&v.len()))?;
    if params.get("code_challenge_method").map(String::as_str) != Some("S256")
        || params.get("response_type").map(String::as_str) != Some("code")
    {
        return None;
    }
    Some(Request {
        realm,
        client_id: client_id.clone(),
        code_challenge: challenge.clone(),
    })
}

/// Whether a login page for `return_to` may offer passwordless sign-in.
pub(crate) fn eligible_return(return_to: &str) -> bool {
    request_of(return_to).is_some()
}

fn unavailable() -> ApiError {
    (
        StatusCode::NOT_FOUND,
        "Email sign-in is unavailable for this application.".into(),
    )
}

/// The tenant of an enabled realm that allows passwordless sign-in for an enabled client.
async fn tenant_for(s: &AppState, request: &Request) -> Result<Uuid, ApiError> {
    if !flows::policy(&s.pool, request.realm)
        .await?
        .passwordless_email
    {
        return Err(unavailable());
    }
    crate::db::raw("SELECT r.tenant_id FROM realms r JOIN oauth_clients c ON c.realm_id=r.id AND c.client_id=$2 AND c.enabled WHERE r.id=$1 AND r.enabled")
        .bind(request.realm)
        .bind(&request.client_id)
        .fetch_scalar_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(unavailable)
}

fn random_hex(bytes: usize) -> String {
    let mut value = vec![0u8; bytes];
    rand::rngs::OsRng.fill(&mut value[..]);
    hex::encode(value)
}

fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}

/// Domain-separated and bound to the pending sign-in, so a code is meaningless elsewhere.
fn code_hash(id: Uuid, code: &str) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(b"identity-passwordless-code-v1\0");
    hash.update(id.as_bytes());
    hash.update(code.as_bytes());
    hash.finalize().to_vec()
}

fn throttle_key(s: &AppState, label: &[u8], value: &[u8]) -> Result<Vec<u8>, ApiError> {
    let mut mac = HmacSha256::new_from_slice(&s.admin_token_hash).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "sign-in unavailable".into(),
        )
    })?;
    mac.update(b"identity-passwordless-throttle-v1\0");
    mac.update(label);
    mac.update(b"\0");
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Counts a send against `key`; true when the window's limit is exceeded.
async fn over_limit(pool: &crate::db::DbPool, key: &[u8], limit: i32) -> Result<bool, ApiError> {
    let sends: i32 = crate::db::raw("INSERT INTO passwordless_throttle(key_hash,sends) VALUES($1,1) ON CONFLICT(key_hash) DO UPDATE SET sends=CASE WHEN passwordless_throttle.window_started_at<now()-make_interval(mins=>$2) THEN 1 ELSE passwordless_throttle.sends+1 END, window_started_at=CASE WHEN passwordless_throttle.window_started_at<now()-make_interval(mins=>$2) THEN now() ELSE passwordless_throttle.window_started_at END RETURNING sends")
        .bind(key)
        .bind(WINDOW_MINUTES)
        .fetch_scalar_one(pool)
        .await
        .map_err(db_error)?;
    let violated = sends > limit;
    if violated {
        telemetry::record_rate_limit("passwordless");
    }
    Ok(violated)
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn cookie(value: &str, max_age: i64) -> Result<HeaderValue, ApiError> {
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    // Lax: the emailed link is a top-level navigation from another site and must carry it.
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/browser/passwordless; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
    .map_err(|_| invalid("bad cookie"))
}

#[derive(Deserialize)]
pub(crate) struct StartQuery {
    return_to: String,
}

pub(crate) async fn start_page(
    State(s): State<Shared>,
    Query(q): Query<StartQuery>,
) -> Result<Response, ApiError> {
    let request = request_of(&q.return_to).ok_or_else(unavailable)?;
    tenant_for(&s, &request).await?;
    Ok(no_store(browser::access_page(
        "Sign in with email",
        &format!(
            "<header><h1>Sign in with email</h1><p>We will email you a sign-in code and link. Use them in this browser within 5 minutes.</p></header>
            <form method='post' action='/browser/passwordless'>
              <input type='hidden' name='return_to' value='{}'>
              <div class='field'><label for='passwordless-email'>Email address</label><input id='passwordless-email' name='email' type='email' required maxlength='254' autocomplete='email' autocapitalize='none' spellcheck='false'></div>
              <button class='primary' type='submit'>Email me a sign-in code</button>
            </form><footer><a href='/browser/login?return_to={}'>Sign in with a password instead</a></footer>",
            browser::esc(&q.return_to),
            browser::esc(&urlencoding::encode(&q.return_to)),
        ),
        "",
    ).into_response()))
}

#[derive(Deserialize)]
pub(crate) struct StartForm {
    return_to: String,
    email: String,
}

pub(crate) async fn start(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<StartForm>,
) -> Result<Response, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let request = request_of(&q.return_to).ok_or_else(unavailable)?;
    let tenant = tenant_for(&s, &request).await?;
    let email = q.email.trim().to_lowercase();
    if !flows::valid_email(&email) {
        return Err(invalid("enter a valid email address"));
    }
    crate::email::require_tenant_delivery(&s, tenant).await?;
    // Limits apply before the account lookup, so they reveal nothing about it.
    let email_key = throttle_key(&s, tenant.as_bytes(), email.as_bytes())?;
    let mut limited = over_limit(&s.pool, &email_key, EMAIL_SENDS_PER_WINDOW).await?;
    if let Some(ip) = browser::trusted_client_ip(&headers) {
        let ip_key = throttle_key(&s, b"ip", ip.to_string().as_bytes())?;
        limited |= over_limit(&s.pool, &ip_key, IP_SENDS_PER_WINDOW).await?;
    }
    if limited {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many sign-in emails were requested. Try again later.".into(),
        ));
    }
    // Directory-managed accounts authenticate against their directory only.
    let user: Option<Uuid> = crate::db::raw("SELECT u.id FROM users u WHERE u.tenant_id=$1 AND u.realm_id=$3 AND lower(u.email)=$2 AND u.email_verified AND u.enabled AND NOT EXISTS (SELECT 1 FROM ldap_identity_links l WHERE l.tenant_id=u.tenant_id AND l.user_id=u.id)")
        .bind(tenant)
        .bind(&email)
        .bind(request.realm)
        .fetch_scalar_optional(&s.pool)
        .await
        .map_err(db_error)?;
    let id = Uuid::new_v4();
    let browser_token = random_hex(32);
    let link_token = random_hex(32);
    let code = format!("{:06}", rand::rngs::OsRng.gen_range(0..1_000_000u32));
    let tx = s.pool.begin().await.map_err(db_error)?;
    if let Some(user) = user {
        // Only the newest request for an account can be redeemed.
        crate::db::raw("UPDATE passwordless_logins SET consumed_at=now() WHERE tenant_id=$1 AND user_id=$2 AND consumed_at IS NULL")
            .bind(tenant).bind(user).execute(&tx).await.map_err(db_error)?;
    }
    crate::db::raw("INSERT INTO passwordless_logins(id,browser_hash,link_hash,code_hash,tenant_id,realm_id,user_id,client_id,code_challenge,return_to,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()+make_interval(secs=>$11))")
        .bind(id).bind(digest(&browser_token)).bind(digest(&link_token)).bind(code_hash(id, &code))
        .bind(tenant).bind(request.realm).bind(user).bind(&request.client_id).bind(&request.code_challenge)
        .bind(&q.return_to).bind(LIFETIME_SECONDS)
        .execute(&tx).await.map_err(db_error)?;
    if let Some(user) = user {
        audit_user(
            &tx,
            tenant,
            user,
            "passwordless.requested",
            user,
            serde_json::json!({ "realm_id": request.realm, "client_id": request.client_id }),
        )
        .await?;
    }
    tx.commit().await.map_err(db_error)?;
    if user.is_some() {
        let base = federation_oidc::browser_base()?;
        recovery::deliver_sign_in(
            &s,
            tenant,
            &email,
            &code,
            &format!("{base}/browser/passwordless/link?token={link_token}"),
        )
        .await?;
    }
    let mut response = Redirect::to("/browser/passwordless/code").into_response();
    response
        .headers_mut()
        .insert(SET_COOKIE, cookie(&browser_token, LIFETIME_SECONDS as i64)?);
    Ok(no_store(response))
}

pub(crate) async fn code_page() -> Response {
    no_store(browser::access_page(
        "Check your email",
        "<header><h1>Check your email</h1><p>If an account uses that address, we sent it a 6-digit code and a sign-in link. They expire in 5 minutes and work only in this browser.</p></header>
        <form method='post' action='/browser/passwordless/code'>
          <div class='field'><label for='passwordless-code'>Sign-in code</label><input id='passwordless-code' name='code' inputmode='numeric' pattern='[0-9]{6}' maxlength='6' required autocomplete='one-time-code'></div>
          <button class='primary' type='submit'>Sign in</button>
        </form>",
        "",
    ).into_response())
}

fn invalid_code() -> ApiError {
    invalid("This code is invalid or has expired. Request a new one.")
}

struct Pending {
    id: Uuid,
    tenant: Uuid,
    user: Option<Uuid>,
    return_to: String,
    browser_hash: Vec<u8>,
    code_hash: Vec<u8>,
    attempts: i16,
}

fn pending(row: &crate::db::DbRow) -> Result<Pending, ApiError> {
    Ok(Pending {
        id: row.col("id").map_err(db_error)?,
        tenant: row.col("tenant_id").map_err(db_error)?,
        user: row.col("user_id").map_err(db_error)?,
        return_to: row.col("return_to").map_err(db_error)?,
        browser_hash: row.col("browser_hash").map_err(db_error)?,
        code_hash: row.col("code_hash").map_err(db_error)?,
        attempts: row.col("attempts").map_err(db_error)?,
    })
}

const PENDING_COLUMNS: &str = "id,tenant_id,user_id,return_to,browser_hash,code_hash,attempts";

fn browser_hash(headers: &HeaderMap) -> Option<Vec<u8>> {
    browser::cookie_value(headers, COOKIE)
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|v| digest(&v))
}

#[derive(Deserialize)]
pub(crate) struct CodeForm {
    code: String,
}

pub(crate) async fn verify_code(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(f): Form<CodeForm>,
) -> Result<Response, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let Some(browser) = browser_hash(&headers) else {
        return Err(invalid_code());
    };
    let code = f.code.trim();
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = crate::db::raw(&format!("SELECT {PENDING_COLUMNS} FROM passwordless_logins WHERE browser_hash=$1 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE"))
        .bind(&browser).fetch_optional(&tx).await.map_err(db_error)?
        .ok_or_else(invalid_code)?;
    let p = pending(&row)?;
    let valid = code.len() == 6
        && code.bytes().all(|b| b.is_ascii_digit())
        && bool::from(code_hash(p.id, code).ct_eq(&p.code_hash));
    if p.user.is_none() || !valid {
        // Every wrong guess counts; the fifth one spends the sign-in.
        crate::db::raw("UPDATE passwordless_logins SET attempts=attempts+1, consumed_at=CASE WHEN attempts+1>=$2 THEN now() END WHERE id=$1")
            .bind(p.id).bind(MAX_ATTEMPTS).execute(&tx).await.map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        return Err(invalid_code());
    }
    debug_assert!(p.attempts < MAX_ATTEMPTS);
    complete(&s, &headers, tx, p, "code").await
}

#[derive(Deserialize)]
pub(crate) struct LinkQuery {
    token: String,
}

fn valid_link_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Shows a confirmation button: mail scanners that fetch links do not spend the sign-in.
pub(crate) async fn link_page(Query(q): Query<LinkQuery>) -> Result<Response, ApiError> {
    if !valid_link_token(&q.token) {
        return Err(invalid_code());
    }
    Ok(no_store(browser::access_page(
        "Finish signing in",
        &format!(
            "<header><h1>Finish signing in</h1><p>Continue in the browser where you asked for this link.</p></header>
            <form method='post' action='/browser/passwordless/link'>
              <input type='hidden' name='token' value='{}'>
              <button class='primary' type='submit'>Sign in</button>
            </form>",
            browser::esc(&q.token)
        ),
        "",
    ).into_response()))
}

pub(crate) async fn verify_link(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<LinkQuery>,
) -> Result<Response, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    if !valid_link_token(&q.token) {
        return Err(invalid_code());
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = crate::db::raw(&format!("SELECT {PENDING_COLUMNS} FROM passwordless_logins WHERE link_hash=$1 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE"))
        .bind(digest(&q.token)).fetch_optional(&tx).await.map_err(db_error)?
        .ok_or_else(invalid_code)?;
    let p = pending(&row)?;
    // Another browser holding the link cannot use it, and does not spend it for the owner.
    let same_browser =
        browser_hash(&headers).is_some_and(|hash| bool::from(hash.ct_eq(&p.browser_hash)));
    if !same_browser || p.user.is_none() {
        return Err((
            StatusCode::FORBIDDEN,
            "Open this link in the browser where you asked to sign in.".into(),
        ));
    }
    complete(&s, &headers, tx, p, "link").await
}

/// Spends the pending sign-in and continues the bound authorization request.
async fn complete(
    s: &Shared,
    headers: &HeaderMap,
    tx: crate::db::DbTx,
    p: Pending,
    method: &str,
) -> Result<Response, ApiError> {
    let user = p.user.ok_or_else(invalid_code)?;
    crate::db::raw("UPDATE passwordless_logins SET consumed_at=now() WHERE id=$1")
        .bind(p.id)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let account = crate::db::raw("SELECT u.auth_version, EXISTS(SELECT 1 FROM user_totp t WHERE t.tenant_id=u.tenant_id AND t.user_id=u.id AND t.enabled) AS totp, EXISTS(SELECT 1 FROM user_email_mfa e WHERE e.tenant_id=u.tenant_id AND e.user_id=u.id) AS email_mfa FROM users u WHERE u.tenant_id=$1 AND u.id=$2 AND u.enabled AND u.email_verified")
        .bind(p.tenant).bind(user).fetch_optional(&tx).await.map_err(db_error)?;
    audit_user(
        &tx,
        p.tenant,
        user,
        "passwordless.verified",
        user,
        serde_json::json!({ "method": method }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    let account = account.ok_or_else(invalid_code)?;
    let auth_version: i64 = account.col("auth_version").map_err(db_error)?;
    let clear = cookie("", 0)?;
    if account.col::<bool>("totp").map_err(db_error)? {
        let challenge = mfa::pending_factor(
            s,
            p.tenant,
            user,
            Some(&p.return_to),
            "email",
            auth_version,
            None,
        )
        .await?;
        let secure = if browser::secure_cookie() {
            "; Secure"
        } else {
            ""
        };
        let mut response = Redirect::to("/browser/mfa").into_response();
        response.headers_mut().append(SET_COOKIE, HeaderValue::from_str(&format!("identity_mfa={challenge}; Path=/browser/mfa; HttpOnly; SameSite=Strict; Max-Age=300{secure}")).map_err(|_| invalid("bad cookie"))?);
        response.headers_mut().append(SET_COOKIE, clear);
        return Ok(no_store(response));
    }
    if account.col::<bool>("email_mfa").map_err(db_error)? {
        // An emailed code would be the same factor twice.
        return Err((
            StatusCode::FORBIDDEN,
            "This account requires a second factor that email sign-in cannot provide. Sign in with your password.".into(),
        ));
    }
    let token = issue_browser_session(
        s,
        p.tenant,
        user,
        &assurance::Assurance::email(),
        auth_version,
        headers,
    )
    .await?;
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let mut response = Redirect::to(&p.return_to).into_response();
    response.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{secure}"
        ))
        .map_err(|_| invalid("bad cookie"))?,
    );
    response.headers_mut().append(SET_COOKIE, clear);
    Ok(no_store(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn auth(query: &str) -> String {
        format!("/realms/00000000-0000-0000-0000-000000000001/protocol/openid-connect/auth?{query}")
    }

    #[test]
    fn only_pkce_authorization_requests_are_eligible() {
        let ok = auth(&format!(
            "client_id=app&response_type=code&code_challenge={CHALLENGE}&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fapp.example%2Fcb"
        ));
        let request = request_of(&ok).unwrap();
        assert_eq!(request.client_id, "app");
        assert_eq!(request.code_challenge, CHALLENGE);
        for bad in [
            auth(&format!(
                "client_id=app&response_type=code&code_challenge={CHALLENGE}"
            )),
            auth(&format!(
                "client_id=app&response_type=code&code_challenge={CHALLENGE}&code_challenge_method=plain"
            )),
            auth(&format!(
                "client_id=app&response_type=token&code_challenge={CHALLENGE}&code_challenge_method=S256"
            )),
            auth(&format!(
                "response_type=code&code_challenge={CHALLENGE}&code_challenge_method=S256"
            )),
            auth(
                "client_id=app&response_type=code&code_challenge=short&code_challenge_method=S256",
            ),
            "/workspaces".into(),
            "/realms/00000000-0000-0000-0000-000000000001/console/account".into(),
            "//evil.example/realms/x/protocol/openid-connect/auth?client_id=a".into(),
        ] {
            assert!(request_of(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn codes_are_bound_to_their_sign_in() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert_eq!(code_hash(a, "123456"), code_hash(a, "123456"));
        assert_ne!(code_hash(a, "123456"), code_hash(b, "123456"));
        assert_ne!(code_hash(a, "123456"), code_hash(a, "123457"));
        assert_ne!(code_hash(a, "123456"), digest("123456"));
    }

    #[test]
    fn link_tokens_are_strict_hex() {
        assert!(valid_link_token(&"a".repeat(64)));
        assert!(!valid_link_token(&"a".repeat(63)));
        assert!(!valid_link_token(&format!("{}g", "a".repeat(63))));
        assert_eq!(random_hex(32).len(), 64);
    }
}
