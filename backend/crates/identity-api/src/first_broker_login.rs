//! First broker login: an external identity that passed every protocol check but has no link.
//! The user either proves ownership of an existing local account (password, plus TOTP when
//! enrolled) or, when the provider allows it, creates a new account. Nothing is ever linked by
//! matching email or username, and upstream email claims are stored unverified.
use crate::db::RowExt;
use crate::flows::{clean_name, random_token, valid_email, valid_token};
use crate::*;
use axum::{
    extract::Form,
    http::{HeaderValue, header::SET_COOKIE},
    response::{IntoResponse, Redirect, Response},
};
use serde_json::Value;

const COOKIE: &str = "identity_first_login";
const MAX_ATTEMPTS: i32 = 5;

pub(crate) struct Unlinked<'a> {
    pub realm: Uuid,
    pub provider: Uuid,
    pub tenant: Uuid,
    pub protocol: &'static str,
    pub issuer: &'a str,
    pub subject: &'a str,
    pub username: Option<&'a str>,
    pub email: Option<&'a str>,
    pub first_name: Option<&'a str>,
    pub last_name: Option<&'a str>,
    /// Protocol session data replayed into the broker session table after linking.
    pub session_data: Value,
    pub return_to: &'a str,
}
fn hint(v: Option<&str>, max: usize) -> Option<String> {
    v.map(str::trim)
        .filter(|v| !v.is_empty() && v.chars().count() <= max && !v.chars().any(char::is_control))
        .map(str::to_owned)
}
fn cookie(value: &str, max_age: u32) -> Result<HeaderValue, ApiError> {
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/browser/first-broker-login; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
    .map_err(|_| invalid("invalid cookie"))
}
/// Stores the verified external identity and returns the redirect into the first-login page.
pub(crate) async fn begin(
    s: &AppState,
    u: Unlinked<'_>,
) -> Result<(Redirect, HeaderValue), ApiError> {
    let token = random_token();
    crate::db::raw("INSERT INTO federation_first_logins(token_hash,realm_id,provider_id,tenant_id,protocol,issuer,external_sub,username_hint,email_hint,first_name_hint,last_name_hint,session_data,return_to) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)")
        .bind(Sha256::digest(token.as_bytes()).to_vec()).bind(u.realm).bind(u.provider).bind(u.tenant)
        .bind(u.protocol).bind(u.issuer).bind(u.subject)
        .bind(hint(u.username, 200)).bind(hint(u.email, 254).filter(|e| valid_email(e)))
        .bind(hint(u.first_name, 100)).bind(hint(u.last_name, 100))
        .bind(&u.session_data).bind(u.return_to)
        .execute(&s.pool).await.map_err(db_error)?;
    Ok((
        Redirect::to("/browser/first-broker-login"),
        cookie(&token, 600)?,
    ))
}

const PENDING: &str = "SELECT f.token_hash,f.realm_id,f.provider_id,f.tenant_id,f.protocol,f.issuer,f.external_sub,f.username_hint,f.email_hint,f.first_name_hint,f.last_name_hint,f.session_data,f.return_to,f.attempts,p.display_name,COALESCE(p.configuration->>'first_login_flow','link_only')='create_or_link' AS allow_create FROM federation_first_logins f JOIN external_identity_providers p ON p.id=f.provider_id AND p.realm_id=f.realm_id AND p.enabled WHERE f.token_hash=$1 AND f.expires_at>now()";

fn pending_token(headers: &HeaderMap) -> Result<Vec<u8>, ApiError> {
    browser::cookie_value(headers, COOKIE)
        .filter(|v| valid_token(v))
        .map(|v| Sha256::digest(v.as_bytes()).to_vec())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "no external sign-in in progress; start again".into(),
        ))
}
fn text(r: &crate::db::DbRow, name: &str) -> Result<String, ApiError> {
    Ok(r.col::<Option<String>>(name)
        .map_err(db_error)?
        .unwrap_or_default())
}
pub(crate) async fn page_get(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let r = crate::db::raw(PENDING)
        .bind(pending_token(&headers)?)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "external sign-in expired; start again".into(),
        ))?;
    let tenant: Uuid = r.col("tenant_id").map_err(db_error)?;
    let realm: Uuid = r.col("realm_id").map_err(db_error)?;
    let return_to: String = r.col("return_to").map_err(db_error)?;
    let display: String = r.col("display_name").map_err(db_error)?;
    let username = text(&r, "username_hint")?;
    let action = "/browser/first-broker-login";
    let mut page = screen::Screen::new("Finish signing in")
        .page_type("login")
        .text(format!("You signed in with {display}, but this identity is not connected to an account here yet."))
        .heading("I already have an account")
        .text("Sign in to that account to connect it. Accounts are never connected automatically.")
        .form(
            screen::Form::post(action)
                .hidden("op", "link")
                .field(screen::Field::new("username", "Username", "text").required().length(None, 200).value(username.clone()).autocomplete("username"))
                .field(screen::Field::new("password", "Password", "password").required().autocomplete("current-password"))
                .field(screen::Field::new("code", "Authenticator code (if you use one)", "text").numeric().length(None, 6).autocomplete("one-time-code"))
                .submit("Connect account"),
        );
    if r.col::<bool>("allow_create").map_err(db_error)? {
        page = page.heading("Create a new account").form(
            screen::Form::post(action)
                .hidden("op", "create")
                .field(
                    screen::Field::new("username", "Username", "text")
                        .required()
                        .length(None, 200)
                        .value(username),
                )
                .field(
                    screen::Field::new("email", "Email", "email")
                        .length(None, 254)
                        .value(text(&r, "email_hint")?),
                )
                .field(
                    screen::Field::new("first_name", "First name", "text")
                        .length(None, 100)
                        .value(text(&r, "first_name_hint")?),
                )
                .field(
                    screen::Field::new("last_name", "Last name", "text")
                        .length(None, 100)
                        .value(text(&r, "last_name_hint")?),
                )
                .submit("Create account"),
        );
    }
    let cancel = screen::Form::post(action).hidden("op", "cancel");
    let page = screen::themed(
        &s,
        tenant,
        realm,
        &return_to,
        page.form(cancel.secondary("Cancel")),
    )
    .await?;
    Ok(screen::show(&headers, page))
}

#[derive(Deserialize)]
pub(crate) struct Decision {
    op: String,
    username: Option<String>,
    password: Option<String>,
    code: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
}
async fn finish(tx: &crate::db::DbTx, hash: &[u8]) -> Result<(), ApiError> {
    crate::db::raw("DELETE FROM federation_first_logins WHERE token_hash=$1")
        .bind(hash)
        .execute(tx)
        .await
        .map_err(db_error)?;
    Ok(())
}
async fn failed(tx: crate::db::DbTx, hash: &[u8], error: ApiError) -> Result<Response, ApiError> {
    crate::db::raw("UPDATE federation_first_logins SET attempts=attempts+1 WHERE token_hash=$1")
        .bind(hash)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Err(error)
}
pub(crate) async fn page_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(d): Form<Decision>,
) -> Result<Response, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let hash = pending_token(&headers)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let r = crate::db::raw(&format!("{PENDING} FOR UPDATE OF f"))
        .bind(&hash)
        .fetch_optional(&tx)
        .await
        .map_err(db_error)?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "external sign-in expired; start again".into(),
        ))?;
    let realm: Uuid = r.col("realm_id").map_err(db_error)?;
    let provider: Uuid = r.col("provider_id").map_err(db_error)?;
    let tenant: Uuid = r.col("tenant_id").map_err(db_error)?;
    let return_to: String = r.col("return_to").map_err(db_error)?;
    let attempts: i32 = r.col("attempts").map_err(db_error)?;
    if attempts >= MAX_ATTEMPTS {
        finish(&tx, &hash).await?;
        tx.commit().await.map_err(db_error)?;
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts; start again".into(),
        ));
    }
    let (user, event, auth_version) = match d.op.as_str() {
        "cancel" => {
            finish(&tx, &hash).await?;
            tx.commit().await.map_err(db_error)?;
            let mut response = Redirect::to(&format!(
                "/browser/login?return_to={}",
                urlencoding::encode(&return_to)
            ))
            .into_response();
            response.headers_mut().insert(SET_COOKIE, cookie("", 0)?);
            return Ok(response);
        }
        "link" => {
            let identity = match password_identity(
                &s,
                tenant,
                Some(realm),
                d.username.as_deref().unwrap_or_default().trim(),
                d.password.as_deref().unwrap_or_default(),
            )
            .await
            {
                Ok(user) => user,
                Err(e) => return failed(tx, &hash, e).await,
            };
            let user = identity.user;
            let auth_version = identity.auth_version;
            let totp = crate::db::raw("SELECT seed_encrypted,last_counter FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND enabled FOR UPDATE")
                .bind(tenant).bind(user).fetch_optional(&tx).await.map_err(db_error)?;
            if let Some(t) = totp {
                let seed = mfa::unseal(&t.col::<Vec<u8>>("seed_encrypted").map_err(db_error)?)?;
                let Some(counter) = mfa::matching_counter(
                    &seed,
                    d.code.as_deref().unwrap_or_default(),
                    t.col("last_counter").map_err(db_error)?,
                ) else {
                    return failed(
                        tx,
                        &hash,
                        (
                            StatusCode::UNAUTHORIZED,
                            "invalid authenticator code".into(),
                        ),
                    )
                    .await;
                };
                crate::db::raw(
                    "UPDATE user_totp SET last_counter=$3 WHERE tenant_id=$1 AND user_id=$2",
                )
                .bind(tenant)
                .bind(user)
                .bind(counter)
                .execute(&tx)
                .await
                .map_err(db_error)?;
            }
            let taken = crate::db::raw("SELECT 1 FROM external_identity_links WHERE provider_id=$1 AND tenant_id=$2 AND user_id=$3")
                .bind(provider).bind(tenant).bind(user).fetch_optional(&tx).await.map_err(db_error)?;
            if taken.is_some() {
                return Err((
                    StatusCode::CONFLICT,
                    "this account is already connected to another identity from this provider"
                        .into(),
                ));
            }
            (user, "federation.first_login.linked", auth_version)
        }
        "create" => {
            if !r.col::<bool>("allow_create").map_err(db_error)? {
                return Err((
                    StatusCode::FORBIDDEN,
                    "this provider does not allow creating accounts".into(),
                ));
            }
            let username = d.username.as_deref().unwrap_or_default().trim();
            if username.is_empty()
                || username.chars().count() > 200
                || username
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(invalid("invalid username"));
            }
            let email = d.email.as_deref().map(str::trim).filter(|e| !e.is_empty());
            if email.is_some_and(|e| !valid_email(e)) {
                return Err(invalid("invalid email address"));
            }
            let user = Uuid::new_v4();
            crate::db::raw("INSERT INTO users(id,tenant_id,realm_id,username,email,first_name,last_name) VALUES($1,$2,$3,$4,$5,$6,$7)")
                .bind(user).bind(tenant).bind(realm).bind(username).bind(email)
                .bind(clean_name(d.first_name.as_deref())?).bind(clean_name(d.last_name.as_deref())?)
                .execute(&tx).await.map_err(|e| match db_error(e) {
                    (StatusCode::CONFLICT, _) => (
                        StatusCode::CONFLICT,
                        "an account with this username or email already exists; sign in to connect it instead".into(),
                    ),
                    other => other,
                })?;
            (user, "federation.first_login.created", 1)
        }
        _ => return Err(invalid("invalid choice")),
    };
    let issuer: String = r.col("issuer").map_err(db_error)?;
    let subject: String = r.col("external_sub").map_err(db_error)?;
    crate::db::raw("INSERT INTO external_identity_links(realm_id,provider_id,issuer,external_sub,tenant_id,user_id) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(realm).bind(provider).bind(&issuer).bind(&subject).bind(tenant).bind(user)
        .execute(&tx).await.map_err(db_error)?;
    finish(&tx, &hash).await?;
    crate::db::raw("INSERT INTO audit_events(tenant_id,actor_kind,actor_id,action,resource_id,details) VALUES($1,'user',$2,$3,$2,$4)")
        .bind(tenant).bind(user).bind(event).bind(serde_json::json!({ "provider_id": provider }))
        .execute(&tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    let session = issue_session(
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
    let session_hash = Sha256::digest(session.as_bytes()).to_vec();
    let data: Value = r.col("session_data").map_err(db_error)?;
    match r.col::<String>("protocol").map_err(db_error)?.as_str() {
        // OAuth 2.0 social providers have no upstream session to record.
        "oauth2" => 0,
        "oidc" => crate::db::raw("INSERT INTO federation_oidc_sessions(session_hash,realm_id,provider_id,tenant_id,user_id,id_token,upstream_sid) VALUES($1,$2,$3,$4,$5,$6,$7)")
            .bind(&session_hash).bind(realm).bind(provider).bind(tenant).bind(user)
            .bind(data["id_token"].as_str()).bind(data["sid"].as_str())
            .execute(&s.pool).await.map_err(db_error)?,
        _ => crate::db::raw("INSERT INTO federation_saml_sessions(session_hash,realm_id,provider_id,tenant_id,user_id,name_id,name_id_format,session_index) VALUES($1,$2,$3,$4,$5,$6,$7,$8)")
            .bind(&session_hash).bind(realm).bind(provider).bind(tenant).bind(user)
            .bind(&subject).bind(data["name_id_format"].as_str()).bind(data["session_index"].as_str())
            .execute(&s.pool).await.map_err(db_error)?,
    };
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let mut response = Redirect::to(&return_to).into_response();
    let h = response.headers_mut();
    h.insert(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "identity_session={session}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_COOKIE_MAX_AGE}{secure}"
        ))
        .map_err(|_| invalid("invalid cookie"))?,
    );
    h.append(SET_COOKIE, cookie("", 0)?);
    Ok(response)
}
