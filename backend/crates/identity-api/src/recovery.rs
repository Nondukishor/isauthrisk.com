//! Email password recovery and address verification. Links carry single-use 256-bit tokens that
//! are stored only as hashes and bound to the address they were sent to. Recovery responses are
//! identical whether or not an account matched, and mail is sent off the request path.
use crate::db::{self, RowExt};
use crate::flows::{hash_password, page, random_token, realm_of, valid_token};
use crate::*;
use axum::{
    extract::{Form, Query},
    response::{Html, IntoResponse, Redirect, Response},
};
use identity_entity::pending_owner_signups;
use lettre::{
    AsyncSmtpTransport, Tokio1Executor,
    message::Mailbox,
    transport::smtp::authentication::Credentials,
    transport::smtp::client::{Certificate, Tls, TlsParameters},
};

const TOKEN_MINUTES: i32 = 30;
/// Invitations stay usable for 7 days.
const INVITATION_MINUTES: i32 = 7 * 24 * 60;

fn unavailable() -> ApiError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "email delivery is not configured".into(),
    )
}
/// `SMTP_URL` must use TLS (`smtps://` or `?tls=required`) unless it points at loopback.
fn transport_allowed(url: &url::Url) -> bool {
    let tls = url.scheme() == "smtps"
        || url
            .query_pairs()
            .any(|(k, v)| k == "tls" && v == "required");
    // Non-special schemes report IP literals as opaque domains.
    let loopback = url.host_str().is_some_and(|h| {
        let h = h.trim_start_matches('[').trim_end_matches(']');
        h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback())
    });
    matches!(url.scheme(), "smtp" | "smtps") && (tls || loopback)
}
fn smtp() -> Result<(AsyncSmtpTransport<Tokio1Executor>, Mailbox), ApiError> {
    let from: Mailbox = env::var("SMTP_FROM")
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or_else(unavailable)?;
    let transport = match env::var("SMTP_URL").ok().filter(|v| !v.trim().is_empty()) {
        Some(raw) => {
            let url = url::Url::parse(&raw).map_err(|_| unavailable())?;
            if !transport_allowed(&url) {
                return Err(unavailable());
            }
            let mut builder = AsyncSmtpTransport::<Tokio1Executor>::from_url(&raw)
                .map_err(|_| unavailable())?
                .timeout(Some(std::time::Duration::from_secs(10)));
            if let Some(path) = env::var("SMTP_CA_CERT_PATH")
                .ok()
                .filter(|value| !value.trim().is_empty())
            {
                // A custom root is an explicit pin for a private relay. Hostname verification
                // remains enabled and the URL still has to require TLS.
                let pem = std::fs::read(path).map_err(|_| unavailable())?;
                let root = Certificate::from_pem(&pem).map_err(|_| unavailable())?;
                let host = url.host_str().ok_or_else(unavailable)?;
                let params = TlsParameters::builder(host.to_owned())
                    .add_root_certificate(root)
                    .build()
                    .map_err(|_| unavailable())?;
                let tls = if url.scheme() == "smtps" {
                    Tls::Wrapper(params)
                } else {
                    Tls::Required(params)
                };
                builder = builder.tls(tls);
            }
            builder.build()
        }
        None => {
            let token = env::var("MAILTRAP_TOKEN")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(unavailable)?;
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay("live.smtp.mailtrap.io")
                .map_err(|_| unavailable())?
                .credentials(Credentials::new("api".to_owned(), token))
                .timeout(Some(std::time::Duration::from_secs(10)))
                .build()
        }
    };
    Ok((transport, from))
}
pub(crate) fn global_smtp() -> Result<(AsyncSmtpTransport<Tokio1Executor>, Mailbox), ApiError> {
    smtp()
}
pub(crate) fn require_email_delivery() -> Result<(), ApiError> {
    smtp().map(|_| ())
}
pub(crate) fn log_config() {
    match smtp() {
        Ok(_) => eprintln!("email delivery: SMTP configured"),
        Err(_) => eprintln!(
            "email delivery: not configured; password recovery and email verification are unavailable"
        ),
    }
}
fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
#[cfg(test)]
use lettre::{
    Message,
    message::{MultiPart, SinglePart, header::ContentType},
};
#[cfg(test)]
fn linked_message(
    from: Mailbox,
    to: Mailbox,
    subject: &'static str,
    intro: &str,
    link: &str,
    link_label: &str,
    closing: &str,
) -> Result<Message, ApiError> {
    let text = format!("{intro}\n\n{link}\n\n{closing}\n");
    let escaped_link = html_escape(link);
    let html = format!(
        "<!doctype html><html><body><p>{}</p><p><a href=\"{}\">{}</a></p><p>If the button or link above does not work, copy and paste this URL into your browser:<br><a href=\"{}\">{}</a></p><p>{}</p></body></html>",
        html_escape(intro),
        escaped_link,
        html_escape(link_label),
        escaped_link,
        escaped_link,
        html_escape(closing),
    );
    Message::builder()
        .from(from)
        .to(to)
        .subject(subject)
        .multipart(
            MultiPart::alternative()
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_PLAIN)
                        .body(text),
                )
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_HTML)
                        .body(html),
                ),
        )
        .map_err(|_| invalid("invalid email message"))
}
/// Mail a passwordless sign-in code and link. Both open the same pending sign-in, expire with it,
/// and work only in the browser that asked for them.
pub(crate) async fn deliver_sign_in(
    s: &AppState,
    tenant: Uuid,
    to: &str,
    code: &str,
    link: &str,
) -> Result<(), ApiError> {
    let intro = format!(
        "Your sign-in code is {code}. Enter it on the sign-in page, or open the link below in the same browser. Both expire in 5 minutes and work once."
    );
    let closing = "If you did not try to sign in, ignore this message.";
    let escaped_link = html_escape(link);
    let rendered = crate::email::RenderedEmail {
        subject: "Your sign-in link".into(),
        text: format!("{intro}\n\n{link}\n\n{closing}\n"),
        html: format!(
            "<!doctype html><html><body><p>{}</p><p><a href=\"{}\">Sign in</a></p><p>If the button or link above does not work, copy and paste this URL into your browser:<br><a href=\"{}\">{}</a></p><p>{}</p></body></html>",
            html_escape(&intro),
            escaped_link,
            escaped_link,
            escaped_link,
            html_escape(closing),
        ),
    };
    let prepared = crate::email::prepare_tenant_email(s, tenant, to, rendered).await?;
    prepared.spawn("Your sign-in link");
    Ok(())
}
/// Mail a sign-in code. The code is sent as text only; nothing in the message is clickable.
pub(crate) async fn deliver_code(
    s: &AppState,
    tenant: Uuid,
    to: &str,
    code: &str,
) -> Result<(), ApiError> {
    let rendered = crate::email::render_for_tenant(
        &s.pool,
        tenant,
        None,
        crate::email::TemplateKind::Mfa,
        std::collections::BTreeMap::from([
            ("user_email", to.to_owned()),
            ("code", code.to_owned()),
            ("expires_minutes", "5".to_owned()),
        ]),
    )
    .await?;
    let prepared = crate::email::prepare_tenant_email(s, tenant, to, rendered).await?;
    prepared.spawn("sign-in code");
    Ok(())
}
/// Creates a token unless one of the same kind was issued within `throttle_secs`.
async fn issue_token(
    s: &AppState,
    kind: &str,
    (tenant, user, realm): (Uuid, Uuid, Uuid),
    email: &str,
    return_to: &str,
    throttle_secs: f64,
) -> Result<Option<String>, ApiError> {
    let minutes = if kind == "invitation" {
        INVITATION_MINUTES
    } else {
        TOKEN_MINUTES
    };
    let token = random_token();
    let row = db::raw("INSERT INTO action_tokens(token_hash,kind,tenant_id,user_id,realm_id,email,return_to,expires_at) SELECT $1,$2,$3,$4,$5,$6,$7,now()+make_interval(mins=>$8) WHERE NOT EXISTS (SELECT 1 FROM action_tokens WHERE tenant_id=$3 AND user_id=$4 AND kind=$2 AND created_at>now()-make_interval(secs=>$9)) RETURNING 1")
        .bind(Sha256::digest(token.as_bytes()).to_vec()).bind(kind).bind(tenant).bind(user).bind(realm)
        .bind(email).bind(return_to).bind(minutes).bind(throttle_secs)
        .fetch_optional(&s.pool).await.map_err(db_error)?;
    Ok(row.map(|_| token))
}
pub(crate) async fn send_verification(
    s: &AppState,
    owner: (Uuid, Uuid, Uuid),
    email: &str,
    return_to: &str,
    throttle_secs: u32,
) -> Result<(), ApiError> {
    crate::email::require_tenant_delivery(s, owner.0).await?;
    if let Some(token) = issue_token(
        s,
        "verify_email",
        owner,
        email,
        return_to,
        throttle_secs.into(),
    )
    .await?
    {
        let base = crate::federation_oidc::browser_base()?;
        let action_url = format!("{base}/browser/verify-email?key={token}");
        let rendered = crate::email::render_for_tenant(
            &s.pool,
            owner.0,
            Some(owner.2),
            crate::email::TemplateKind::VerifyEmail,
            std::collections::BTreeMap::from([
                ("user_email", email.to_owned()),
                ("action_url", action_url),
                ("expires_minutes", TOKEN_MINUTES.to_string()),
            ]),
        )
        .await?;
        let prepared = crate::email::prepare_tenant_email(s, owner.0, email, rendered).await?;
        prepared.spawn("Verify your email address");
    }
    Ok(())
}
/// Mails an invitation to set a password. Sent synchronously so the caller can withdraw the
/// account when delivery fails.
pub(crate) async fn send_invitation(
    s: &AppState,
    invited: (Uuid, Uuid, Uuid),
    email: &str,
    organization: &str,
    return_to: &str,
) -> Result<(), ApiError> {
    crate::email::require_tenant_delivery(s, invited.0).await?;
    let Some(token) = issue_token(s, "invitation", invited, email, return_to, 0.0).await? else {
        return Ok(());
    };
    let base = crate::federation_oidc::browser_base()?;
    let action_url = format!("{base}/browser/reset-password/confirm?key={token}");
    let rendered = crate::email::render_for_tenant(
        &s.pool,
        invited.0,
        Some(invited.2),
        crate::email::TemplateKind::Invite,
        std::collections::BTreeMap::from([
            ("user_email", email.to_owned()),
            ("organization_name", organization.to_owned()),
            ("action_url", action_url),
            ("expires_days", "7".to_owned()),
        ]),
    )
    .await?;
    let prepared = crate::email::prepare_tenant_email(s, invited.0, email, rendered).await?;
    if prepared.send().await.is_err() {
        action_tokens::Entity::delete_many()
            .filter(
                action_tokens::COLUMN
                    .token_hash
                    .eq(Sha256::digest(token.as_bytes()).to_vec()),
            )
            .filter(action_tokens::COLUMN.kind.eq("invitation"))
            .exec(&s.pool)
            .await
            .map_err(db_error)?;
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "invitation email could not be sent; try again shortly".into(),
        ));
    }
    Ok(())
}
pub(crate) async fn send_onboarding_verification(
    s: &AppState,
    owner: (Uuid, Uuid, Uuid),
    email: &str,
    return_to: &str,
) -> Result<(), ApiError> {
    crate::email::require_tenant_delivery(s, owner.0).await?;
    let Some(token) = issue_token(s, "verify_email", owner, email, return_to, 0.0).await? else {
        return Ok(());
    };
    let base = crate::federation_oidc::browser_base()?;
    let action_url = format!("{base}/browser/verify-email?key={token}");
    let rendered = crate::email::render_for_tenant(
        &s.pool,
        owner.0,
        Some(owner.2),
        crate::email::TemplateKind::VerifyEmail,
        std::collections::BTreeMap::from([
            ("user_email", email.to_owned()),
            ("action_url", action_url),
            ("expires_minutes", TOKEN_MINUTES.to_string()),
        ]),
    )
    .await?;
    let prepared = crate::email::prepare_tenant_email(s, owner.0, email, rendered).await?;
    if prepared.send().await.is_err() {
        action_tokens::Entity::delete_many()
            .filter(
                action_tokens::COLUMN
                    .token_hash
                    .eq(Sha256::digest(token.as_bytes()).to_vec()),
            )
            .filter(action_tokens::COLUMN.kind.eq("verify_email"))
            .exec(&s.pool)
            .await
            .map_err(db_error)?;
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "verification email could not be sent; try again shortly".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn send_pending_email_verification(
    s: &AppState,
    owner: (Uuid, Uuid, Uuid),
    email: &str,
    return_to: &str,
) -> Result<(), ApiError> {
    let Some(token) = issue_token(s, "verify_pending", owner, email, return_to, 60.0).await? else {
        return Ok(());
    };
    if crate::email::require_tenant_delivery(s, owner.0)
        .await
        .is_err()
    {
        return Ok(());
    }
    if let Ok(base) = crate::federation_oidc::browser_base() {
        let action_url = format!("{base}/browser/verify-email?key={token}");
        if let Ok(rendered) = crate::email::render_for_tenant(
            &s.pool,
            owner.0,
            Some(owner.2),
            crate::email::TemplateKind::VerifyEmail,
            std::collections::BTreeMap::from([
                ("user_email", email.to_owned()),
                ("action_url", action_url),
                ("expires_minutes", TOKEN_MINUTES.to_string()),
            ]),
        )
        .await
            && let Ok(prepared) =
                crate::email::prepare_tenant_email(s, owner.0, email, rendered).await
        {
            let _ = prepared.send().await;
        }
    }
    Ok(())
}
fn sign_in_link(return_to: Option<&str>) -> String {
    match return_to.filter(|r| browser::valid_return(r)) {
        Some(r) => format!(
            "<p><a href='/browser/login?return_to={}'>Continue</a></p>",
            browser::esc(&urlencoding::encode(r))
        ),
        None => String::new(),
    }
}
async fn realm_tenant_allowing_reset(s: &AppState, return_to: &str) -> Result<Uuid, ApiError> {
    let realm = realm_of(return_to)?;
    let tenant = realms::Entity::find()
        .filter(realms::COLUMN.id.eq(realm))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "not found".into()))?
        .tenant_id;
    if !crate::flows::policy(&s.pool, realm)
        .await?
        .reset_password_allowed
    {
        return Err((StatusCode::NOT_FOUND, "not found".into()));
    }
    Ok(tenant)
}

#[derive(Deserialize)]
pub(crate) struct ResetQuery {
    return_to: String,
}
fn recovery_page(title: &str, body: &str) -> Html<String> {
    browser::access_page(
        title,
        &format!(
            "<header><h1>{}</h1></header><div class='recovery-content'>{body}</div>",
            browser::esc(title)
        ),
        "",
    )
}

pub(crate) async fn reset_page(
    State(s): State<Shared>,
    Query(q): Query<ResetQuery>,
) -> Result<Html<String>, ApiError> {
    realm_tenant_allowing_reset(&s, &q.return_to).await?;
    Ok(recovery_page(
        "Forgot your password?",
        &format!(
            "<p>Enter your username or email to request a reset link.</p><form method='post' action='/browser/reset-password'><input type='hidden' name='return_to' value='{}'><div class='field'><label>Username or email <input name='username' required maxlength='254' autocomplete='username' autocapitalize='none' spellcheck='false'></label></div><button class='primary' type='submit'>Send reset link</button></form><footer><a href='/browser/login?return_to={}'>Back to sign in</a></footer>",
            browser::esc(&q.return_to),
            browser::esc(&urlencoding::encode(&q.return_to))
        ),
    ))
}
#[derive(Deserialize)]
pub(crate) struct ResetRequest {
    return_to: String,
    username: String,
}
const RESET_REQUEST_MIN_DURATION: std::time::Duration = std::time::Duration::from_millis(80);

pub(crate) async fn reset_request(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<ResetRequest>,
) -> Result<Html<String>, ApiError> {
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let tenant = realm_tenant_allowing_reset(&s, &q.return_to).await?;
    crate::email::require_tenant_delivery(&s, tenant).await?;
    let started = tokio::time::Instant::now();
    let name = q.username.trim();
    if !name.is_empty() && name.len() <= 254 {
        // A username match wins over another account's email address.
        let row = db::raw("SELECT u.id,u.email FROM users u WHERE u.tenant_id=$1 AND u.realm_id=$3 AND u.enabled AND u.email IS NOT NULL AND (u.username=$2 OR lower(u.email)=lower($2)) AND NOT EXISTS (SELECT 1 FROM ldap_identity_links l WHERE l.tenant_id=u.tenant_id AND l.user_id=u.id) ORDER BY (u.username=$2) DESC LIMIT 1")
            .bind(tenant).bind(name).bind(realm_of(&q.return_to)?).fetch_optional(&s.pool).await.map_err(db_error)?;
        if let Some(row) = row {
            let user: Uuid = row.col("id").map_err(db_error)?;
            let email: String = row.col("email").map_err(db_error)?;
            let realm = realm_of(&q.return_to)?;
            if let Some(token) = issue_token(
                &s,
                "reset_password",
                (tenant, user, realm),
                &email,
                &q.return_to,
                60.0,
            )
            .await?
            {
                let base = crate::federation_oidc::browser_base()?;
                let action_url = format!("{base}/browser/reset-password/confirm?key={token}");
                let rendered = crate::email::render_for_tenant(
                    &s.pool,
                    tenant,
                    Some(realm),
                    crate::email::TemplateKind::ResetPassword,
                    std::collections::BTreeMap::from([
                        ("user_email", email.clone()),
                        ("action_url", action_url),
                        ("expires_minutes", TOKEN_MINUTES.to_string()),
                    ]),
                )
                .await?;
                let prepared =
                    crate::email::prepare_tenant_email(&s, tenant, &email, rendered).await?;
                prepared.spawn("Reset your password");
            }
        }
    }
    tokio::time::sleep_until(started + RESET_REQUEST_MIN_DURATION).await;
    Ok(recovery_page(
        "Check your email",
        &format!(
            "<p>If an account matches and has an email address, we sent it a link to reset the password. The link expires in {TOKEN_MINUTES} minutes.</p>"
        ),
    ))
}

#[derive(Deserialize)]
pub(crate) struct KeyQuery {
    key: String,
}
pub(crate) async fn reset_confirm_page(
    State(s): State<Shared>,
    Query(q): Query<KeyQuery>,
) -> Result<Html<String>, ApiError> {
    if !valid_token(&q.key) {
        return Err(invalid("This link is invalid or has expired."));
    }
    let tenant = db::raw("SELECT tenant_id FROM action_tokens WHERE token_hash=$1 AND kind IN ('reset_password','invitation') AND expires_at>now()")
        .bind(Sha256::digest(q.key.as_bytes()).to_vec())
        .fetch_scalar_optional(&s.pool)
        .await
        .map_err(db_error)?;
    let minimum = match tenant {
        Some(tenant) => {
            security_policy::load(&s.pool, tenant)
                .await?
                .password_min_bytes
        }
        None => security_policy::TenantSecurityPolicy::default().password_min_bytes,
    };
    Ok(recovery_page(
        "Choose a new password",
        &format!(
            "<p>Use at least {minimum} bytes.</p><form method='post' action='/browser/reset-password/confirm'><input type='hidden' name='key' value='{}'><div class='field'><label>New password <input type='password' name='password' required minlength='{minimum}' maxlength='1024' autocomplete='new-password'></label></div><div class='field'><label>Confirm password <input type='password' name='password_confirm' required minlength='{minimum}' maxlength='1024' autocomplete='new-password'></label></div><button class='primary' type='submit'>Set password</button></form>",
            html_escape(&q.key)
        ),
    ))
}
#[derive(Deserialize)]
pub(crate) struct ResetConfirm {
    key: String,
    password: String,
    password_confirm: String,
}
/// Using the link proves control of the address, so it also verifies it. All sessions end.
pub(crate) async fn reset_confirm(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<ResetConfirm>,
) -> Result<Html<String>, ApiError> {
    if !browser::origin_ok(&headers) || !valid_token(&q.key) {
        return Err((StatusCode::FORBIDDEN, "invalid request".into()));
    }
    if q.password != q.password_confirm {
        return Err(invalid("passwords do not match"));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    // Lock the account before consuming reset state or writing its credential.
    let target = db::raw("SELECT a.tenant_id,a.user_id FROM action_tokens a JOIN users u ON u.tenant_id=a.tenant_id AND u.id=a.user_id WHERE a.token_hash=$1 AND a.kind IN ('reset_password','invitation') AND a.expires_at>now() FOR UPDATE OF u")
        .bind(Sha256::digest(q.key.as_bytes()).to_vec())
        .fetch_optional(&tx)
        .await
        .map_err(db_error)?
        .ok_or(invalid("This link is invalid or has expired."))?;
    let target_tenant: Uuid = target.col("tenant_id").map_err(db_error)?;
    let target_user: Uuid = target.col("user_id").map_err(db_error)?;
    crate::security_policy::check_password(
        &s.pool,
        target_tenant,
        Some(target_user),
        crate::security_policy::PasswordSource::Reset,
        &q.password,
    )
    .await?;
    let hash = hash_password(&q.password)?;
    let row = db::raw("DELETE FROM action_tokens a USING users u WHERE a.token_hash=$1 AND a.kind IN ('reset_password','invitation') AND a.expires_at>now() AND u.tenant_id=a.tenant_id AND u.id=a.user_id AND u.enabled AND lower(u.email)=lower(a.email) AND NOT EXISTS (SELECT 1 FROM ldap_identity_links l WHERE l.tenant_id=u.tenant_id AND l.user_id=u.id) RETURNING a.tenant_id,a.user_id,a.return_to")
        .bind(Sha256::digest(q.key.as_bytes()).to_vec()).fetch_optional(&tx).await.map_err(db_error)?
        .ok_or(invalid("This link is invalid or has expired."))?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let user: Uuid = row.col("user_id").map_err(db_error)?;
    let return_to: Option<String> = row.col("return_to").map_err(db_error)?;
    db::raw("INSERT INTO user_credentials(tenant_id,user_id,password_hash) VALUES($1,$2,$3) ON CONFLICT(tenant_id,user_id) DO UPDATE SET password_hash=EXCLUDED.password_hash,updated_at=now()")
        .bind(tenant).bind(user).bind(hash).execute(&tx).await.map_err(db_error)?;
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.tenant_id.eq(tenant))
        .filter(user_sessions::COLUMN.user_id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    mfa_pending::Entity::delete_many()
        .filter(mfa_pending::COLUMN.tenant_id.eq(tenant))
        .filter(mfa_pending::COLUMN.user_id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    action_tokens::Entity::delete_many()
        .filter(action_tokens::COLUMN.tenant_id.eq(tenant))
        .filter(action_tokens::COLUMN.user_id.eq(user))
        .filter(
            action_tokens::COLUMN
                .kind
                .is_in(["reset_password", "invitation"]),
        )
        .exec(&tx)
        .await
        .map_err(db_error)?;
    users::Entity::update_many()
        .col_expr(users::Column::EmailVerified, Expr::value(true))
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    db::raw("UPDATE user_required_actions SET completed_at=now() WHERE tenant_id=$1 AND user_id=$2 AND action IN ('UPDATE_PASSWORD','VERIFY_EMAIL') AND completed_at IS NULL")
        .bind(tenant)
        .bind(user)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("user".into()),
        actor_id: Set(Some(user)),
        action: Set("credential.reset_by_email".into()),
        resource_id: Set(Some(user)),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    hooks::notify(
        s.clone(),
        tenant,
        None,
        hooks::Trigger::PostChangePassword,
        user,
        serde_json::json!({ "user": { "id": user }, "method": "reset" }),
    );
    Ok(recovery_page(
        "Password updated",
        &format!(
            "<p>Your password has been changed and you have been signed out everywhere. Sign in with your new password.</p>{}",
            sign_in_link(return_to.as_deref())
        ),
    ))
}

pub(crate) async fn verify_page(Query(q): Query<KeyQuery>) -> Result<Html<String>, ApiError> {
    if !valid_token(&q.key) {
        return Err(invalid("This link is invalid or has expired."));
    }
    Ok(page(
        "Confirm your email address",
        &format!(
            "<form method='post' action='/browser/verify-email'><input type='hidden' name='key' value='{}'><button type='submit'>Confirm email address</button></form>",
            q.key
        ),
    ))
}
#[derive(Deserialize)]
pub(crate) struct VerifyForm {
    key: String,
}
fn verification_success_location(return_to: Option<&str>) -> String {
    match return_to.filter(|r| browser::valid_return(r)) {
        Some(r) if r == "/workspaces" || r.starts_with("/dashboard?realm=") => {
            "/email-verified?mode=buyer".to_owned()
        }
        Some(r) => format!(
            "/email-verified?mode=browser&return_to={}",
            urlencoding::encode(r)
        ),
        None => "/email-verified?mode=buyer".to_owned(),
    }
}
pub(crate) async fn verify_confirm(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<VerifyForm>,
) -> Result<Response, ApiError> {
    if !browser::origin_ok(&headers) || !valid_token(&q.key) {
        return Err((StatusCode::FORBIDDEN, "invalid request".into()));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = db::raw("DELETE FROM action_tokens a USING users u WHERE a.token_hash=$1 AND a.kind IN ('verify_email','verify_pending') AND a.expires_at>now() AND u.tenant_id=a.tenant_id AND u.id=a.user_id AND u.enabled AND ((a.kind='verify_email' AND lower(u.email)=lower(a.email)) OR (a.kind='verify_pending' AND lower(u.pending_email)=lower(a.email))) RETURNING a.kind,a.tenant_id,a.user_id,a.realm_id,a.email,a.return_to")
        .bind(Sha256::digest(q.key.as_bytes()).to_vec()).fetch_optional(&tx).await.map_err(db_error)?
        .ok_or(invalid("This link is invalid or has expired."))?;
    let kind: String = row.col("kind").map_err(db_error)?;
    let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
    let user: Uuid = row.col("user_id").map_err(db_error)?;
    let realm: Option<Uuid> = row.col("realm_id").map_err(db_error)?;
    let email: String = row.col("email").map_err(db_error)?;
    let return_to: Option<String> = row.col("return_to").map_err(db_error)?;
    if kind == "verify_pending" {
        users::Entity::update_many()
            .col_expr(users::Column::Email, Expr::value(Some(email.clone())))
            .col_expr(
                users::Column::PendingEmail,
                Expr::value(Option::<String>::None),
            )
            .col_expr(users::Column::EmailVerified, Expr::value(true))
            .filter(users::COLUMN.tenant_id.eq(tenant))
            .filter(users::COLUMN.id.eq(user))
            .exec(&tx)
            .await
            .map_err(|e| match db_error(e) {
                (StatusCode::CONFLICT, _) => {
                    (StatusCode::CONFLICT, "email address already in use".into())
                }
                other => other,
            })?;
    }
    pending_owner_signups::Entity::delete_many()
        .filter(pending_owner_signups::COLUMN.tenant_id.eq(tenant))
        .filter(pending_owner_signups::COLUMN.user_id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    users::Entity::update_many()
        .col_expr(users::Column::EmailVerified, Expr::value(true))
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    action_tokens::Entity::delete_many()
        .filter(action_tokens::COLUMN.tenant_id.eq(tenant))
        .filter(action_tokens::COLUMN.user_id.eq(user))
        .filter(
            action_tokens::COLUMN
                .kind
                .is_in(["verify_email", "verify_pending"]),
        )
        .exec(&tx)
        .await
        .map_err(db_error)?;
    db::raw("UPDATE user_required_actions SET completed_at=now() WHERE tenant_id=$1 AND user_id=$2 AND action='VERIFY_EMAIL' AND completed_at IS NULL")
        .bind(tenant)
        .bind(user)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("user".into()),
        actor_id: Set(Some(user)),
        action: Set(if kind == "verify_pending" {
            "user.pending_email_verified"
        } else {
            "user.email_verified"
        }
        .into()),
        resource_id: Set(Some(user)),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    // Show an explicit completion state before sign-in. Owner signup returns to the buyer
    // workspace chooser after authentication; end-user and invited-account flows retain their
    // validated application return target.
    let location = verification_success_location(return_to.as_deref());
    crate::email::maybe_send_welcome(&s, (tenant, realm), &email, &location).await;
    Ok(Redirect::to(&location).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_email_contains_plain_text_and_clickable_html_alternatives() {
        let from: Mailbox = "sender@example.test".parse().unwrap();
        let to: Mailbox = "recipient@example.test".parse().unwrap();
        let link = "https://identity.example/browser/verify-email?key=abc&source=signup";
        let message = linked_message(
            from,
            to,
            "Verify your email address",
            "Confirm your email address.",
            link,
            "Verify email address",
            "Ignore this message if you did not request it.",
        )
        .unwrap();
        let formatted = String::from_utf8_lossy(&message.formatted()).to_ascii_lowercase();
        assert!(formatted.contains("multipart/alternative"));
        assert!(formatted.contains("text/plain"));
        assert!(formatted.contains("text/html"));
        assert!(formatted.contains(link));
        assert!(formatted.contains("href=3d"));
        assert!(formatted.contains("identity.example/browser/verify-email?"));
        assert!(formatted.contains("key=3dabc&amp;source=3dsignup"));
        assert!(formatted.contains(">verify email address</a>"));
    }

    #[test]
    fn flows_smtp_requires_tls_off_loopback() {
        let check = |url: &str| transport_allowed(&url::Url::parse(url).unwrap());
        assert!(check("smtp://127.0.0.1:1025") && check("smtp://[::1]:1025"));
        assert!(!check("smtp://127.0.0.1.evil.test:1025"));
        assert!(check("smtps://mail.example.test"));
        assert!(check("smtp://mail.example.test:587?tls=required"));
        assert!(!check("smtp://mail.example.test:25"));
        assert!(!check("smtp://mail.example.test:25?tls=opportunistic"));
        assert!(!check("http://127.0.0.1:1025"));
    }

    #[test]
    fn verified_owner_gets_buyer_sign_in_before_workspace_access() {
        let realm = Uuid::new_v4();
        assert_eq!(
            verification_success_location(Some(&format!("/dashboard?realm={realm}"))),
            "/email-verified?mode=buyer"
        );
        assert_eq!(
            verification_success_location(Some("/workspaces")),
            "/email-verified?mode=buyer"
        );
    }

    #[test]
    fn verified_application_user_keeps_a_validated_local_return_target() {
        let realm = Uuid::new_v4();
        let return_to = format!(
            "/realms/{realm}/protocol/openid-connect/auth?client_id=app&response_type=code"
        );
        assert_eq!(
            verification_success_location(Some(&return_to)),
            format!(
                "/email-verified?mode=browser&return_to={}",
                urlencoding::encode(&return_to)
            )
        );
        assert_eq!(
            verification_success_location(Some("https://evil.example/")),
            "/email-verified?mode=buyer"
        );
    }
}
