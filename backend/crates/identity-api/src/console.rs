//! Account and admin web consoles. Both authenticate only with the browser session cookie,
//! never the bootstrap admin token; require the realm's authentication-flow gate to be open;
//! and check Origin on every state-changing call. Authorization for the admin console comes
//! from organization-scoped `admin:*` permissions (see `console_admin.rs`).
use crate::db::{self, RowExt};
use crate::*;
use axum::{
    extract::Request,
    http::{HeaderValue, Method, header},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
};
use sea_orm::ConnectionTrait;

const KINDS: [&str; 2] = ["account", "admin"];
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// `/realms/{uuid}/console/{account|admin}` exactly, nothing appended.
pub(crate) fn parse_path(path: &str) -> Option<(Uuid, &'static str)> {
    let rest = path.strip_prefix("/realms/")?;
    let (text, kind) = rest.split_once("/console/")?;
    // Only the canonical lowercase hyphenated form; `Uuid::parse_str` also accepts others.
    let realm = Uuid::parse_str(text)
        .ok()
        .filter(|r| r.to_string() == text)?;
    KINDS.into_iter().find(|k| *k == kind).map(|k| (realm, k))
}
fn console_path(realm: Uuid, kind: &str) -> String {
    format!("/realms/{realm}/console/{kind}")
}

pub(crate) struct Caller {
    pub(crate) tenant: Uuid,
    pub(crate) user: Uuid,
    pub(crate) session: Vec<u8>,
    pub(crate) realm: Uuid,
}
/// The only way into a console API.
pub(crate) async fn caller(
    s: &AppState,
    headers: &HeaderMap,
    method: &Method,
    realm: Uuid,
) -> Result<Caller, ApiError> {
    if headers.contains_key(AUTHORIZATION) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "console APIs accept only browser sessions".into(),
        ));
    }
    if !matches!(*method, Method::GET | Method::HEAD)
        && !browser::origin_ok(headers)
        && !s.oidc.hostname.admin_origin_ok(headers)
    {
        return Err((StatusCode::FORBIDDEN, "invalid request origin".into()));
    }
    let c = flows::context(s, headers, realm).await?;
    if flows::gate(&s.pool, c.realm, c.tenant, c.user, &c.acr).await? != flows::Gate::Open {
        return Err((StatusCode::FORBIDDEN, "interaction_required".into()));
    }
    // An impersonated session may look, but never change the user's account or anything else.
    if !matches!(*method, Method::GET | Method::HEAD) {
        crate::impersonation::reject_impersonated(s, &c.session).await?;
    }
    Ok(Caller {
        tenant: c.tenant,
        user: c.user,
        session: c.session,
        realm: c.realm,
    })
}
pub(crate) async fn audit_by<C: ConnectionTrait>(
    db: &C,
    c: &Caller,
    action: &str,
    resource: Uuid,
    details: serde_json::Value,
) -> Result<(), ApiError> {
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(c.tenant),
        realm_id: Set(Some(c.realm)),
        actor_kind: Set("user".to_owned()),
        actor_id: Set(Some(c.user)),
        action: Set(action.to_owned()),
        resource_id: Set(Some(resource)),
        details: Set(details),
        ..Default::default()
    })
    .exec_without_returning(db)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// API responses carry credentials-derived data: never cache, never sniff.
pub(crate) async fn api_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

pub(crate) async fn page(
    State(s): State<Shared>,
    headers: HeaderMap,
    Path((realm, kind)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    let Some(kind) = KINDS.into_iter().find(|k| *k == kind) else {
        return Err((StatusCode::NOT_FOUND, "not found".into()));
    };
    let enabled = realms::Entity::find_by_id(realm)
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if !enabled {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let here = console_path(realm, kind);
    let c = match flows::context(&s, &headers, realm).await {
        Ok(c) => c,
        // No session, or a session for another tenant: sign in to this realm.
        Err((StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN, _)) => {
            return Ok(Redirect::to(&format!(
                "/browser/login?return_to={}",
                urlencoding::encode(&here)
            ))
            .into_response());
        }
        Err(e) => return Err(e),
    };
    match flows::gate(&s.pool, c.realm, c.tenant, c.user, &c.acr).await? {
        flows::Gate::Open => {}
        flows::Gate::StepUp => return Ok(Redirect::to(&flows::step_up_url(&here)).into_response()),
        flows::Gate::Actions(_) => return Ok(flows::actions_redirect(&here).into_response()),
    }
    let title = if kind == "admin" {
        "Organization administration"
    } else {
        "Your account"
    };
    let mut response = Html(format!(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta name='referrer' content='same-origin'><title>{title}</title><link rel='stylesheet' href='/console/console.css'></head><body data-console='{kind}'><div id='app'><p class='loading'>Loading…</p></div><script type='module' src='/console/console.js'></script></body></html>"
    ))
    .into_response();
    let h = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    Ok(response)
}
fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}
pub(crate) async fn script() -> Response {
    asset(
        "text/javascript; charset=utf-8",
        include_str!("../console/console.js"),
    )
}
pub(crate) async fn stylesheet() -> Response {
    asset(
        "text/css; charset=utf-8",
        include_str!("../console/console.css"),
    )
}

// ---- Account self-service ----

#[derive(Serialize)]
pub(crate) struct Passkey {
    id: Uuid,
    created_at: String,
    last_used_at: Option<String>,
}
#[derive(Serialize)]
pub(crate) struct LinkedAccount {
    alias: String,
    display_name: String,
    protocol: String,
    linked_at: String,
}
#[derive(Serialize)]
pub(crate) struct Account {
    realm_id: Uuid,
    username: String,
    email: Option<String>,
    pending_email: Option<String>,
    email_verified: bool,
    first_name: Option<String>,
    last_name: Option<String>,
    has_password: bool,
    directory_managed: bool,
    totp: bool,
    recovery_codes_remaining: i64,
    email_mfa: bool,
    passkeys: Vec<Passkey>,
    linked_accounts: Vec<LinkedAccount>,
    /// Self-editable attributes. `app_metadata` is administrator-only and never shown here.
    user_metadata: serde_json::Value,
}
pub(crate) async fn account(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Account>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let r = db::raw("SELECT u.username,u.email,u.pending_email,u.email_verified,u.first_name,u.last_name,EXISTS(SELECT 1 FROM user_credentials k WHERE k.tenant_id=u.tenant_id AND k.user_id=u.id) AS has_password,EXISTS(SELECT 1 FROM ldap_identity_links l WHERE l.tenant_id=u.tenant_id AND l.user_id=u.id) AS directory,EXISTS(SELECT 1 FROM user_totp t WHERE t.tenant_id=u.tenant_id AND t.user_id=u.id AND t.enabled) AS totp FROM users u WHERE u.tenant_id=$1 AND u.id=$2")
        .bind(c.tenant).bind(c.user).fetch_one(&s.pool).await.map_err(db_error)?;
    let passkeys = db::raw("SELECT id,created_at::text AS created,last_used_at::text AS used FROM passkey_credentials WHERE tenant_id=$1 AND user_id=$2 ORDER BY created_at")
        .bind(c.tenant).bind(c.user).fetch_all(&s.pool).await.map_err(db_error)?
        .into_iter()
        .map(|p| Ok(Passkey {
            id: p.col("id").map_err(db_error)?,
            created_at: p.col("created").map_err(db_error)?,
            last_used_at: p.col("used").map_err(db_error)?,
        }))
        .collect::<Result<_, ApiError>>()?;
    let linked_accounts = db::raw("SELECT p.alias,p.display_name,p.protocol,l.created_at::text AS linked FROM external_identity_links l JOIN external_identity_providers p ON p.id=l.provider_id WHERE l.tenant_id=$1 AND l.user_id=$2 AND l.realm_id=$3 ORDER BY p.alias")
        .bind(c.tenant).bind(c.user).bind(c.realm).fetch_all(&s.pool).await.map_err(db_error)?
        .into_iter()
        .map(|l| Ok(LinkedAccount {
            alias: l.col("alias").map_err(db_error)?,
            display_name: l.col("display_name").map_err(db_error)?,
            protocol: l.col("protocol").map_err(db_error)?,
            linked_at: l.col("linked").map_err(db_error)?,
        }))
        .collect::<Result<_, ApiError>>()?;
    Ok(Json(Account {
        realm_id: c.realm,
        username: r.col("username").map_err(db_error)?,
        email: r.col("email").map_err(db_error)?,
        pending_email: r.col("pending_email").map_err(db_error)?,
        email_verified: r.col("email_verified").map_err(db_error)?,
        first_name: r.col("first_name").map_err(db_error)?,
        last_name: r.col("last_name").map_err(db_error)?,
        has_password: r.col("has_password").map_err(db_error)?,
        directory_managed: r.col("directory").map_err(db_error)?,
        totp: r.col("totp").map_err(db_error)?,
        recovery_codes_remaining: recovery_codes::remaining(&s, c.tenant, c.user).await?,
        email_mfa: email_mfa::enabled(&s, c.tenant, c.user).await?,
        passkeys,
        linked_accounts,
        user_metadata: crate::user_metadata::read(&s.pool, c.tenant, c.user)
            .await?
            .user_metadata,
    }))
}

#[derive(Deserialize)]
pub(crate) struct ProfileUpdate {
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    /// Optional replacement of the user's own `user_metadata`.
    #[serde(default)]
    user_metadata: Option<serde_json::Value>,
    /// Other members are ignored as before, except `app_metadata`, which is refused.
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}
/// A changed address is unverified until the emailed link is opened; if the realm requires
/// verification the next console request is sent through VERIFY_EMAIL.
pub(crate) async fn update_profile(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(p): Json<ProfileUpdate>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    apply_profile(&s, &c, p).await?;
    Ok(StatusCode::NO_CONTENT)
}
impl ProfileUpdate {
    /// A name and email update without metadata, as the Keycloak Account API sends it.
    pub(crate) fn names(
        email: Option<String>,
        first_name: Option<String>,
        last_name: Option<String>,
    ) -> Self {
        Self {
            email,
            first_name,
            last_name,
            user_metadata: None,
            extra: serde_json::Map::new(),
        }
    }
}
/// Shared by the console and the Keycloak-compatible Account API.
pub(crate) async fn apply_profile(
    s: &AppState,
    c: &Caller,
    p: ProfileUpdate,
) -> Result<(), ApiError> {
    crate::user_metadata::refuse_app_metadata(&p.extra)?;
    if let Some(metadata) = &p.user_metadata {
        crate::user_metadata::validate(metadata).map_err(invalid)?;
    }
    let email = p.email.as_deref().map(str::trim).filter(|v| !v.is_empty());
    if email.is_some_and(|e| !flows::valid_email(e)) {
        return Err(invalid("invalid email address"));
    }
    let first = flows::clean_name(p.first_name.as_deref())?;
    let last = flows::clean_name(p.last_name.as_deref())?;
    let current = users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(c.tenant))
        .filter(users::COLUMN.id.eq(c.user))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| db_error(DbErr::RecordNotFound("user".into())))?;
    let current_email = current.email;
    let current_verified = current.email_verified;
    let email_changed = match (email, current_email.as_deref()) {
        (Some(next), Some(prev)) => !next.eq_ignore_ascii_case(prev),
        (Some(_), None) => true,
        _ => false,
    };
    if email_changed
        && current_verified
        && let Some(next_email) = email
    {
        let taken: bool = db::raw(
            "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND realm_id=$2 AND lower(email)=lower($3) AND id<>$4)",
        )
        .bind(c.tenant)
        .bind(c.realm)
        .bind(next_email)
        .bind(c.user)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)?;
        if taken {
            return Err((StatusCode::CONFLICT, "email address already in use".into()));
        }
        users::Entity::update_many()
            .col_expr(
                users::Column::PendingEmail,
                Expr::value(Some(next_email.to_owned())),
            )
            .col_expr(users::Column::FirstName, Expr::value(first))
            .col_expr(users::Column::LastName, Expr::value(last))
            .filter(users::COLUMN.tenant_id.eq(c.tenant))
            .filter(users::COLUMN.id.eq(c.user))
            .exec(&s.pool)
            .await
            .map_err(db_error)?;
        let return_to = format!("/realms/{}/console/account", c.realm);
        recovery::send_pending_email_verification(
            s,
            (c.tenant, c.user, c.realm),
            next_email,
            &return_to,
        )
        .await?;
    } else {
        flows::store_profile(&s.pool, c.tenant, c.user, email, first, last).await?;
    }
    if let Some(metadata) = &p.user_metadata {
        crate::user_metadata::store_own(s, c, metadata).await?;
    }
    audit_by(
        &s.pool,
        c,
        "account.profile_updated",
        c.user,
        serde_json::json!({}),
    )
    .await
}

#[derive(Deserialize)]
pub(crate) struct PasswordChange {
    current_password: Option<String>,
    new_password: String,
}
/// Requires the current password when one exists (throttled like a login); other sessions end.
pub(crate) async fn change_password(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(p): Json<PasswordChange>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    if flows::directory_managed(&s.pool, c.tenant, c.user).await? {
        return Err((
            StatusCode::CONFLICT,
            "your password is managed by your organization's directory".into(),
        ));
    }
    let row = db::raw("SELECT u.username,u.auth_version,EXISTS(SELECT 1 FROM user_credentials k WHERE k.tenant_id=u.tenant_id AND k.user_id=u.id) AS has_password FROM users u WHERE u.tenant_id=$1 AND u.id=$2")
        .bind(c.tenant).bind(c.user).fetch_one(&s.pool).await.map_err(db_error)?;
    let auth_version: i64 = row.col("auth_version").map_err(db_error)?;
    if row.col::<bool>("has_password").map_err(db_error)? {
        let username: String = row.col("username").map_err(db_error)?;
        let current = p.current_password.as_deref().unwrap_or_default();
        let verified = password_identity(&s, c.tenant, Some(c.realm), &username, current)
            .await
            .map_err(|e| match e.0 {
                StatusCode::UNAUTHORIZED => (
                    StatusCode::FORBIDDEN,
                    "current password is incorrect".into(),
                ),
                _ => e,
            })?;
        if verified.user != c.user || verified.auth_version != auth_version {
            return Err((
                StatusCode::FORBIDDEN,
                "current password is incorrect".into(),
            ));
        }
    }
    security_policy::check_password(
        &s.pool,
        c.tenant,
        Some(c.user),
        security_policy::PasswordSource::Change,
        &p.new_password,
    )
    .await?;
    let hash = flows::hash_password(&p.new_password)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let current = db::raw(
        "SELECT auth_version FROM users WHERE tenant_id=$1 AND id=$2 AND enabled FOR UPDATE",
    )
    .bind(c.tenant)
    .bind(c.user)
    .fetch_scalar_optional::<i64, _>(&tx)
    .await
    .map_err(db_error)?;
    let session = db::raw(
        "SELECT 1 FROM user_sessions WHERE token_hash=$1 AND tenant_id=$2 AND user_id=$3 AND expires_at>clock_timestamp() FOR UPDATE",
    )
    .bind(&c.session)
    .bind(c.tenant)
    .bind(c.user)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    if current != Some(auth_version) || session.is_none() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "authentication state changed; sign in again".into(),
        ));
    }
    db::raw("INSERT INTO user_credentials(tenant_id,user_id,password_hash) VALUES($1,$2,$3) ON CONFLICT(tenant_id,user_id) DO UPDATE SET password_hash=EXCLUDED.password_hash,updated_at=now()")
        .bind(c.tenant).bind(c.user).bind(hash).execute(&tx).await.map_err(db_error)?;
    mfa_pending::Entity::delete_many()
        .filter(mfa_pending::COLUMN.tenant_id.eq(c.tenant))
        .filter(mfa_pending::COLUMN.user_id.eq(c.user))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.tenant_id.eq(c.tenant))
        .filter(user_sessions::COLUMN.user_id.eq(c.user))
        .filter(user_sessions::COLUMN.token_hash.ne(c.session.clone()))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    action_tokens::Entity::delete_many()
        .filter(action_tokens::COLUMN.tenant_id.eq(c.tenant))
        .filter(action_tokens::COLUMN.user_id.eq(c.user))
        .filter(action_tokens::COLUMN.kind.eq("reset_password"))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(c.tenant),
        realm_id: Set(Some(c.realm)),
        actor_kind: Set("user".to_owned()),
        actor_id: Set(Some(c.user)),
        action: Set("credential.changed_by_user".to_owned()),
        resource_id: Set(Some(c.user)),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    hooks::notify(
        s.clone(),
        c.tenant,
        None,
        hooks::Trigger::PostChangePassword,
        c.user,
        serde_json::json!({ "user": { "id": c.user }, "method": "self_service" }),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Self-service enrollment reuses the verified CONFIGURE_TOTP required action: the next page
/// load routes the browser through it and back to the console.
pub(crate) async fn start_totp(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    // A pending administrator assignment stays mandatory; only a fresh self-request is cancellable.
    db::raw("INSERT INTO user_required_actions(tenant_id,user_id,action,completed_at,user_requested) SELECT $1,$2,'CONFIGURE_TOTP',NULL,true WHERE NOT EXISTS(SELECT 1 FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND enabled) ON CONFLICT(tenant_id,user_id,action) DO UPDATE SET completed_at=NULL,user_requested=user_required_actions.user_requested OR user_required_actions.completed_at IS NOT NULL")
        .bind(c.tenant).bind(c.user).execute(&s.pool).await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}
pub(crate) async fn list_sessions(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<sessions::SessionSummary>>, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    Ok(Json(
        sessions::active(&s, c.tenant, c.user, &c.session).await?,
    ))
}
pub(crate) async fn end_session(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    let done = db::raw("DELETE FROM user_sessions WHERE id=$1 AND tenant_id=$2 AND user_id=$3")
        .bind(id)
        .bind(c.tenant)
        .bind(c.user)
        .execute(&s.pool)
        .await
        .map_err(db_error)?;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "session not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Whether the user keeps some way to sign in after removing one credential or link.
async fn other_sign_in_remains(
    s: &AppState,
    c: &Caller,
    without_link: Option<&str>,
    without_passkey: Option<Uuid>,
) -> Result<bool, ApiError> {
    let r = db::raw("SELECT EXISTS(SELECT 1 FROM user_credentials WHERE tenant_id=$1 AND user_id=$2) OR EXISTS(SELECT 1 FROM ldap_identity_links WHERE tenant_id=$1 AND user_id=$2) OR EXISTS(SELECT 1 FROM external_identity_links l JOIN external_identity_providers p ON p.id=l.provider_id WHERE l.tenant_id=$1 AND l.user_id=$2 AND p.alias IS DISTINCT FROM $3) OR EXISTS(SELECT 1 FROM passkey_credentials WHERE tenant_id=$1 AND user_id=$2 AND id IS DISTINCT FROM $4) AS remains")
        .bind(c.tenant).bind(c.user).bind(without_link).bind(without_passkey)
        .fetch_one(&s.pool).await.map_err(db_error)?;
    r.col("remains").map_err(db_error)
}
pub(crate) async fn unlink(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, alias)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    unlink_as(&s, &c, &alias).await?;
    Ok(StatusCode::NO_CONTENT)
}
/// Removes one identity-provider link; refused when it is the user's last way to sign in.
pub(crate) async fn unlink_as(s: &AppState, c: &Caller, alias: &str) -> Result<(), ApiError> {
    if !other_sign_in_remains(s, c, Some(alias), None).await? {
        return Err((
            StatusCode::CONFLICT,
            "set a password or add a passkey before removing your only sign-in method".into(),
        ));
    }
    let gone = db::raw("DELETE FROM external_identity_links l USING external_identity_providers p WHERE p.id=l.provider_id AND p.realm_id=$3 AND p.alias=$4 AND l.tenant_id=$1 AND l.user_id=$2 RETURNING p.id")
        .bind(c.tenant).bind(c.user).bind(c.realm).bind(alias)
        .fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "linked account not found".into()))?;
    let provider: Uuid = gone.col("id").map_err(db_error)?;
    audit_by(
        &s.pool,
        c,
        "account.identity_unlinked",
        c.user,
        serde_json::json!({"provider_id": provider}),
    )
    .await
}
pub(crate) async fn remove_passkey(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = caller(&s, &headers, &method, realm).await?;
    remove_passkey_as(&s, &c, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
/// Removes one passkey; refused when it is the user's last way to sign in.
pub(crate) async fn remove_passkey_as(s: &AppState, c: &Caller, id: Uuid) -> Result<(), ApiError> {
    if !other_sign_in_remains(s, c, None, Some(id)).await? {
        return Err((
            StatusCode::CONFLICT,
            "set a password before removing your only passkey".into(),
        ));
    }
    let done =
        db::raw("DELETE FROM passkey_credentials WHERE id=$1 AND tenant_id=$2 AND user_id=$3")
            .bind(id)
            .bind(c.tenant)
            .bind(c.user)
            .execute(&s.pool)
            .await
            .map_err(db_error)?;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "passkey not found".into()));
    }
    audit_by(
        &s.pool,
        c,
        "account.passkey_removed",
        c.user,
        serde_json::json!({"passkey_id": id}),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn console_paths_are_exact() {
        let realm = "6f1c2a8e-0000-4000-8000-000000000001";
        assert!(parse_path(&format!("/realms/{realm}/console/account")).is_some());
        assert!(parse_path(&format!("/realms/{realm}/console/admin")).is_some());
        for bad in [
            format!("/realms/{realm}/console/admin/"),
            format!("/realms/{realm}/console/admin?x=1"),
            format!("/realms/{realm}/console/root"),
            format!("/realms/{}/console/admin", realm.to_uppercase()),
            format!("/realms/{realm}/x/console/admin"),
            "/realms/not-a-uuid/console/admin".into(),
        ] {
            assert!(parse_path(&bad).is_none(), "{bad}");
        }
    }
}
