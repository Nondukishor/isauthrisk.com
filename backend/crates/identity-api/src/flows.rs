//! Authentication-flow policy and required-action enforcement. While any action is pending a
//! session cannot obtain an authorization code or tokens. Completion is recorded only by the
//! handler that verified it; there is no administrative "mark complete".
use crate::db::{self, DbPool, DbTx, RowExt};
use crate::*;
use argon2::PasswordHasher;
use axum::{
    extract::{Form, Query},
    http::{HeaderValue, header::SET_COOKIE},
    response::{Html, IntoResponse, Redirect, Response},
};
use identity_entity::{realm_authentication_policies, realm_forms, user_required_actions};
use rand::{RngCore, rngs::OsRng};

pub(crate) const LOA2: &str = "urn:identity:loa:2";
/// Execution order, following Keycloak's default required-action priorities.
/// Hosted forms come last: they collect details, they are not an authentication step.
const ORDER: [&str; 6] = [
    "TERMS_AND_CONDITIONS",
    "UPDATE_PASSWORD",
    "CONFIGURE_TOTP",
    "UPDATE_PROFILE",
    "VERIFY_EMAIL",
    forms::ACTION,
];

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub(crate) struct Policy {
    #[serde(default = "conditional")]
    pub otp: String,
    #[serde(default)]
    pub otp_roles: Vec<Uuid>,
    #[serde(default)]
    pub verify_email: bool,
    #[serde(default)]
    pub terms_required: bool,
    #[serde(default)]
    pub reset_password_allowed: bool,
    /// Passwordless sign-in by emailed code or link for authorization requests.
    #[serde(default)]
    pub passwordless_email: bool,
}
fn conditional() -> String {
    "conditional".into()
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            otp: conditional(),
            otp_roles: Vec::new(),
            verify_email: false,
            terms_required: false,
            reset_password_allowed: false,
            passwordless_email: false,
        }
    }
}
pub(crate) fn validate_policy(p: &Policy) -> Result<(), ApiError> {
    if !matches!(p.otp.as_str(), "conditional" | "required" | "role") {
        return Err(invalid("otp must be conditional, required or role"));
    }
    if p.otp_roles.len() > 50 || (p.otp == "role") == p.otp_roles.is_empty() {
        return Err(invalid(
            "otp_roles are required for, and only allowed with, otp=role",
        ));
    }
    Ok(())
}
pub(crate) async fn policy(pool: &DbPool, realm: Uuid) -> Result<Policy, ApiError> {
    let Some(r) = realm_authentication_policies::Entity::find_by_id(realm)
        .one(pool)
        .await
        .map_err(db_error)?
    else {
        return Ok(Policy::default());
    };
    Ok(Policy {
        otp: r.otp,
        otp_roles: r.otp_roles,
        verify_email: r.verify_email,
        terms_required: r.terms_required,
        reset_password_allowed: r.reset_password_allowed,
        passwordless_email: r.passwordless_email,
    })
}
async fn realm_tenant(pool: &DbPool, realm: Uuid) -> Result<Uuid, ApiError> {
    realms::Entity::find_by_id(realm)
        .one(pool)
        .await
        .map_err(db_error)?
        .map(|r| r.tenant_id)
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))
}
pub(crate) async fn get_policy(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Policy>, ApiError> {
    realm_tenant(&s.pool, realm).await?;
    Ok(Json(policy(&s.pool, realm).await?))
}
pub(crate) async fn put_policy(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(mut p): Json<Policy>,
) -> Result<StatusCode, ApiError> {
    validate_policy(&p)?;
    p.otp_roles.sort();
    p.otp_roles.dedup();
    let tenant = realm_tenant(&s.pool, realm).await?;
    let found: i64 = db::raw("SELECT count(*) AS n FROM roles WHERE tenant_id=$1 AND id=ANY($2)")
        .bind(tenant)
        .bind(&p.otp_roles)
        .fetch_one(&s.pool)
        .await
        .map_err(db_error)?
        .col("n")
        .map_err(db_error)?;
    if found != p.otp_roles.len() as i64 {
        return Err(invalid("otp_roles must be roles of the realm's tenant"));
    }
    db::raw("INSERT INTO realm_authentication_policies(realm_id,otp,otp_roles,verify_email,terms_required,reset_password_allowed,passwordless_email) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(realm_id) DO UPDATE SET otp=EXCLUDED.otp,otp_roles=EXCLUDED.otp_roles,verify_email=EXCLUDED.verify_email,terms_required=EXCLUDED.terms_required,reset_password_allowed=EXCLUDED.reset_password_allowed,passwordless_email=EXCLUDED.passwordless_email,updated_at=now()")
        .bind(realm).bind(&p.otp).bind(&p.otp_roles).bind(p.verify_email).bind(p.terms_required).bind(p.reset_password_allowed).bind(p.passwordless_email)
        .execute(&s.pool).await.map_err(db_error)?;
    audit(
        &s.pool,
        tenant,
        "realm.authentication_policy.updated",
        realm,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn valid_email(v: &str) -> bool {
    v.len() <= 254 && v.parse::<lettre::Address>().is_ok()
}
/// Trimmed optional display name; `Err` for over-long or control characters.
pub(crate) fn clean_name(v: Option<&str>) -> Result<Option<String>, ApiError> {
    let v = v.map(str::trim).filter(|v| !v.is_empty());
    if v.is_some_and(|v| v.chars().count() > 100 || v.chars().any(char::is_control)) {
        return Err(invalid("invalid name"));
    }
    Ok(v.map(str::to_owned))
}
#[derive(Deserialize)]
pub(crate) struct Profile {
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
}
/// Administrative profile update. Changing the address clears verification; this endpoint
/// cannot mark an address verified.
pub(crate) async fn put_profile(
    Path((tenant, user)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(p): Json<Profile>,
) -> Result<StatusCode, ApiError> {
    let email = p.email.as_deref().map(str::trim).filter(|v| !v.is_empty());
    if email.is_some_and(|e| !valid_email(e)) {
        return Err(invalid("invalid email address"));
    }
    let first = clean_name(p.first_name.as_deref())?;
    let last = clean_name(p.last_name.as_deref())?;
    store_profile(&s.pool, tenant, user, email, first, last).await
}
pub(crate) async fn store_profile(
    pool: &DbPool,
    tenant: Uuid,
    user: Uuid,
    email: Option<&str>,
    first: Option<String>,
    last: Option<String>,
) -> Result<StatusCode, ApiError> {
    let done = db::raw("UPDATE users SET email_verified=(email_verified AND lower(email) IS NOT DISTINCT FROM lower($3)),email=$3,first_name=$4,last_name=$5 WHERE tenant_id=$1 AND id=$2")
        .bind(tenant).bind(user).bind(email).bind(first).bind(last)
        .execute(pool).await.map_err(|e| match db_error(e) {
            (StatusCode::CONFLICT, _) => (StatusCode::CONFLICT, "email address already in use".into()),
            other => other,
        })?;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, PartialEq)]
pub(crate) enum Gate {
    Open,
    /// The policy requires OTP and the user has it: re-authenticate with it.
    StepUp,
    Actions(Vec<&'static str>),
}
struct UserState {
    has_email: bool,
    email_verified: bool,
    totp: bool,
    terms_accepted: bool,
    has_role: bool,
    form_pending: bool,
    stored: Vec<String>,
}
fn evaluate(p: &Policy, u: &UserState, acr: &str) -> Gate {
    let mut need: Vec<&str> = u.stored.iter().map(String::as_str).collect();
    let otp_needed = p.otp == "required" || (p.otp == "role" && u.has_role);
    if otp_needed && acr != LOA2 {
        if u.totp {
            return Gate::StepUp;
        }
        need.push("CONFIGURE_TOTP");
    }
    if p.verify_email && !u.email_verified {
        need.push("VERIFY_EMAIL");
    }
    if need.contains(&"VERIFY_EMAIL") && !u.has_email {
        need.push("UPDATE_PROFILE");
    }
    if p.terms_required && !u.terms_accepted {
        need.push("TERMS_AND_CONDITIONS");
    }
    if u.form_pending {
        need.push(forms::ACTION);
    }
    let ordered: Vec<&'static str> = ORDER.into_iter().filter(|a| need.contains(a)).collect();
    if ordered.is_empty() {
        Gate::Open
    } else {
        Gate::Actions(ordered)
    }
}
/// The single decision used before authorization codes and token grants.
pub(crate) async fn gate(
    pool: &DbPool,
    realm: Uuid,
    tenant: Uuid,
    user: Uuid,
    acr: &str,
) -> Result<Gate, ApiError> {
    let p = policy(pool, realm).await?;
    let roles: &[Uuid] = if p.otp == "role" { &p.otp_roles } else { &[] };
    let r = db::raw(&format!("SELECT u.email IS NOT NULL AS has_email,u.email_verified,EXISTS(SELECT 1 FROM user_totp t WHERE t.tenant_id=u.tenant_id AND t.user_id=u.id AND t.enabled) AS totp,EXISTS(SELECT 1 FROM user_required_actions a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.id AND a.action='TERMS_AND_CONDITIONS' AND a.completed_at IS NOT NULL) AS terms_accepted,ARRAY(SELECT a.action::text FROM user_required_actions a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.id AND a.completed_at IS NULL) AS stored,EXISTS(SELECT 1 FROM unnest($3::uuid[]) AS r(id) WHERE user_has_role(u.tenant_id,u.id,r.id)) AS has_role,EXISTS(SELECT 1 FROM realm_forms f WHERE f.tenant_id=u.tenant_id AND f.realm_id=$4 AND {}) AS form_pending FROM users u WHERE u.tenant_id=$1 AND u.id=$2 AND u.enabled", forms::UNANSWERED))
        .bind(tenant).bind(user).bind(roles).bind(realm).fetch_optional(pool).await.map_err(db_error)?
        .ok_or((StatusCode::UNAUTHORIZED, "login_required".into()))?;
    let state = UserState {
        has_email: r.col("has_email").map_err(db_error)?,
        email_verified: r.col("email_verified").map_err(db_error)?,
        totp: r.col("totp").map_err(db_error)?,
        terms_accepted: r.col("terms_accepted").map_err(db_error)?,
        has_role: r.col("has_role").map_err(db_error)?,
        form_pending: r.col("form_pending").map_err(db_error)?,
        stored: r.col("stored").map_err(db_error)?,
    };
    Ok(evaluate(&p, &state, acr))
}

/// Gate check supporting session-only transient brokered identities (`KC-TRANSIENT-USERS`).
/// Transient sessions have no stored account, so if the realm demands persistent TOTP,
/// verified email, terms acceptance, or a hosted form, access fails closed.
pub(crate) async fn gate_for_session(
    pool: &DbPool,
    realm: Uuid,
    tenant: Uuid,
    user: Uuid,
    session_hash: &[u8],
    acr: &str,
) -> Result<Gate, ApiError> {
    if crate::transient::session_claims(pool, session_hash)
        .await?
        .is_some()
    {
        let p = policy(pool, realm).await?;
        let has_form = realm_forms::Entity::find()
            .filter(realm_forms::COLUMN.tenant_id.eq(tenant))
            .filter(realm_forms::COLUMN.realm_id.eq(realm))
            .filter(realm_forms::COLUMN.enabled.eq(true))
            .one(pool)
            .await
            .map_err(db_error)?
            .is_some();
        let state = UserState {
            has_email: false,
            email_verified: false,
            totp: false,
            terms_accepted: false,
            has_role: false,
            form_pending: has_form,
            stored: Vec::new(),
        };
        return match evaluate(&p, &state, acr) {
            Gate::Open => Ok(Gate::Open),
            _ => Err((StatusCode::FORBIDDEN, "interaction_required".into())),
        };
    }
    gate(pool, realm, tenant, user, acr).await
}

pub(crate) fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='referrer' content='same-origin'><meta name='viewport' content='width=device-width,initial-scale=1'><title>{t}</title></head><body><main><h1>{t}</h1>{body}</main></body></html>",
        t = browser::esc(title)
    ))
}
pub(crate) fn random_token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}
pub(crate) fn valid_token(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn realm_of(return_to: &str) -> Result<Uuid, ApiError> {
    if !browser::valid_return(return_to) {
        return Err(invalid("invalid return URL"));
    }
    if let Some(value) = return_to.strip_prefix("/dashboard?realm=") {
        return Uuid::parse_str(value).map_err(|_| invalid("invalid realm"));
    }
    return_to
        .split('/')
        .nth(2)
        .and_then(|v| Uuid::parse_str(v).ok())
        .ok_or(invalid("invalid realm"))
}
pub(crate) fn hash_password(password: &str) -> Result<String, ApiError> {
    if password.len() < 12 || password.len() > 1024 {
        return Err(invalid("password must be 12-1024 bytes"));
    }
    Argon2::default()
        .hash_password(
            password.as_bytes(),
            &password_hash::SaltString::generate(&mut password_hash::rand_core::OsRng),
        )
        .map(|h| h.to_string())
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "password hashing failed".into(),
            )
        })
}
pub(crate) async fn directory_managed(
    pool: &DbPool,
    tenant: Uuid,
    user: Uuid,
) -> Result<bool, ApiError> {
    Ok(ldap_identity_links::Entity::find()
        .filter(ldap_identity_links::COLUMN.tenant_id.eq(tenant))
        .filter(ldap_identity_links::COLUMN.user_id.eq(user))
        .one(pool)
        .await
        .map_err(db_error)?
        .is_some())
}
/// Whether the pending action was started by the user rather than assigned to them.
async fn self_requested(
    pool: &DbPool,
    tenant: Uuid,
    user: Uuid,
    action: &str,
) -> Result<bool, ApiError> {
    Ok(user_required_actions::Entity::find()
        .filter(user_required_actions::COLUMN.tenant_id.eq(tenant))
        .filter(user_required_actions::COLUMN.user_id.eq(user))
        .filter(user_required_actions::COLUMN.action.eq(action))
        .filter(user_required_actions::COLUMN.completed_at.is_null())
        .filter(user_required_actions::COLUMN.user_requested.eq(true))
        .one(pool)
        .await
        .map_err(db_error)?
        .is_some())
}
async fn cancel_self_requested(pool: &DbPool, c: &Ctx, action: &str) -> Result<(), ApiError> {
    let tx = pool.begin().await.map_err(db_error)?;
    let removed = user_required_actions::Entity::delete_many()
        .filter(user_required_actions::COLUMN.tenant_id.eq(c.tenant))
        .filter(user_required_actions::COLUMN.user_id.eq(c.user))
        .filter(user_required_actions::COLUMN.action.eq(action))
        .filter(user_required_actions::COLUMN.completed_at.is_null())
        .filter(user_required_actions::COLUMN.user_requested.eq(true))
        .exec(&tx)
        .await
        .map_err(db_error)?
        .rows_affected;
    if removed == 0 {
        return Err((
            StatusCode::FORBIDDEN,
            "this action cannot be cancelled".into(),
        ));
    }
    user_totp::Entity::delete_many()
        .filter(user_totp::COLUMN.tenant_id.eq(c.tenant))
        .filter(user_totp::COLUMN.user_id.eq(c.user))
        .filter(user_totp::COLUMN.enabled.eq(false))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(c.tenant),
        actor_kind: Set("user".to_owned()),
        actor_id: Set(Some(c.user)),
        action: Set("required_action.cancelled".to_owned()),
        resource_id: Set(Some(c.user)),
        details: Set(serde_json::json!({ "action": action })),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(())
}
async fn complete(tx: &DbTx, tenant: Uuid, user: Uuid, action: &str) -> Result<(), ApiError> {
    db::raw("UPDATE user_required_actions SET completed_at=now() WHERE tenant_id=$1 AND user_id=$2 AND action=$3 AND completed_at IS NULL")
        .bind(tenant).bind(user).bind(action).execute(tx).await.map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("user".to_owned()),
        actor_id: Set(Some(user)),
        action: Set("required_action.completed".to_owned()),
        resource_id: Set(Some(user)),
        details: Set(serde_json::json!({ "action": action })),
        ..Default::default()
    })
    .exec_without_returning(tx)
    .await
    .map_err(db_error)?;
    Ok(())
}

pub(crate) struct Ctx {
    pub(crate) tenant: Uuid,
    pub(crate) user: Uuid,
    pub(crate) session: Vec<u8>,
    pub(crate) acr: String,
    pub(crate) realm: Uuid,
}
pub(crate) async fn context(
    s: &AppState,
    headers: &HeaderMap,
    realm: Uuid,
) -> Result<Ctx, ApiError> {
    let (tenant, user, session, _) = browser::browser_identity(s, headers).await?;
    // A normal directory account may only enter flows for its own environment.
    // The workspace operator is the one exception: its Development-granted
    // subscription permission can span realms in the same workspace.
    let acr: String = db::raw("SELECT ss.acr FROM user_sessions ss JOIN users u ON u.tenant_id=ss.tenant_id AND u.id=ss.user_id AND u.realm_id=ss.realm_id AND u.enabled JOIN realms r ON r.tenant_id=ss.tenant_id AND r.id=$2 AND r.enabled WHERE ss.token_hash=$1 AND (ss.realm_id=r.id OR EXISTS (SELECT 1 FROM workspace_operator_permissions(ss.tenant_id,ss.user_id,r.workspace_id)))")
        .bind(&session).bind(realm).fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or((StatusCode::FORBIDDEN, "realm mismatch".into()))?
        .col("acr").map_err(db_error)?;
    Ok(Ctx {
        tenant,
        user,
        session,
        acr,
        realm,
    })
}
pub(crate) fn actions_url(return_to: &str) -> String {
    format!(
        "/browser/required-actions?return_to={}",
        urlencoding::encode(return_to)
    )
}
pub(crate) fn step_up_url(return_to: &str) -> String {
    format!(
        "/browser/step-up?return_to={}",
        urlencoding::encode(return_to)
    )
}
pub(crate) fn actions_redirect(return_to: &str) -> Redirect {
    Redirect::to(&actions_url(return_to))
}

#[derive(Deserialize)]
pub(crate) struct ReturnQuery {
    return_to: String,
}
pub(crate) async fn actions_page(
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<ReturnQuery>,
) -> Result<Response, ApiError> {
    let c = context(&s, &headers, realm_of(&q.return_to)?).await?;
    let action = match gate(&s.pool, c.realm, c.tenant, c.user, &c.acr).await? {
        Gate::Open => return Ok(screen::redirect(&headers, &q.return_to)),
        Gate::StepUp => return Ok(screen::redirect(&headers, &step_up_url(&q.return_to))),
        Gate::Actions(list) => list[0],
    };
    // Every branch builds the same CSRF-bound form; only its intro and inputs differ.
    let csrf = random_token();
    let form = screen::Form::post("/browser/required-actions")
        .hidden("csrf", csrf.clone())
        .hidden("action", action);
    let page = match action {
        forms::ACTION => {
            let Some(pending) = forms::pending(&s.pool, c.tenant, c.realm, c.user).await? else {
                return Ok(screen::redirect(&headers, &actions_url(&q.return_to)));
            };
            let mut page = screen::Screen::new(pending.name.clone()).page_type("update-profile");
            if !pending.description.is_empty() {
                page = page.text(pending.description.clone());
            }
            page.form(forms::fill(form, &pending).submit("Continue"))
        }
        "UPDATE_PASSWORD" => {
            if directory_managed(&s.pool, c.tenant, c.user).await? {
                let err_screen = screen::themed(
                    &s,
                    c.tenant,
                    c.realm,
                    &q.return_to,
                    screen::Screen::new("Password change required")
                        .page_type("error")
                        .text("Your password is managed by your organization's directory. Ask your administrator to complete this change."),
                )
                .await?;
                return Ok(screen::respond(&headers, StatusCode::CONFLICT, err_screen));
            }
            let minimum = security_policy::load(&s.pool, c.tenant)
                .await?
                .password_min_bytes as usize;
            let password = |name: &str, label: &str| {
                screen::Field::new(name, label, "password")
                    .required()
                    .length(Some(minimum), 1024)
                    .autocomplete("new-password")
            };
            screen::Screen::new("Update password")
                .page_type("reset")
                .text(format!(
                    "You need to change your password to continue. Use at least {minimum} bytes."
                ))
                .form(
                    form.field(password("password", "New password"))
                        .field(password("password_confirm", "Confirm password"))
                        .submit("Change password"),
                )
        }
        "CONFIGURE_TOTP" => {
            let Some(secret) = pending_totp(&s, c.tenant, c.user).await? else {
                let tx = s.pool.begin().await.map_err(db_error)?;
                complete(&tx, c.tenant, c.user, action).await?;
                tx.commit().await.map_err(db_error)?;
                return Ok(screen::redirect(&headers, &actions_url(&q.return_to)));
            };
            let mut form = form
                .field(
                    screen::Field::new("code", "Code", "text")
                        .required()
                        .numeric()
                        .pattern("[0-9]{6}")
                        .length(None, 6)
                        .autocomplete("one-time-code"),
                )
                .submit("Verify");
            if self_requested(&s.pool, c.tenant, c.user, action).await? {
                form = form.escape("Cancel setup", "cancel");
            }
            screen::Screen::new("Set up two-factor authentication")
                .page_type("otp")
                .text("Your account requires an authenticator app. Add this key, then enter the 6-digit code it shows.")
                .code("Key", secret.clone())
                .code("Setup URI", format!("otpauth://totp/Identity?secret={secret}&issuer=Identity&algorithm=SHA1&digits=6&period=30"))
                .form(form)
        }
        "UPDATE_PROFILE" => {
            let r = users::Entity::find()
                .filter(users::COLUMN.tenant_id.eq(c.tenant))
                .filter(users::COLUMN.id.eq(c.user))
                .one(&s.pool)
                .await
                .map_err(db_error)?
                .ok_or_else(|| db_error(DbErr::RecordNotFound("user".into())))?;
            screen::Screen::new("Update profile")
                .page_type("update-profile")
                .text("Please review your profile.")
                .form(
                    form.field(
                        screen::Field::new("email", "Email", "email")
                            .required()
                            .length(None, 254)
                            .value(r.email.unwrap_or_default())
                            .autocomplete("email"),
                    )
                    .field(
                        screen::Field::new("first_name", "First name", "text")
                            .length(None, 100)
                            .value(r.first_name.unwrap_or_default())
                            .autocomplete("given-name"),
                    )
                    .field(
                        screen::Field::new("last_name", "Last name", "text")
                            .length(None, 100)
                            .value(r.last_name.unwrap_or_default())
                            .autocomplete("family-name"),
                    )
                    .submit("Save"),
                )
        }
        "VERIFY_EMAIL" => {
            let email = users::Entity::find()
                .filter(users::COLUMN.tenant_id.eq(c.tenant))
                .filter(users::COLUMN.id.eq(c.user))
                .filter(users::COLUMN.email.is_not_null())
                .one(&s.pool)
                .await
                .map_err(db_error)?
                .and_then(|u| u.email)
                .ok_or_else(|| db_error(DbErr::RecordNotFound("user".into())))?;
            crate::recovery::send_verification(
                &s,
                (c.tenant, c.user, c.realm),
                &email,
                &q.return_to,
                300,
            )
            .await?;
            screen::Screen::new("Verify your email")
                .page_type("info")
                .text(format!(
                    "We sent a verification link to {email}. Open it to continue, then return here."
                ))
                .form(form.hidden("decision", "resend").submit("Resend email"))
                .link("I have verified my email", actions_url(&q.return_to))
        }
        "TERMS_AND_CONDITIONS" => screen::Screen::new("Terms and conditions")
            .page_type("terms")
            .text("You must accept the terms and conditions of this service to continue.")
            .form(
                form.decision("Accept", "accept")
                    .decision("Decline", "decline"),
            ),
        _ => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "unsupported action".into(),
            ));
        }
    };
    let page = screen::themed(&s, c.tenant, c.realm, &q.return_to, page).await?;
    db::raw("INSERT INTO required_action_forms(token_hash,session_hash,action,realm_id,return_to) VALUES($1,$2,$3,$4,$5)")
        .bind(Sha256::digest(csrf.as_bytes()).to_vec()).bind(&c.session).bind(action).bind(c.realm).bind(&q.return_to)
        .execute(&s.pool).await.map_err(db_error)?;
    Ok(screen::show(&headers, page))
}
/// Returns the unconfirmed enrollment secret, creating one if needed. `None` when the user
/// already has an enabled authenticator.
async fn pending_totp(s: &AppState, tenant: Uuid, user: Uuid) -> Result<Option<String>, ApiError> {
    let row =
        db::raw("SELECT enabled,seed_encrypted FROM user_totp WHERE tenant_id=$1 AND user_id=$2")
            .bind(tenant)
            .bind(user)
            .fetch_optional(&s.pool)
            .await
            .map_err(db_error)?;
    if let Some(r) = &row {
        if r.col::<bool>("enabled").map_err(db_error)? {
            return Ok(None);
        }
        let seed = mfa::unseal(&r.col::<Vec<u8>>("seed_encrypted").map_err(db_error)?)?;
        return Ok(Some(data_encoding::BASE32_NOPAD.encode(&seed)));
    }
    let mut seed = [0u8; 20];
    OsRng.fill_bytes(&mut seed);
    db::raw("INSERT INTO user_totp(tenant_id,user_id,seed_encrypted,enabled,last_counter) VALUES($1,$2,$3,false,-1) ON CONFLICT(tenant_id,user_id) DO NOTHING")
        .bind(tenant).bind(user).bind(mfa::seal(&seed)?).execute(&s.pool).await.map_err(db_error)?;
    Box::pin(pending_totp(s, tenant, user)).await
}

#[derive(Deserialize)]
pub(crate) struct ActionForm {
    csrf: String,
    action: String,
    password: Option<String>,
    password_confirm: Option<String>,
    code: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    decision: Option<String>,
    /// Hosted-form inputs (`form_id`, `form_version`, `f_<key>`); read only by `forms`.
    #[serde(flatten)]
    extra: std::collections::HashMap<String, String>,
}
pub(crate) async fn actions_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(f): Form<ActionForm>,
) -> Result<Response, ApiError> {
    if !browser::origin_ok(&headers) || !valid_token(&f.csrf) {
        return Err((StatusCode::FORBIDDEN, "invalid request".into()));
    }
    let (_, _, session, _) = browser::browser_identity(&s, &headers).await?;
    let form = db::raw("DELETE FROM required_action_forms WHERE token_hash=$1 AND session_hash=$2 AND action=$3 AND expires_at>now() RETURNING realm_id,return_to")
        .bind(Sha256::digest(f.csrf.as_bytes()).to_vec()).bind(&session).bind(&f.action)
        .fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or((StatusCode::FORBIDDEN, "form expired; reload the page".into()))?;
    let return_to: String = form.col("return_to").map_err(db_error)?;
    let c = context(&s, &headers, form.col("realm_id").map_err(db_error)?).await?;
    let pending = match gate(&s.pool, c.realm, c.tenant, c.user, &c.acr).await? {
        Gate::Actions(list) => list,
        _ => Vec::new(),
    };
    let next = actions_redirect(&return_to).into_response();
    if f.action == "CONFIGURE_TOTP" && f.decision.as_deref() == Some("cancel") {
        // Removes only the user's own request; the gate re-applies any policy requirement.
        cancel_self_requested(&s.pool, &c, "CONFIGURE_TOTP").await?;
        return Ok(next);
    }
    if !pending.contains(&f.action.as_str()) {
        return Ok(next);
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    match f.action.as_str() {
        "UPDATE_PASSWORD" => {
            let password = f.password.as_deref().unwrap_or_default();
            if Some(password) != f.password_confirm.as_deref() {
                return Err(invalid("passwords do not match"));
            }
            if directory_managed(&s.pool, c.tenant, c.user).await? {
                return Err((
                    StatusCode::CONFLICT,
                    "password is managed by the directory".into(),
                ));
            }
            security_policy::check_password(
                &s.pool,
                c.tenant,
                Some(c.user),
                security_policy::PasswordSource::RequiredAction,
                password,
            )
            .await?;
            let hash = hash_password(password)?;
            db::raw("INSERT INTO user_credentials(tenant_id,user_id,password_hash) SELECT $1,u.id,$3 FROM users u WHERE u.tenant_id=$1 AND u.id=$2 FOR UPDATE OF u ON CONFLICT(tenant_id,user_id) DO UPDATE SET password_hash=EXCLUDED.password_hash,updated_at=now()")
                .bind(c.tenant).bind(c.user).bind(hash).execute(&tx).await.map_err(db_error)?;
            db::raw("DELETE FROM mfa_pending WHERE tenant_id=$1 AND user_id=$2")
                .bind(c.tenant)
                .bind(c.user)
                .execute(&tx)
                .await
                .map_err(db_error)?;
            end_other_sessions(&tx, &c).await?;
            db::raw("DELETE FROM action_tokens WHERE tenant_id=$1 AND user_id=$2 AND kind='reset_password'")
                .bind(c.tenant).bind(c.user).execute(&tx).await.map_err(db_error)?;
        }
        "CONFIGURE_TOTP" => {
            let row = db::raw("SELECT seed_encrypted,last_counter FROM user_totp WHERE tenant_id=$1 AND user_id=$2 AND NOT enabled FOR UPDATE")
                .bind(c.tenant).bind(c.user).fetch_optional(&tx).await.map_err(db_error)?
                .ok_or(invalid("no pending authenticator enrollment"))?;
            let seed = mfa::unseal(&row.col::<Vec<u8>>("seed_encrypted").map_err(db_error)?)?;
            let counter = mfa::matching_counter(
                &seed,
                f.code.as_deref().unwrap_or_default(),
                row.col("last_counter").map_err(db_error)?,
            )
            .ok_or((StatusCode::UNAUTHORIZED, "invalid code".into()))?;
            db::raw("UPDATE user_totp SET enabled=true,last_counter=$3 WHERE tenant_id=$1 AND user_id=$2")
                .bind(c.tenant).bind(c.user).bind(counter).execute(&tx).await.map_err(db_error)?;
            end_other_sessions(&tx, &c).await?;
        }
        "UPDATE_PROFILE" => {
            let email = f
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| valid_email(e))
                .ok_or(invalid("a valid email address is required"))?;
            let first = clean_name(f.first_name.as_deref())?;
            let last = clean_name(f.last_name.as_deref())?;
            store_profile(&s.pool, c.tenant, c.user, Some(email), first, last).await?;
        }
        "VERIFY_EMAIL" => {
            let email: String = db::raw(
                "SELECT email FROM users WHERE tenant_id=$1 AND id=$2 AND email IS NOT NULL",
            )
            .bind(c.tenant)
            .bind(c.user)
            .fetch_one(&s.pool)
            .await
            .map_err(db_error)?
            .col("email")
            .map_err(db_error)?;
            crate::recovery::send_verification(
                &s,
                (c.tenant, c.user, c.realm),
                &email,
                &return_to,
                60,
            )
            .await?;
            return Ok(next);
        }
        "TERMS_AND_CONDITIONS" => match f.decision.as_deref() {
            Some("accept") => {
                db::raw("INSERT INTO user_required_actions(tenant_id,user_id,action,completed_at) VALUES($1,$2,'TERMS_AND_CONDITIONS',now()) ON CONFLICT(tenant_id,user_id,action) DO UPDATE SET completed_at=now()")
                    .bind(c.tenant).bind(c.user).execute(&tx).await.map_err(db_error)?;
            }
            Some("decline") => {
                db::raw("DELETE FROM user_sessions WHERE token_hash=$1")
                    .bind(&c.session)
                    .execute(&tx)
                    .await
                    .map_err(db_error)?;
                tx.commit().await.map_err(db_error)?;
                let secure = if browser::secure_cookie() {
                    "; Secure"
                } else {
                    ""
                };
                let mut response = Redirect::to("/browser/denied").into_response();
                response.headers_mut().insert(
                    SET_COOKIE,
                    HeaderValue::from_str(&format!(
                        "identity_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"
                    ))
                    .map_err(|_| invalid("cookie"))?,
                );
                return Ok(response);
            }
            _ => return Err(invalid("invalid decision")),
        },
        forms::ACTION => {
            let Some(form) = forms::pending(&s.pool, c.tenant, c.realm, c.user).await? else {
                return Ok(next);
            };
            // The page was rendered from another form or version: show the current one.
            if f.extra.get("form_id") != Some(&form.id.to_string())
                || f.extra.get("form_version") != Some(&form.version.to_string())
            {
                return Ok(next);
            }
            let answers = forms::answers(&form.fields, &f.extra).map_err(|label| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("\"{label}\" is missing or not valid"),
                )
            })?;
            forms::submit(&tx, c.tenant, c.user, &form, answers).await?;
        }
        _ => return Err(invalid("unsupported action")),
    }
    complete(&tx, c.tenant, c.user, &f.action).await?;
    tx.commit().await.map_err(db_error)?;
    if f.action == "UPDATE_PASSWORD" {
        hooks::notify(
            s.clone(),
            c.tenant,
            None,
            hooks::Trigger::PostChangePassword,
            c.user,
            serde_json::json!({ "user": { "id": c.user }, "method": "required_action" }),
        );
    }
    Ok(next)
}
async fn end_other_sessions(tx: &DbTx, c: &Ctx) -> Result<(), ApiError> {
    db::raw("DELETE FROM user_sessions WHERE tenant_id=$1 AND user_id=$2 AND token_hash<>$3")
        .bind(c.tenant)
        .bind(c.user)
        .bind(&c.session)
        .execute(tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state() -> UserState {
        UserState {
            has_email: true,
            email_verified: true,
            totp: false,
            terms_accepted: true,
            has_role: false,
            form_pending: false,
            stored: Vec::new(),
        }
    }
    #[test]
    fn flows_default_policy_is_open() {
        assert_eq!(
            evaluate(&Policy::default(), &state(), "urn:identity:loa:1"),
            Gate::Open
        );
    }
    #[test]
    fn flows_conditional_otp() {
        let required = Policy {
            otp: "required".into(),
            ..Policy::default()
        };
        assert_eq!(
            evaluate(&required, &state(), "urn:identity:loa:1"),
            Gate::Actions(vec!["CONFIGURE_TOTP"])
        );
        let enrolled = UserState {
            totp: true,
            ..state()
        };
        assert_eq!(
            evaluate(&required, &enrolled, "urn:identity:loa:1"),
            Gate::StepUp
        );
        assert_eq!(evaluate(&required, &enrolled, LOA2), Gate::Open);
        let by_role = Policy {
            otp: "role".into(),
            otp_roles: vec![Uuid::nil()],
            ..Policy::default()
        };
        assert_eq!(
            evaluate(&by_role, &state(), "urn:identity:loa:1"),
            Gate::Open
        );
        let holder = UserState {
            has_role: true,
            ..state()
        };
        assert_eq!(
            evaluate(&by_role, &holder, "urn:identity:loa:1"),
            Gate::Actions(vec!["CONFIGURE_TOTP"])
        );
    }
    #[test]
    fn flows_actions_are_ordered_and_profile_precedes_verification() {
        let p = Policy {
            verify_email: true,
            terms_required: true,
            ..Policy::default()
        };
        let u = UserState {
            has_email: false,
            email_verified: false,
            terms_accepted: false,
            stored: vec!["UPDATE_PASSWORD".into()],
            ..state()
        };
        assert_eq!(
            evaluate(&p, &u, LOA2),
            Gate::Actions(vec![
                "TERMS_AND_CONDITIONS",
                "UPDATE_PASSWORD",
                "UPDATE_PROFILE",
                "VERIFY_EMAIL"
            ])
        );
    }
    #[test]
    fn flows_pending_form_is_the_last_action() {
        let u = UserState {
            form_pending: true,
            stored: vec!["UPDATE_PROFILE".into()],
            ..state()
        };
        assert_eq!(
            evaluate(&Policy::default(), &u, LOA2),
            Gate::Actions(vec!["UPDATE_PROFILE", forms::ACTION])
        );
    }
    #[test]
    fn flows_policy_validation() {
        assert!(validate_policy(&Policy::default()).is_ok());
        assert!(
            validate_policy(&Policy {
                otp: "sometimes".into(),
                ..Policy::default()
            })
            .is_err()
        );
        assert!(
            validate_policy(&Policy {
                otp: "role".into(),
                ..Policy::default()
            })
            .is_err()
        );
        assert!(
            validate_policy(&Policy {
                otp_roles: vec![Uuid::nil()],
                ..Policy::default()
            })
            .is_err()
        );
    }
    #[test]
    fn flows_input_validation() {
        assert!(valid_email("user@example.test"));
        assert!(!valid_email("user@@example.test") && !valid_email("a b@example.test"));
        assert!(!valid_email("user@example.test\r\nBcc: x@evil.test"));
        assert!(clean_name(Some("  Ada ")).unwrap().as_deref() == Some("Ada"));
        assert!(clean_name(Some("A\u{7}")).is_err());
        assert!(valid_token(&random_token()) && !valid_token(&"A".repeat(64)));
    }
}
