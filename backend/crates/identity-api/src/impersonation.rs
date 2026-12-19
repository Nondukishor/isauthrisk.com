//! Administrator impersonation (Keycloak IMPERSONATION).
//!
//! An administrator with `admin:users:impersonate` over a user, who outranks that user under
//! the same rules as every other user change, may start a browser session as that user. The
//! administrator's own session ends, as in Keycloak for the same realm. The new session:
//! - records `impersonator_id`, carries `amr: ["impersonation"]` and `acr` loa:1, so relying
//!   parties see it in the ID token;
//! - lasts at most `MAX_SECONDS` and cannot be refreshed past that;
//! - cannot change anything through the console, buyer or passkey APIs, so an impersonator
//!   cannot change the user's email, password or factors.
use crate::console::caller;
use crate::db::{self, RowExt};
use crate::*;
use axum::http::{HeaderValue, Method, header::SET_COOKIE};
use axum::response::{IntoResponse, Response};

pub(crate) const PERMISSION: &str = "admin:users:impersonate";
const MAX_SECONDS: f64 = 1800.0;

/// Fails when the session (stable `token_hash`) was started by impersonation.
pub(crate) async fn reject_impersonated(s: &AppState, session: &[u8]) -> Result<(), ApiError> {
    let impersonated = user_sessions::Entity::find()
        .filter(user_sessions::COLUMN.token_hash.eq(session.to_vec()))
        .filter(user_sessions::COLUMN.impersonator_id.is_not_null())
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if impersonated {
        return Err((
            StatusCode::FORBIDDEN,
            "not available while impersonating a user".into(),
        ));
    }
    Ok(())
}

#[derive(Serialize)]
struct Started {
    redirect: String,
    expires_in: u32,
}

pub(crate) async fn start(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, org, target)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    // Mutating method: `caller` checks the origin and refuses an impersonated session, so
    // impersonation cannot be chained.
    let c = caller(&s, &headers, &method, realm).await?;
    let acr = user_sessions::Entity::find()
        .filter(user_sessions::COLUMN.token_hash.eq(c.session.clone()))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .map(|row| row.acr);
    if acr.as_deref() != Some("urn:identity:loa:2") {
        return Err((StatusCode::FORBIDDEN, "step_up_required".into()));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    authz::lock_tenant_authz(&tx, c.tenant).await?;
    console_admin::manageable(&tx, &c, org, target, PERMISSION).await?;
    let target_row = db::raw(
        "SELECT u.username,
            EXISTS(SELECT 1 FROM user_required_actions a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.id
                   AND a.completed_at IS NULL) AS pending
         FROM users u WHERE u.tenant_id=$1 AND u.id=$2 AND u.realm_id=$3 AND u.enabled FOR UPDATE",
    )
    .bind(c.tenant)
    .bind(target)
    .bind(c.realm)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "user not found".into()))?;
    // Required actions (password update, factor enrollment, terms) belong to the user.
    if target_row.col::<bool>("pending").map_err(db_error)? {
        return Err((
            StatusCode::CONFLICT,
            "this user has pending required actions".into(),
        ));
    }
    let token = format!(
        "{}{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    db::raw(
        "INSERT INTO user_sessions(tenant_id,user_id,token_hash,expires_at,refresh_expires_at,amr,acr,impersonator_id)
         VALUES($1,$2,$3,now()+make_interval(secs=>$4),now()+make_interval(secs=>$4),'[\"impersonation\"]'::jsonb,
                'urn:identity:loa:1',$5)",
    )
    .bind(c.tenant)
    .bind(target)
    .bind(Sha256::digest(token.as_bytes()).to_vec())
    .bind(MAX_SECONDS)
    .bind(c.user)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    // The administrator's own session ends, so one browser never holds both identities.
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.token_hash.eq(c.session.clone()))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "user.impersonated",
        target,
        serde_json::json!({"organization_id": org, "max_seconds": MAX_SECONDS as u32}),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    let suffix = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let mut response = Json(Started {
        redirect: format!("/realms/{realm}/console/account"),
        expires_in: MAX_SECONDS as u32,
    })
    .into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "identity_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{suffix}",
            MAX_SECONDS as u32
        ))
        .map_err(|_| invalid("bad cookie"))?,
    );
    Ok(response)
}
