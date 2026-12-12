//! CIBA poll-only, explicit browser authentication channel approved by the owner.
use crate::db::{self, RowExt};
use crate::*;
use axum::{extract::Form, response::Response};
use serde_json::json;
#[derive(Deserialize)]
pub(super) struct Start {
    client_id: String,
    client_secret: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
    scope: String,
    login_hint: Option<String>,
    login_hint_token: Option<String>,
    id_token_hint: Option<String>,
    binding_message: String,
    requested_expiry: Option<u32>,
    acr_values: Option<String>,
    client_notification_token: Option<String>,
    request: Option<String>,
}
fn error(code: &'static str) -> ApiError {
    (StatusCode::BAD_REQUEST, code.into())
}
pub(super) async fn start(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<Start>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let client = device::client(
        &s,
        realm,
        &q.client_id,
        &headers,
        oauth::ClientAuth {
            secret: q.client_secret.as_deref(),
            assertion_type: q.client_assertion_type.as_deref(),
            assertion: q.client_assertion.as_deref(),
        },
        true,
    )
    .await?;
    if q.request.is_some()
        || q.login_hint_token.is_some()
        || q.id_token_hint.is_some()
        || q.client_notification_token.is_some()
        || q.acr_values
            .as_deref()
            .is_some_and(|v| v != "urn:identity:loa:2")
    {
        return Err(error("invalid_request"));
    }
    let user = q
        .login_hint
        .as_deref()
        .and_then(|v| v.strip_prefix("sub:"))
        .and_then(|v| Uuid::parse_str(v).ok())
        .ok_or(error("unknown_user_id"))?;
    if q.binding_message.is_empty()
        || q.binding_message.len() > 32
        || !q
            .binding_message
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b' ' || c == b'-')
    {
        return Err(error("invalid_binding_message"));
    }
    let lifetime = q.requested_expiry.unwrap_or(300);
    if lifetime == 0 || lifetime > 600 || !oauth::scope_ok(&q.scope) {
        return Err(error("invalid_request"));
    }
    let tenant: Uuid = client.col("tenant_id").map_err(db_error)?;
    let exists: bool =
        db::raw("SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2 AND enabled)")
            .bind(tenant)
            .bind(user)
            .fetch_scalar_one(&s.pool)
            .await
            .map_err(db_error)?;
    if !exists {
        return Err(error("unknown_user_id"));
    }
    let pk: Uuid = client.col("id").map_err(db_error)?;
    client_scopes::validate_requested(&s.pool, realm, pk, &q.scope).await?;
    let auth_req_id = oauth::opaque();
    db::raw("INSERT INTO oauth_device_requests(device_hash,user_code_hash,realm_id,client_pk,requested_scope,kind,target_user_id,binding_message,expires_at,target_tenant_id) VALUES($1,$2,$3,$4,$5,'ciba',$6,$7,now()+$8::integer*interval '1 second',$9)")
        .bind(oauth::digest(&auth_req_id)).bind(oauth::digest(&oauth::opaque())).bind(realm).bind(pk).bind(&q.scope).bind(user).bind(q.binding_message).bind(lifetime as i32).bind(tenant).execute(&s.pool).await.map_err(db_error)?;
    Ok(Json(
        json!({"auth_req_id":auth_req_id,"expires_in":lifetime,"interval":5}),
    ))
}
pub(super) fn valid_return(v: &str) -> bool {
    let p: Vec<_> = v.split('/').collect();
    p.len() == 4 && p[1] == "realms" && Uuid::parse_str(p[2]).is_ok() && p[3] == "ciba"
}
pub(super) async fn assurance(s: &AppState, session: &[u8]) -> Result<bool, ApiError> {
    let row = db::raw("SELECT amr,acr FROM user_sessions WHERE token_hash=$1 AND expires_at>now()")
        .bind(session)
        .fetch_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or(error("login_required"))?;
    let amr: Vec<String> = serde_json::from_value(row.col("amr").map_err(db_error)?)
        .map_err(|_| error("login_required"))?;
    Ok(
        row.col::<String>("acr").map_err(db_error)? == "urn:identity:loa:2"
            && amr.iter().any(|s| s == "pwd")
            && amr.iter().any(|s| s == "otp"),
    )
}
pub(super) async fn inbox(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (tenant, user, _, _) = match browser::browser_identity(&s, &headers).await {
        Ok(v) if !headers.contains_key(AUTHORIZATION) => v,
        _ => {
            return Ok(screen::redirect(
                &headers,
                &format!(
                    "/browser/login?return_to={}",
                    urlencoding::encode(&format!("/realms/{realm}/ciba"))
                ),
            ));
        }
    };
    let rows=db::raw("SELECT d.request_id,d.binding_message,c.client_id FROM oauth_device_requests d JOIN realms r ON r.id=d.realm_id JOIN oauth_clients c ON c.id=d.client_pk AND c.realm_id=d.realm_id WHERE d.realm_id=$1 AND r.tenant_id=$2 AND r.enabled AND d.target_user_id=$3 AND d.kind='ciba' AND d.status='pending' AND d.expires_at>now() AND c.enabled AND c.ciba_enabled ORDER BY d.created_at DESC LIMIT 20")
        .bind(realm).bind(tenant).bind(user).fetch_all(&s.pool).await.map_err(db_error)?;
    let mut page = screen::Screen::new("Sign-in requests")
        .page_type("info")
        .text(
            "Open a request only if you started it. Check its binding message on your other device before approving.",
        );
    if rows.is_empty() {
        page = page.text("There are no pending sign-in requests.");
    }
    for row in rows {
        let request: Uuid = row.col("request_id").map_err(db_error)?;
        let client: String = row.col("client_id").map_err(db_error)?;
        let message: String = row.col("binding_message").map_err(db_error)?;
        page = page.link(
            format!("{client}: {message}"),
            format!("/realms/{realm}/device?ciba_request={request}"),
        );
    }
    let page = screen::themed(&s, tenant, realm, "", page).await?;
    Ok(screen::show(&headers, page))
}

pub(super) async fn password_session(s: &AppState, session: &[u8]) -> Result<bool, ApiError> {
    db::raw("SELECT amr @> '[\"pwd\"]'::jsonb FROM user_sessions WHERE token_hash=$1 AND expires_at>now()")
        .bind(session).fetch_scalar_optional(&s.pool).await.map_err(db_error)?.ok_or(error("login_required"))
}
