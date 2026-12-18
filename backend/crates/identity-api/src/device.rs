//! RFC 8628 device approval. Off by default; all grants bind to a live browser session.
use crate::db::{self, DbRow, RowExt};
use crate::*;
use axum::{
    extract::{Form, Query},
    response::{IntoResponse, Redirect, Response},
};
use identity_entity::{oauth_device_forms, oauth_device_requests};
use serde_json::json;

fn error(code: &'static str) -> ApiError {
    (StatusCode::BAD_REQUEST, code.into())
}
fn normalize(code: &str) -> Option<String> {
    let raw = code.replace('-', "").to_ascii_uppercase();
    (code.len() <= 14 && raw.len() == 12 && raw.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(raw)
}
pub(super) fn valid_return(uri: &str) -> bool {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let p: Vec<_> = path.split('/').collect();
    if p.len() != 4 || p[1] != "realms" || Uuid::parse_str(p[2]).is_err() || p[3] != "device" {
        return false;
    }
    if query.is_empty() {
        return true;
    }
    let Ok(pairs) = serde_urlencoded::from_str::<Vec<(String, String)>>(query) else {
        return false;
    };
    pairs.len() == 1
        && ((pairs[0].0 == "user_code" && normalize(&pairs[0].1).is_some())
            || (pairs[0].0 == "ciba_request" && Uuid::parse_str(&pairs[0].1).is_ok()))
}
pub(super) async fn client(
    s: &AppState,
    realm: Uuid,
    id: &str,
    headers: &HeaderMap,
    auth: oauth::ClientAuth<'_>,
    ciba: bool,
) -> Result<DbRow, ApiError> {
    let row = db::raw("SELECT c.id,c.client_type,c.secret_hash,c.jwks,c.device_authorization_enabled,c.ciba_enabled,r.tenant_id FROM oauth_clients c JOIN realms r ON r.id=c.realm_id WHERE r.id=$1 AND c.client_id=$2 AND c.enabled AND r.enabled")
        .bind(realm).bind(id).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or(error("invalid_client"))?;
    oauth::authenticate_client(s, realm, &row, headers, id, auth).await?;
    if ciba && row.col::<String>("client_type").map_err(db_error)? != "confidential" {
        return Err(error("unauthorized_client"));
    }
    if !row
        .col::<bool>(if ciba {
            "ciba_enabled"
        } else {
            "device_authorization_enabled"
        })
        .map_err(db_error)?
    {
        return Err(error("unauthorized_client"));
    }
    Ok(row)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    client_id: String,
    client_secret: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
    scope: Option<String>,
}
pub(super) async fn start(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<Start>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row = client(
        &s,
        realm,
        &q.client_id,
        &headers,
        oauth::ClientAuth {
            secret: q.client_secret.as_deref(),
            assertion_type: q.client_assertion_type.as_deref(),
            assertion: q.client_assertion.as_deref(),
        },
        false,
    )
    .await?;
    let pk: Uuid = row.col("id").map_err(db_error)?;
    let scope = q.scope.as_deref().unwrap_or("openid");
    if !oauth::scope_ok(scope) {
        return Err(error("invalid_scope"));
    }
    client_scopes::validate_requested(&s.pool, realm, pk, scope).await?;
    let device = oauth::opaque();
    // 48 random bits; code lookup requires an authenticated, throttled browser.
    let raw = Uuid::new_v4().simple().to_string()[..12].to_ascii_uppercase();
    let user_code = format!("{}-{}-{}", &raw[..4], &raw[4..8], &raw[8..]);
    oauth_device_requests::Entity::insert(oauth_device_requests::ActiveModel {
        device_hash: Set(oauth::digest(&device)),
        user_code_hash: Set(oauth::digest(&raw)),
        realm_id: Set(realm),
        client_pk: Set(pk),
        requested_scope: Set(scope.to_owned()),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    let uri = format!("{}/device", s.oidc.issuer(realm));
    Ok(Json(
        json!({"device_code":device,"user_code":user_code,"verification_uri":uri,"verification_uri_complete":format!("{uri}?user_code={user_code}"),"expires_in":600,"interval":5}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PageQuery {
    user_code: Option<String>,
    ciba_request: Option<Uuid>,
}

pub(super) async fn page(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let code = match q.user_code.as_deref() {
        None => None,
        Some(v) => Some(normalize(v).ok_or(error("invalid_request"))?),
    };
    if code.is_some() && q.ciba_request.is_some() {
        return Err(error("invalid_request"));
    }
    let return_to = if let Some(id) = q.ciba_request {
        format!("/realms/{realm}/device?ciba_request={id}")
    } else {
        match &code {
            Some(c) => format!("/realms/{realm}/device?user_code={c}"),
            None => format!("/realms/{realm}/device"),
        }
    };
    let (tenant, user, session, _) = match browser::browser_identity(&s, &headers).await {
        Ok(v) if !headers.contains_key(AUTHORIZATION) => v,
        _ => {
            return Ok(screen::redirect(
                &headers,
                &format!(
                    "/browser/login?return_to={}",
                    urlencoding::encode(&return_to)
                ),
            ));
        }
    };
    let exists = realms::Entity::find_by_id(realm)
        .filter(realms::COLUMN.tenant_id.eq(tenant))
        .filter(realms::COLUMN.enabled.eq(true))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if !exists {
        return Err((StatusCode::FORBIDDEN, "realm mismatch".into()));
    }
    match flows::gate(
        &s.pool,
        realm,
        tenant,
        user,
        &session_acr(&s, &session).await?,
    )
    .await?
    {
        flows::Gate::Open => {}
        flows::Gate::StepUp => {
            return Ok(screen::redirect(&headers, &flows::step_up_url(&return_to)));
        }
        flows::Gate::Actions(_) => {
            return Ok(screen::redirect(&headers, &flows::actions_url(&return_to)));
        }
    }
    if code.is_none() && q.ciba_request.is_none() {
        let page = screen::themed(
            &s,
            tenant,
            realm,
            "",
            screen::Screen::new("Connect your device")
                .page_type("consent")
                .text("Enter the code shown on the device you are using.")
                .form(
                    screen::Form::get(format!("/realms/{realm}/device"))
                        .field(
                            screen::Field::new("user_code", "Device code", "text")
                                .required()
                                .length(None, 14)
                                .autocomplete("off")
                                .help("For example, ABCD-1234-EF56. Only enter a code from your own device."),
                        )
                        .submit("Continue"),
                ),
        )
        .await?;
        return Ok(screen::show(&headers, page));
    }
    let attempts: i32 = db::raw("INSERT INTO oauth_device_lookup_limits(realm_id,session_hash) VALUES($1,$2) ON CONFLICT(realm_id,session_hash) DO UPDATE SET window_start=CASE WHEN oauth_device_lookup_limits.window_start<now()-interval '1 minute' THEN now() ELSE oauth_device_lookup_limits.window_start END, attempts=CASE WHEN oauth_device_lookup_limits.window_start<now()-interval '1 minute' THEN 1 ELSE LEAST(oauth_device_lookup_limits.attempts+1,11) END RETURNING attempts")
        .bind(realm).bind(&session).fetch_scalar_one(&s.pool).await.map_err(db_error)?;
    if attempts > 10 {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many device code attempts. Try again in a minute.".into(),
        ));
    }
    if q.ciba_request.is_some() && !ciba::password_session(&s, &session).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "Sign in with password and TOTP before approving a backchannel request.".into(),
        ));
    }
    if q.ciba_request.is_some() && !ciba::assurance(&s, &session).await? {
        return Ok(screen::redirect(&headers, &flows::step_up_url(&return_to)));
    }
    let code = code.unwrap_or_default();
    let row=db::raw("SELECT d.kind,d.binding_message,d.device_hash,d.requested_scope,d.client_pk,c.client_id FROM oauth_device_requests d JOIN oauth_clients c ON c.id=d.client_pk AND c.realm_id=d.realm_id WHERE d.realm_id=$2 AND d.status='pending' AND d.expires_at>now() AND c.enabled AND ((d.kind='device' AND d.user_code_hash=$1 AND $3::uuid IS NULL AND c.device_authorization_enabled) OR (d.kind='ciba' AND d.request_id=$3 AND d.target_user_id=$4 AND c.ciba_enabled))")
        .bind(oauth::digest(&code)).bind(realm).bind(q.ciba_request).bind(user).fetch_optional(&s.pool).await.map_err(db_error)?
        .ok_or((StatusCode::BAD_REQUEST,"Device code is invalid, expired or already used.".into()))?;
    let pk: Uuid = row.col("client_pk").map_err(db_error)?;
    let prepared = client_scopes::prepare(
        &s.pool,
        realm,
        pk,
        tenant,
        user,
        &row.col::<String>("requested_scope").map_err(db_error)?,
    )
    .await?;
    let csrf = oauth::opaque();
    oauth_device_forms::Entity::insert(oauth_device_forms::ActiveModel {
        token_hash: Set(oauth::digest(&csrf)),
        device_hash: Set(row.col::<Vec<u8>>("device_hash").map_err(db_error)?),
        session_hash: Set(session.clone()),
        displayed_scope: Set(prepared.scope.clone()),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    let code = if q.ciba_request.is_some() {
        row.col::<String>("binding_message").map_err(db_error)?
    } else {
        code
    };
    let description = if q.ciba_request.is_some() {
        "matches the binding message on the requesting device"
    } else {
        "matches the code on your device"
    };
    let approve_label = if q.ciba_request.is_some() {
        "Approve sign-in"
    } else {
        "Approve device"
    };
    let client_id: String = row.col("client_id").map_err(db_error)?;
    let page = screen::themed(
        &s,
        tenant,
        realm,
        "",
        screen::Screen::new(format!("Authorize {client_id}"))
            .page_type("consent")
            .text(format!("Check that the value below {description}."))
            .code(if q.ciba_request.is_some() { "Binding message" } else { "Device code" }, code)
            .text(format!("Requested scope: {}", prepared.scope))
            .text("Approve only if you started this request. Someone asking you to approve their code could gain access to your account.")
            .form(
                screen::Form::post(format!("/realms/{realm}/device"))
                    .hidden("csrf", csrf)
                    .decision(approve_label, "approve")
                    .decision("Deny", "deny"),
            ),
    )
    .await?;
    Ok(screen::show(&headers, page))
}

async fn session_acr(s: &AppState, hash: &[u8]) -> Result<String, ApiError> {
    db::raw("SELECT acr FROM user_sessions WHERE token_hash=$1 AND expires_at>now()")
        .bind(hash)
        .fetch_scalar_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or(error("login_required"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    csrf: String,
    decision: String,
}
pub(super) async fn decision(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(q): Form<Decision>,
) -> Result<Response, ApiError> {
    if !browser::origin_ok(&headers)
        || headers.contains_key(AUTHORIZATION)
        || q.csrf.len() != 96
        || !matches!(q.decision.as_str(), "approve" | "deny")
    {
        return Err((StatusCode::FORBIDDEN, "invalid device decision".into()));
    }
    let (tenant, user, session, _) = browser::browser_identity(&s, &headers).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row=db::raw("SELECT d.kind,d.target_user_id,d.device_hash,d.client_pk,d.requested_scope,f.displayed_scope FROM oauth_device_forms f JOIN oauth_device_requests d ON d.device_hash=f.device_hash JOIN oauth_clients c ON c.id=d.client_pk AND c.realm_id=d.realm_id JOIN realms r ON r.id=d.realm_id WHERE f.token_hash=$1 AND f.session_hash=$2 AND f.expires_at>now() AND d.realm_id=$3 AND r.tenant_id=$4 AND r.enabled AND c.enabled AND ((d.kind='device' AND c.device_authorization_enabled) OR (d.kind='ciba' AND c.ciba_enabled AND d.target_user_id=$5)) AND d.status='pending' AND d.expires_at>now() FOR UPDATE OF d,f")
        .bind(oauth::digest(&q.csrf)).bind(&session).bind(realm).bind(tenant).bind(user).fetch_optional(&tx).await.map_err(db_error)?.ok_or((StatusCode::FORBIDDEN,"device decision expired".into()))?;
    if flows::gate(
        &s.pool,
        realm,
        tenant,
        user,
        &session_acr(&s, &session).await?,
    )
    .await?
        != flows::Gate::Open
    {
        return Err(error("interaction_required"));
    }
    if row.col::<String>("kind").map_err(db_error)? == "ciba"
        && !ciba::assurance(&s, &session).await?
    {
        return Err(error("interaction_required"));
    }
    let scope: String = row.col("displayed_scope").map_err(db_error)?;
    if q.decision == "approve" {
        let current = client_scopes::prepare(
            &s.pool,
            realm,
            row.col("client_pk").map_err(db_error)?,
            tenant,
            user,
            &row.col::<String>("requested_scope").map_err(db_error)?,
        )
        .await?;
        if current.scope != scope {
            return Err(error("invalid_scope"));
        }
    }
    let device_hash: Vec<u8> = row.col("device_hash").map_err(db_error)?;
    oauth_device_requests::Entity::update_many()
        .col_expr(
            oauth_device_requests::Column::Status,
            Expr::value(if q.decision == "approve" {
                "approved"
            } else {
                "denied"
            }),
        )
        .col_expr(
            oauth_device_requests::Column::SessionHash,
            Expr::value(Some(session)),
        )
        .col_expr(
            oauth_device_requests::Column::GrantedScope,
            Expr::value(Some(scope)),
        )
        .filter(
            oauth_device_requests::COLUMN
                .device_hash
                .eq(device_hash.clone()),
        )
        .exec(&tx)
        .await
        .map_err(db_error)?;
    oauth_device_forms::Entity::delete_many()
        .filter(oauth_device_forms::COLUMN.device_hash.eq(device_hash))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    // The result page is static Next.js content; nothing request-specific is reflected.
    Ok(Redirect::to(if q.decision == "approve" {
        "/browser/complete?result=device_approved"
    } else {
        "/browser/complete?result=device_denied"
    })
    .into_response())
}

pub(super) async fn token(
    s: &AppState,
    realm: Uuid,
    headers: &HeaderMap,
    id: &str,
    auth: oauth::ClientAuth<'_>,
    code: Option<&str>,
    ciba: bool,
) -> Result<Json<oauth::TokenResponse>, ApiError> {
    let client = client(s, realm, id, headers, auth, ciba).await?;
    let proof = dpop::check(s, realm, headers, "POST", "token", None).await?;
    let pk: Uuid = client.col("id").map_err(db_error)?;
    let tenant: Uuid = client.col("tenant_id").map_err(db_error)?;
    let code = code
        .filter(|c| c.len() == 96)
        .ok_or(error("invalid_grant"))?;
    let hash = oauth::digest(code);
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row=db::raw("SELECT target_user_id,status,expires_at<=now() AS expired,last_polled_at IS NOT NULL AND last_polled_at+interval_seconds*interval '1 second'>now() AS fast,session_hash,granted_scope,requested_scope FROM oauth_device_requests WHERE device_hash=$1 AND realm_id=$2 AND client_pk=$3 AND kind=$4 FOR UPDATE")
        .bind(&hash).bind(realm).bind(pk).bind(if ciba {"ciba"} else {"device"}).fetch_optional(&tx).await.map_err(db_error)?.ok_or(error("invalid_grant"))?;
    if row.col::<bool>("expired").map_err(db_error)? {
        return Err(error("expired_token"));
    }
    let status: String = row.col("status").map_err(db_error)?;
    if status == "consumed" {
        return Err(error("invalid_grant"));
    }
    if status == "denied" {
        return Err(error("access_denied"));
    }
    if row.col::<bool>("fast").map_err(db_error)? {
        db::raw("UPDATE oauth_device_requests SET interval_seconds=LEAST(interval_seconds+5,600),last_polled_at=now() WHERE device_hash=$1").bind(&hash).execute(&tx).await.map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        return Err(error("slow_down"));
    }
    db::raw("UPDATE oauth_device_requests SET last_polled_at=now() WHERE device_hash=$1")
        .bind(&hash)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    if status == "pending" {
        tx.commit().await.map_err(db_error)?;
        return Err(error("authorization_pending"));
    }
    let session: Vec<u8> = row.col("session_hash").map_err(db_error)?;
    let info=db::raw("SELECT ss.user_id,ss.amr,ss.acr,floor(extract(epoch FROM ss.created_at))::bigint AS auth_time FROM user_sessions ss JOIN users u ON u.id=ss.user_id AND u.tenant_id=ss.tenant_id WHERE ss.token_hash=$1 AND ss.tenant_id=$2 AND ss.expires_at>now() AND u.enabled")
        .bind(&session).bind(tenant).fetch_optional(&tx).await.map_err(db_error)?.ok_or(error("invalid_grant"))?;
    let user: Uuid = info.col("user_id").map_err(db_error)?;
    if ciba
        && (row
            .col::<Option<Uuid>>("target_user_id")
            .map_err(db_error)?
            != Some(user)
            || !crate::ciba::assurance(s, &session).await?)
    {
        return Err(error("invalid_grant"));
    }
    let acr: String = info.col("acr").map_err(db_error)?;
    if flows::gate(&s.pool, realm, tenant, user, &acr).await? != flows::Gate::Open {
        return Err(error("invalid_grant"));
    }
    let scope: String = row.col("granted_scope").map_err(db_error)?;
    let current = client_scopes::prepare(
        &s.pool,
        realm,
        pk,
        tenant,
        user,
        &row.col::<String>("requested_scope").map_err(db_error)?,
    )
    .await?;
    if current.scope != scope {
        return Err(error("invalid_grant"));
    }
    let event = serde_json::json!({
        "user": hooks::user_summary(&s.pool, tenant, user).await?,
        "client": { "client_id": id },
        "grant_type": if ciba { "urn:openid:params:grant-type:ciba" } else { "urn:ietf:params:oauth:grant-type:device_code" },
        "scope": scope,
        "authentication": { "amr": info.col::<serde_json::Value>("amr").map_err(db_error)?, "acr": acr },
    });
    let Some(hook_claims) = hooks::decide(
        s,
        tenant,
        realm,
        hooks::Trigger::PostLogin,
        Some(user),
        event,
    )
    .await?
    else {
        oauth_device_requests::Entity::update_many()
            .col_expr(oauth_device_requests::Column::Status, Expr::value("denied"))
            .filter(oauth_device_requests::COLUMN.device_hash.eq(hash))
            .exec(&tx)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        return Err(error("access_denied"));
    };
    let mut response = oauth::issue(
        &tx,
        oauth::TokenGrant {
            realm,
            client: pk,
            tenant,
            user,
            is_transient: false,
            scope: scope.clone(),
            family: Uuid::new_v4(),
            session_hash: &session,
            dpop_jkt: proof.as_deref(),
            hook_claims: &hook_claims,
        },
    )
    .await?;
    let mut extra = client_scopes::claims(&s.pool, realm, pk, tenant, user, &scope, true).await?;
    extra.extend(hook_claims);
    let amr: Vec<String> = serde_json::from_value(info.col("amr").map_err(db_error)?)
        .map_err(|_| error("invalid_grant"))?;
    response.id_token = Some(
        oidc::id_token(
            &s.pool,
            &s.oidc,
            realm,
            oidc::IdentityClaims {
                user,
                client: id,
                nonce: None,
                auth_time: info.col::<i64>("auth_time").map_err(db_error)? as u64,
                amr: &amr,
                acr: &acr,
                session_hash: &session,
            },
            &extra,
        )
        .await?,
    );
    oauth_device_requests::Entity::update_many()
        .col_expr(
            oauth_device_requests::Column::Status,
            Expr::value("consumed"),
        )
        .filter(oauth_device_requests::COLUMN.device_hash.eq(hash))
        .exec(&tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn code_and_return_boundaries() {
        assert_eq!(normalize("abcd-1234-EF56").as_deref(), Some("ABCD1234EF56"));
        assert!(normalize("https://evil").is_none());
        let base = "/realms/00000000-0000-0000-0000-000000000000/device";
        assert!(valid_return(base));
        assert!(valid_return(&format!("{base}?user_code=ABCD-1234-EF56")));
        assert!(!valid_return(&format!(
            "{base}?user_code=ABCD-1234-EF56&next=//evil"
        )));
        assert!(!valid_return(&format!("{base}/evil")));
        assert!(!valid_return("//evil/device"));
    }
}
