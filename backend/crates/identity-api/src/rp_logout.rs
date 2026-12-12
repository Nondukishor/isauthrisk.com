//! RP-initiated logout requires a signed, session-bound hint and explicit browser consent.
use crate::db::RowExt;
use crate::*;
use axum::{
    extract::{Form, Query},
    http::{HeaderValue, header::SET_COOKIE},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
#[derive(Deserialize)]
pub(super) struct Logout {
    client_id: String,
    id_token_hint: String,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
}
#[derive(Deserialize)]
pub(super) struct Decision {
    csrf: String,
    decision: String,
}
fn error() -> ApiError {
    (StatusCode::BAD_REQUEST, "invalid_request".into())
}
pub(super) fn sid(session: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(session))
}
async fn hint(
    s: &AppState,
    realm: Uuid,
    client: &str,
    hint: &str,
    user: Uuid,
    session: &[u8],
) -> Result<(), ApiError> {
    if hint.len() > 8192 {
        return Err(error());
    }
    let header = jsonwebtoken::decode_header(hint).map_err(|_| error())?;
    if header.alg != jsonwebtoken::Algorithm::RS256 {
        return Err(error());
    }
    let key:Vec<u8>=crate::db::raw("SELECT public_key FROM realm_signing_keys WHERE realm_id=$1 AND kid=$2 AND algorithm='RS256' AND (state='active' OR (state='retiring' AND publish_until>now()))")
        .bind(realm).bind(header.kid.ok_or_else(error)?).fetch_scalar_optional(&s.pool).await.map_err(db_error)?.ok_or_else(error)?;
    let rsa = openssl::rsa::Rsa::public_key_from_der(&key).map_err(|_| error())?;
    let key = jsonwebtoken::DecodingKey::from_rsa_components(
        &URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),
        &URL_SAFE_NO_PAD.encode(rsa.e().to_vec()),
    )
    .map_err(|_| error())?;
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_audience(&[client]);
    validation.set_issuer(&[s.oidc.issuer(realm)]);
    validation.validate_exp = false;
    validation.required_spec_claims =
        HashSet::from_iter(["iss", "aud", "sub", "exp", "iat"].map(str::to_string));
    let claims = jsonwebtoken::decode::<serde_json::Value>(hint, &key, &validation)
        .map_err(|_| error())?
        .claims;
    let now = chrono::Utc::now().timestamp();
    let iat = claims["iat"].as_i64().ok_or_else(error)?;
    if claims["sub"] != user.to_string()
        || claims["sid"] != sid(session)
        || iat > now + 60
        || iat < now - 86400
    {
        return Err(error());
    }
    Ok(())
}
pub(super) async fn page(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<Logout>,
) -> Result<Response, ApiError> {
    if headers.contains_key(AUTHORIZATION) || q.state.as_ref().is_some_and(|v| v.len() > 1024) {
        return Err(error());
    }
    let (tenant, user, session, _) = browser::browser_identity(&s, &headers).await?;
    let row=crate::db::raw("SELECT c.id,c.post_logout_redirect_uris FROM oauth_clients c JOIN realms r ON r.id=c.realm_id WHERE r.id=$1 AND r.tenant_id=$2 AND r.enabled AND c.client_id=$3 AND c.enabled")
        .bind(realm).bind(tenant).bind(&q.client_id).fetch_optional(&s.pool).await.map_err(db_error)?.ok_or_else(error)?;
    hint(&s, realm, &q.client_id, &q.id_token_hint, user, &session).await?;
    if let Some(uri) = &q.post_logout_redirect_uri {
        let uris: serde_json::Value = row.col("post_logout_redirect_uris").map_err(db_error)?;
        if !uris
            .as_array()
            .is_some_and(|v| v.iter().any(|v| v.as_str() == Some(uri)))
        {
            return Err(error());
        }
    }
    let csrf = oauth::opaque();
    crate::db::raw("INSERT INTO oauth_logout_forms(token_hash,session_hash,realm_id,client_pk,redirect_uri,state) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(oauth::digest(&csrf)).bind(session).bind(realm).bind(row.col::<Uuid>("id").map_err(db_error)?).bind(q.post_logout_redirect_uri).bind(q.state).execute(&s.pool).await.map_err(db_error)?;
    let page = screen::themed(
        &s,
        tenant,
        realm,
        "",
        screen::Screen::new("Sign out?")
            .page_type("consent")
            .text(format!("{} requests to end this browser session. Its access and refresh tokens will stop working.", q.client_id))
            .form(
                screen::Form::post(format!("/realms/{realm}/protocol/openid-connect/logout"))
                    .hidden("csrf", csrf)
                    .decision("Sign out", "approve")
                    .decision("Stay signed in", "deny"),
            ),
    )
    .await?;
    Ok(screen::show(&headers, page))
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
        return Err((StatusCode::FORBIDDEN, "invalid logout request".into()));
    }
    let (tenant, _, session, _) = browser::browser_identity(&s, &headers).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row=crate::db::raw("DELETE FROM oauth_logout_forms f USING oauth_clients c,realms r WHERE f.token_hash=$1 AND f.session_hash=$2 AND f.realm_id=$3 AND f.expires_at>now() AND c.id=f.client_pk AND c.realm_id=f.realm_id AND c.enabled AND r.id=f.realm_id AND r.tenant_id=$4 AND r.enabled RETURNING f.redirect_uri,f.state,c.post_logout_redirect_uris")
        .bind(oauth::digest(&q.csrf)).bind(&session).bind(realm).bind(tenant).fetch_optional(&tx).await.map_err(db_error)?.ok_or((StatusCode::FORBIDDEN,"logout expired".into()))?;
    let uri: Option<String> = row.col("redirect_uri").map_err(db_error)?;
    if let Some(uri) = &uri {
        let uris: serde_json::Value = row.col("post_logout_redirect_uris").map_err(db_error)?;
        if !uris
            .as_array()
            .is_some_and(|v| v.iter().any(|v| v.as_str() == Some(uri)))
        {
            return Err(error());
        }
    }
    if q.decision == "deny" {
        tx.commit().await.map_err(db_error)?;
        return Ok(Redirect::to("/browser/complete?result=still_signed_in").into_response());
    }
    crate::db::raw("SELECT set_config('identity.bcl_initiator','rp_logout',true)")
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let deleted = crate::db::raw("DELETE FROM user_sessions WHERE token_hash=$1 RETURNING user_id")
        .bind(session)
        .fetch_optional(&tx)
        .await
        .map_err(db_error)?;
    if let Some(del) = deleted {
        let user_id: Option<Uuid> = del.col("user_id").map_err(db_error)?;
        let details = serde_json::json!({ "realm_id": realm, "source": "rp_logout" });
        if let Some(uid) = user_id {
            audit_user(&tx, tenant, uid, "session.revoked", uid, details).await?;
        } else {
            crate::db::raw(
                "INSERT INTO audit_events(tenant_id,actor_kind,action,resource_id,details)
                 VALUES($1,'system','session.revoked',NULL,$2)",
            )
            .bind(tenant)
            .bind(details)
            .execute(&tx)
            .await
            .map_err(db_error)?;
        }
    }
    tx.commit().await.map_err(db_error)?;
    let mut response = if let Some(mut uri) = uri {
        if let Some(state) = row.col::<Option<String>>("state").map_err(db_error)? {
            uri.push_str(if uri.contains('?') {
                "&state="
            } else {
                "?state="
            });
            uri.push_str(&urlencoding::encode(&state));
        }
        Redirect::to(&uri).into_response()
    } else {
        Redirect::to("/browser/complete?result=signed_out").into_response()
    };
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "identity_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"
        ))
        .map_err(|_| error())?,
    );
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    Ok(response)
}
