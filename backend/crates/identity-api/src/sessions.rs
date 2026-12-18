use super::*;
#[derive(Serialize)]
pub(super) struct SessionSummary {
    id: Uuid,
    created_at: String,
    expires_at: String,
    current: bool,
}
use crate::db::{self, RowExt};
use axum::response::IntoResponse;
pub(super) async fn active(
    s: &AppState,
    tenant: Uuid,
    user: Uuid,
    hash: &[u8],
) -> Result<Vec<SessionSummary>, ApiError> {
    let rows=db::raw("SELECT id,created_at::text AS created,refresh_expires_at::text AS expires,token_hash FROM user_sessions WHERE tenant_id=$1 AND user_id=$2 AND refresh_expires_at>now() ORDER BY created_at DESC LIMIT 100")
 .bind(tenant).bind(user).fetch_all(&s.pool).await.map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            Ok(SessionSummary {
                id: r.col("id").map_err(db_error)?,
                created_at: r.col("created").map_err(db_error)?,
                expires_at: r.col("expires").map_err(db_error)?,
                current: r.col::<Vec<u8>>("token_hash").map_err(db_error)? == hash,
            })
        })
        .collect()
}
pub(super) async fn list(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Vec<SessionSummary>>, ApiError> {
    let (tenant, user, hash) = session_identity(&s, &headers).await?;
    Ok(Json(active(&s, tenant, user, &hash).await?))
}
pub(super) async fn revoke(
    State(s): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (tenant, user, session) = session_identity(&s, &headers).await?;
    crate::impersonation::reject_impersonated(&s, &session).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let deleted = user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.id.eq(id))
        .filter(user_sessions::COLUMN.tenant_id.eq(tenant))
        .filter(user_sessions::COLUMN.user_id.eq(user))
        .exec(&tx)
        .await
        .map_err(db_error)?
        .rows_affected;
    if deleted > 0 {
        audit_user(
            &tx,
            tenant,
            user,
            "session.revoked",
            id,
            serde_json::json!({ "source": "session_revoke" }),
        )
        .await?;
    }
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
pub(super) struct LogoutAllQuery {
    #[serde(default)]
    keep_offline: bool,
}
pub(super) async fn logout_all(
    State(s): State<Shared>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<LogoutAllQuery>,
) -> Result<StatusCode, ApiError> {
    let (tenant, user, session) = session_identity(&s, &headers).await?;
    crate::impersonation::reject_impersonated(&s, &session).await?;
    if q.keep_offline {
        // KC-LOGOUT-ALL-SESSIONS-V1: legacy opt-in mode revokes regular sessions and
        // non-offline tokens while preserving active offline_access refresh tokens.
        let tx = s.pool.begin().await.map_err(db_error)?;
        db::raw(
            "UPDATE oauth_tokens SET revoked_at=now()
             WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL
               AND NOT (kind='refresh' AND (' ' || scope || ' ') LIKE '% offline_access %')",
        )
        .bind(tenant)
        .bind(user)
        .execute(&tx)
        .await
        .map_err(db_error)?;
        let deleted = db::raw(
            "DELETE FROM user_sessions s
             WHERE s.tenant_id=$1 AND s.user_id=$2
               AND NOT EXISTS(
                 SELECT 1 FROM oauth_tokens t
                 WHERE t.session_hash=s.token_hash
                   AND t.kind='refresh'
                   AND t.revoked_at IS NULL
                   AND t.expires_at>now()
                   AND (' ' || t.scope || ' ') LIKE '% offline_access %'
               )",
        )
        .bind(tenant)
        .bind(user)
        .execute(&tx)
        .await
        .map_err(db_error)?;
        audit_user(
            &tx,
            tenant,
            user,
            "session.revoked_all",
            user,
            serde_json::json!({ "keep_offline": true, "sessions_revoked": deleted }),
        )
        .await?;
        tx.commit().await.map_err(db_error)?;
    } else {
        let tx = s.pool.begin().await.map_err(db_error)?;
        let deleted = user_sessions::Entity::delete_many()
            .filter(user_sessions::COLUMN.tenant_id.eq(tenant))
            .filter(user_sessions::COLUMN.user_id.eq(user))
            .exec(&tx)
            .await
            .map_err(db_error)?
            .rows_affected;
        audit_user(
            &tx,
            tenant,
            user,
            "session.revoked_all",
            user,
            serde_json::json!({ "keep_offline": false, "sessions_revoked": deleted }),
        )
        .await?;
        tx.commit().await.map_err(db_error)?;
    }
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
pub(super) struct LogoutQuery {
    return_to: Option<String>,
}
pub(super) async fn browser_logout(
    State(s): State<Shared>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<LogoutQuery>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    use axum::{http::header::SET_COOKIE, response::Redirect};
    if !browser::origin_ok(&headers) {
        return Err((StatusCode::FORBIDDEN, "invalid origin".into()));
    }
    let next = match q.return_to.as_deref() {
        None => "/browser/login".to_string(),
        Some(r) if browser::valid_return(r) => {
            format!("/browser/login?return_to={}", urlencoding::encode(r))
        }
        Some(_) => return Err(invalid("invalid return URL")),
    };
    let hash = session_refresh::cookie_binding(&s, &headers, false)
        .await?
        .ok_or((StatusCode::UNAUTHORIZED, "browser login required".into()))?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    db::raw("SELECT set_config('identity.bcl_initiator','idp_logout',true)")
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let deleted = db::raw(
        "DELETE FROM user_sessions WHERE token_hash=$1 RETURNING tenant_id, user_id, realm_id",
    )
    .bind(hash)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    if let Some(row) = deleted {
        let tenant: Uuid = row.col("tenant_id").map_err(db_error)?;
        let user: Option<Uuid> = row.col("user_id").map_err(db_error)?;
        let realm_id: Option<Uuid> = row.col("realm_id").map_err(db_error)?;
        let details = serde_json::json!({ "realm_id": realm_id, "source": "browser_logout" });
        if let Some(user_id) = user {
            audit_user(&tx, tenant, user_id, "session.revoked", user_id, details).await?;
        } else {
            audit_events::Entity::insert(audit_events::ActiveModel {
                tenant_id: Set(tenant),
                actor_kind: Set("system".into()),
                action: Set("session.revoked".into()),
                resource_id: Set(None),
                details: Set(details),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;
        }
    }
    tx.commit().await.map_err(db_error)?;
    telemetry::record_session_event("logout");
    let secure = if browser::secure_cookie() {
        "; Secure"
    } else {
        ""
    };
    let mut response = Redirect::to(&next).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        format!("identity_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}")
            .parse()
            .map_err(|_| invalid("cookie"))?,
    );
    Ok(response)
}
