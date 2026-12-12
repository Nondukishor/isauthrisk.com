//! Administrative required-action registry. Enforcement and completion live in `flows.rs`.
use crate::db::RowExt;
use crate::{ApiError, Shared, db_error, invalid};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(crate) fn supported(name: &str) -> bool {
    matches!(
        name,
        "VERIFY_EMAIL"
            | "UPDATE_PASSWORD"
            | "CONFIGURE_TOTP"
            | "UPDATE_PROFILE"
            | "TERMS_AND_CONDITIONS"
    )
}
#[derive(Deserialize)]
pub(crate) struct NewAction {
    tenant_id: Uuid,
    user_id: Uuid,
    action: String,
}
#[derive(Serialize)]
pub(crate) struct Action {
    action: String,
    completed: bool,
}
pub(crate) async fn assign(
    State(s): State<Shared>,
    Json(req): Json<NewAction>,
) -> Result<StatusCode, ApiError> {
    if !supported(&req.action) {
        return Err(invalid("unsupported required action"));
    }
    let count=crate::db::raw("INSERT INTO user_required_actions(tenant_id,user_id,action,completed_at) SELECT $1,u.id,$3,NULL FROM users u WHERE u.tenant_id=$1 AND u.id=$2 ON CONFLICT(tenant_id,user_id,action) DO UPDATE SET completed_at=NULL,user_requested=false")
 .bind(req.tenant_id).bind(req.user_id).bind(&req.action).execute(&s.pool).await.map_err(db_error)?;
    if count == 0 {
        return Err((StatusCode::NOT_FOUND, "user not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}
pub(crate) async fn list(
    Path((tenant, user)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<Json<Vec<Action>>, ApiError> {
    let rows=crate::db::raw("SELECT action,completed_at IS NOT NULL AS completed FROM user_required_actions WHERE tenant_id=$1 AND user_id=$2 ORDER BY action")
 .bind(tenant).bind(user).fetch_all(&s.pool).await.map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(Action {
            action: r.col("action").map_err(db_error)?,
            completed: r.col("completed").map_err(db_error)?,
        });
    }
    Ok(Json(out))
}
// Deliberately no endpoint for an administrator to claim a user completed an authentication action.
// Completion should be recorded only by the verified corresponding action handler.
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allowlist() {
        assert!(supported("VERIFY_EMAIL"));
        assert!(!supported("CUSTOM_EXECUTE"));
    }
}
