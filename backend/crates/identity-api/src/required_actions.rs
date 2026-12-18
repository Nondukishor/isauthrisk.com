//! Administrative required-action registry. Enforcement and completion live in `flows.rs`.
use crate::db;
use crate::{ApiError, Shared, db_error, invalid};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use identity_entity::user_required_actions;
use sea_orm::{EntityTrait, QueryFilter, QueryOrder};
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
    let count=db::raw("INSERT INTO user_required_actions(tenant_id,user_id,action,completed_at) SELECT $1,u.id,$3,NULL FROM users u WHERE u.tenant_id=$1 AND u.id=$2 ON CONFLICT(tenant_id,user_id,action) DO UPDATE SET completed_at=NULL,user_requested=false")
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
    let rows = user_required_actions::Entity::find()
        .filter(user_required_actions::COLUMN.tenant_id.eq(tenant))
        .filter(user_required_actions::COLUMN.user_id.eq(user))
        .order_by_asc(user_required_actions::COLUMN.action)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    let out = rows
        .into_iter()
        .map(|r| Action {
            action: r.action,
            completed: r.completed_at.is_some(),
        })
        .collect();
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
