//! SeaORM 2.0 dense entity for `workflow_executions`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "workflow_executions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub workflow_id: Uuid,
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub trigger: String,
    #[sea_orm(column_type = "Text")]
    pub status: String,
    pub steps_completed: i32,
    #[sea_orm(column_type = "Text")]
    pub failed_step: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub error_code: Option<String>,
    pub executed_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
