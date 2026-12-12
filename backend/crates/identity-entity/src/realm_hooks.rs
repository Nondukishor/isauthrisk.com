//! SeaORM 2.0 dense entity for `realm_hooks`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "realm_hooks")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub trigger: String,
    #[sea_orm(column_type = "Text")]
    pub url: String,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub encrypted_secret: Vec<u8>,
    pub timeout_ms: i32,
    pub enabled: bool,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
    pub paused_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(column_type = "Text")]
    pub paused_reason: Option<String>,
}

impl ActiveModelBehavior for ActiveModel {}
