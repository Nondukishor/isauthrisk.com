//! SeaORM 2.0 dense entity for `realm_event_streams`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "realm_event_streams")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub name: String,
    #[sea_orm(column_type = "Text")]
    pub url: String,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub encrypted_secret: Vec<u8>,
    pub categories: Vec<String>,
    pub timeout_ms: i32,
    pub enabled: bool,
    pub paused_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(column_type = "Text")]
    pub paused_reason: Option<String>,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
