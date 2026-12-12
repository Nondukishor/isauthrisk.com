//! SeaORM 2.0 dense entity for `backchannel_logout_deliveries`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "backchannel_logout_deliveries")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub realm_id: Uuid,
    pub client_pk: Uuid,
    pub user_id: Uuid,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_hash: Vec<u8>,
    #[sea_orm(column_type = "Text")]
    pub sid: String,
    #[sea_orm(column_type = "Text")]
    pub initiator: String,
    #[sea_orm(column_type = "Text")]
    pub status: String,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub next_attempt_at: DateTimeWithTimeZone,
    pub leased_until: Option<DateTimeWithTimeZone>,
    pub last_status: Option<i32>,
    #[sea_orm(column_type = "Text")]
    pub last_error: Option<String>,
    pub created_at: DateTimeWithTimeZone,
    pub completed_at: Option<DateTimeWithTimeZone>,
}

impl ActiveModelBehavior for ActiveModel {}
