//! SeaORM 2.0 dense entity for `oauth_device_lookup_limits`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oauth_device_lookup_limits")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub realm_id: Uuid,
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub session_hash: Vec<u8>,
    pub window_start: DateTimeWithTimeZone,
    pub attempts: i32,
}

impl ActiveModelBehavior for ActiveModel {}
