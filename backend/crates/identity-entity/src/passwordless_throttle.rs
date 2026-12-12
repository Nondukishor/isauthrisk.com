//! SeaORM 2.0 dense entity for `passwordless_throttle`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "passwordless_throttle")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub key_hash: Vec<u8>,
    pub sends: i32,
    pub window_started_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
