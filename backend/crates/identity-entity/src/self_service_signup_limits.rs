//! SeaORM 2.0 dense entity for `self_service_signup_limits`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "self_service_signup_limits")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub email_fingerprint: Vec<u8>,
    pub window_started_at: DateTimeWithTimeZone,
    pub attempts: i32,
}

impl ActiveModelBehavior for ActiveModel {}
