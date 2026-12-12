//! SeaORM 2.0 dense entity for `paddle_events`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "paddle_events")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "String(StringLen::N(80))"
    )]
    pub event_id: String,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub event_type: String,
    pub occurred_at: DateTimeWithTimeZone,
    pub received_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
