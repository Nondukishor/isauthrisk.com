//! SeaORM 2.0 dense entity for `paddle_checkouts`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "paddle_checkouts")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "String(StringLen::N(24))")]
    pub plan: String,
    #[sea_orm(column_type = "String(StringLen::N(80))")]
    pub paddle_transaction_id: Option<String>,
    #[sea_orm(column_type = "String(StringLen::N(80))")]
    pub paddle_subscription_id: Option<String>,
    #[sea_orm(column_type = "String(StringLen::N(24))")]
    pub status: String,
    pub created_at: DateTimeWithTimeZone,
    pub completed_at: Option<DateTimeWithTimeZone>,
}

impl ActiveModelBehavior for ActiveModel {}
