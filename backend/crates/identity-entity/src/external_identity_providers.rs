//! SeaORM 2.0 dense entity for `external_identity_providers`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "external_identity_providers")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub alias: String,
    #[sea_orm(column_type = "String(StringLen::N(16))")]
    pub protocol: String,
    #[sea_orm(column_type = "String(StringLen::N(200))")]
    pub display_name: String,
    pub enabled: bool,
    #[sea_orm(column_type = "JsonBinary")]
    pub configuration: Json,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
    pub buyer_managed: bool,
    pub discovery_validated_at: Option<DateTimeWithTimeZone>,
}

impl ActiveModelBehavior for ActiveModel {}
