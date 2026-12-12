//! SeaORM 2.0 dense entity for `login_branding_assets`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "login_branding_assets")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub content: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub sha256: Vec<u8>,
    pub width: i32,
    pub height: i32,
    pub created_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "String(StringLen::N(64))")]
    pub content_type: String,
    #[sea_orm(column_type = "String(StringLen::N(32))")]
    pub asset_type: String,
}

impl ActiveModelBehavior for ActiveModel {}
