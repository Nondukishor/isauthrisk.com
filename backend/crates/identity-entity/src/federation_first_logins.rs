//! SeaORM 2.0 dense entity for `federation_first_logins`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "federation_first_logins")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub token_hash: Vec<u8>,
    pub realm_id: Uuid,
    pub provider_id: Uuid,
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "String(StringLen::N(8))")]
    pub protocol: String,
    #[sea_orm(column_type = "Text")]
    pub issuer: String,
    #[sea_orm(column_type = "Text")]
    pub external_sub: String,
    #[sea_orm(column_type = "String(StringLen::N(200))")]
    pub username_hint: Option<String>,
    #[sea_orm(column_type = "String(StringLen::N(254))")]
    pub email_hint: Option<String>,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub first_name_hint: Option<String>,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub last_name_hint: Option<String>,
    #[sea_orm(column_type = "JsonBinary")]
    pub session_data: Json,
    #[sea_orm(column_type = "Text")]
    pub return_to: String,
    pub attempts: i32,
    pub expires_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
