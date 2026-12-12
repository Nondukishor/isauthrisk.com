//! SeaORM 2.0 dense entity for `users`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "users")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub username: String,
    pub enabled: bool,
    #[sea_orm(column_type = "String(StringLen::N(254))")]
    pub email: Option<String>,
    pub email_verified: bool,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub first_name: Option<String>,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub last_name: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub external_id: Option<String>,
    pub scim_deleted_at: Option<DateTimeWithTimeZone>,
    pub scim_created_at: DateTimeWithTimeZone,
    pub scim_updated_at: DateTimeWithTimeZone,
    pub auth_version: i64,
    pub created_at: Option<DateTimeWithTimeZone>,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "JsonBinary")]
    pub user_metadata: Json,
    #[sea_orm(column_type = "JsonBinary")]
    pub app_metadata: Json,
    #[sea_orm(column_type = "Text")]
    pub pending_email: Option<String>,
}

impl ActiveModelBehavior for ActiveModel {}
