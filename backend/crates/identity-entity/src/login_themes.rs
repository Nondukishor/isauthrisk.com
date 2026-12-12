//! SeaORM 2.0 dense entity for `login_themes`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "login_themes")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub name: String,
    #[sea_orm(column_type = "Text")]
    pub version: String,
    #[sea_orm(column_type = "Text")]
    pub css: String,
    #[sea_orm(column_type = "Text")]
    pub primary_color: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub background_color: Option<String>,
    #[sea_orm(column_type = "JsonBinary")]
    pub messages: Json,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub logo: Option<Vec<u8>>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub favicon: Option<Vec<u8>>,
    #[sea_orm(column_type = "Text")]
    pub favicon_content_type: Option<String>,
    pub installed_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "Text")]
    pub layout: Option<String>,
}

impl ActiveModelBehavior for ActiveModel {}
