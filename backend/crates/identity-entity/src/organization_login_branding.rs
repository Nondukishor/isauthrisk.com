//! SeaORM 2.0 dense entity for `organization_login_branding`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "organization_login_branding")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub tenant_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub organization_id: Uuid,
    #[sea_orm(column_type = "String(StringLen::N(80))")]
    pub brand_name: String,
    #[sea_orm(column_type = "String(StringLen::N(180))")]
    pub welcome_message: String,
    #[sea_orm(column_type = "String(StringLen::N(7))")]
    pub primary_color: String,
    pub updated_at: DateTimeWithTimeZone,
    pub logo_asset_id: Option<Uuid>,
    pub favicon_asset_id: Option<Uuid>,
    #[sea_orm(column_type = "String(StringLen::N(7))")]
    pub background_color: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub custom_css: Option<String>,
}

impl ActiveModelBehavior for ActiveModel {}
