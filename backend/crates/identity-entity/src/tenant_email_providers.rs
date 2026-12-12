//! SeaORM 2.0 dense entity for `tenant_email_providers`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "tenant_email_providers")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub kind: String,
    pub enabled: bool,
    #[sea_orm(column_type = "Text")]
    pub from_address: String,
    #[sea_orm(column_type = "Text")]
    pub from_name: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub smtp_url: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub api_url: Option<String>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub encrypted_credential: Vec<u8>,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
