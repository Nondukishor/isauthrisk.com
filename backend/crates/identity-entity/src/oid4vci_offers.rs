//! SeaORM 2.0 dense entity for `oid4vci_offers`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oid4vci_offers")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub config_id: Uuid,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub pre_auth_code_hash: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub tx_code_hash: Option<Vec<u8>>,
    #[sea_orm(column_type = "Text")]
    pub tx_code_input_mode: Option<String>,
    pub tx_code_length: Option<i32>,
    #[sea_orm(column_type = "Text")]
    pub tx_code_description: Option<String>,
    pub failed_attempts: i32,
    pub expires_at: DateTimeWithTimeZone,
    pub consumed_at: Option<DateTimeWithTimeZone>,
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
