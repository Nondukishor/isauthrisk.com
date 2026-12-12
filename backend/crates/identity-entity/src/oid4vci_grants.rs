//! SeaORM 2.0 dense entity for `oid4vci_grants`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oid4vci_grants")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub token_hash: Vec<u8>,
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub config_id: Uuid,
    pub offer_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub client_id: Option<String>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub c_nonce_hash: Vec<u8>,
    pub c_nonce_expires_at: DateTimeWithTimeZone,
    pub expires_at: DateTimeWithTimeZone,
    pub revoked_at: Option<DateTimeWithTimeZone>,
    pub issued_count: i32,
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
