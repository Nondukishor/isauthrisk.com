//! SeaORM 2.0 dense entity for `audit_checkpoints`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "audit_checkpoints")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub chain_seq: i64,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub tip_hash: Vec<u8>,
    pub prev_checkpoint_id: Option<Uuid>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub prev_checkpoint_hash: Option<Vec<u8>>,
    #[sea_orm(column_type = "Text")]
    pub signing_kid: String,
    pub issued_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub signature: Vec<u8>,
}

impl ActiveModelBehavior for ActiveModel {}
