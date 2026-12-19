//! SeaORM 2.0 dense entity for `audit_events`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "audit_events")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub realm_id: Option<Uuid>,
    pub actor_id: Option<Uuid>,
    #[sea_orm(column_type = "Text")]
    pub action: String,
    pub resource_id: Option<Uuid>,
    pub recorded_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "JsonBinary")]
    pub details: Json,
    #[sea_orm(column_type = "Text")]
    pub actor_kind: String,
    pub chain_seq: i64,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub prev_hash: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub entry_hash: Vec<u8>,
}

impl ActiveModelBehavior for ActiveModel {}
