//! SeaORM 2.0 dense entity for `realm_signing_keys`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "realm_signing_keys")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub kid: String,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub encrypted_seed: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub public_key: Vec<u8>,
    #[sea_orm(column_type = "Text")]
    pub state: String,
    pub created_at: DateTimeWithTimeZone,
    pub publish_until: Option<DateTimeWithTimeZone>,
    #[sea_orm(column_type = "Text")]
    pub algorithm: String,
}

impl ActiveModelBehavior for ActiveModel {}
