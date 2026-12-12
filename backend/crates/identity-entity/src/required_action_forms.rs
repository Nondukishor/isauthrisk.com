//! SeaORM 2.0 dense entity for `required_action_forms`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "required_action_forms")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub token_hash: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_hash: Vec<u8>,
    #[sea_orm(column_type = "String(StringLen::N(48))")]
    pub action: String,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub return_to: String,
    pub expires_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
