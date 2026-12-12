//! SeaORM 2.0 dense entity for `mfa_pending`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "mfa_pending")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub token_hash: Vec<u8>,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub return_to: Option<String>,
    pub expires_at: DateTimeWithTimeZone,
    pub attempts: i32,
    #[sea_orm(column_type = "Text")]
    pub first_factor: String,
    pub auth_version: i64,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub source_session_hash: Option<Vec<u8>>,
}

impl ActiveModelBehavior for ActiveModel {}
