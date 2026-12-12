//! SeaORM 2.0 dense entity for `webauthn_challenges`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "webauthn_challenges")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub challenge_hash: Vec<u8>,
    pub tenant_id: Uuid,
    pub user_id: Option<Uuid>,
    #[sea_orm(column_type = "Text")]
    pub ceremony: String,
    pub expires_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "JsonBinary")]
    pub state_json: Option<Json>,
    pub ceremony_id: Uuid,
    pub auth_version: i64,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_binding: Option<Vec<u8>>,
}

impl ActiveModelBehavior for ActiveModel {}
