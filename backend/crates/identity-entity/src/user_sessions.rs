//! SeaORM 2.0 dense entity for `user_sessions`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "user_sessions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Option<Uuid>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub token_hash: Vec<u8>,
    pub created_at: DateTimeWithTimeZone,
    pub expires_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "JsonBinary")]
    pub amr: Json,
    #[sea_orm(column_type = "Text")]
    pub acr: String,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub cookie_hash: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub previous_cookie_hash: Option<Vec<u8>>,
    pub previous_valid_until: Option<DateTimeWithTimeZone>,
    pub refresh_expires_at: DateTimeWithTimeZone,
    pub realm_id: Uuid,
    pub impersonator_id: Option<Uuid>,
    pub transient_subject: Option<Uuid>,
    #[sea_orm(column_type = "JsonBinary")]
    pub transient_claims: Option<Json>,
}

impl ActiveModelBehavior for ActiveModel {}
