//! SeaORM 2.0 dense entity for `oauth_pushed_requests`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oauth_pushed_requests")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub request_hash: Vec<u8>,
    pub realm_id: Uuid,
    pub client_pk: Uuid,
    #[sea_orm(column_type = "JsonBinary")]
    pub parameters: Json,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_hash: Option<Vec<u8>>,
    pub created_at: DateTimeWithTimeZone,
    pub expires_at: DateTimeWithTimeZone,
    pub consumed_at: Option<DateTimeWithTimeZone>,
    pub jar_verified: bool,
}

impl ActiveModelBehavior for ActiveModel {}
