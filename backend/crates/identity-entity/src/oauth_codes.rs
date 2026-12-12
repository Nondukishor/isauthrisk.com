//! SeaORM 2.0 dense entity for `oauth_codes`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oauth_codes")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub code_hash: Vec<u8>,
    pub realm_id: Uuid,
    pub client_pk: Uuid,
    pub user_id: Option<Uuid>,
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub redirect_uri: String,
    #[sea_orm(column_type = "Text")]
    pub code_challenge: String,
    #[sea_orm(column_type = "Text")]
    pub scope: String,
    pub expires_at: DateTimeWithTimeZone,
    pub consumed_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(column_type = "Text")]
    pub nonce: Option<String>,
    pub auth_time: i64,
    #[sea_orm(column_type = "JsonBinary")]
    pub amr: Json,
    #[sea_orm(column_type = "Text")]
    pub acr: String,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_hash: Option<Vec<u8>>,
    #[sea_orm(column_type = "Text")]
    pub dpop_jkt: Option<String>,
    pub transient_subject: Option<Uuid>,
}

impl ActiveModelBehavior for ActiveModel {}
