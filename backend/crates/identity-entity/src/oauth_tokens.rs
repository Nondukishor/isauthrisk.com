//! SeaORM 2.0 dense entity for `oauth_tokens`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oauth_tokens")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub token_hash: Vec<u8>,
    pub family_id: Uuid,
    pub realm_id: Uuid,
    pub client_pk: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Option<Uuid>,
    #[sea_orm(column_type = "Text")]
    pub kind: String,
    #[sea_orm(column_type = "Text")]
    pub scope: String,
    pub created_at: DateTimeWithTimeZone,
    pub expires_at: DateTimeWithTimeZone,
    pub revoked_at: Option<DateTimeWithTimeZone>,
    pub consumed_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_hash: Option<Vec<u8>>,
    #[sea_orm(column_type = "Text")]
    pub dpop_jkt: Option<String>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub parent_token_hash: Option<Vec<u8>>,
    #[sea_orm(column_type = "JsonBinary")]
    pub hook_claims: Json,
    pub absolute_expires_at: Option<DateTimeWithTimeZone>,
    pub external_provider_id: Option<Uuid>,
    pub transient_subject: Option<Uuid>,
}

impl ActiveModelBehavior for ActiveModel {}
