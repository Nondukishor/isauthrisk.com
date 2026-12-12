//! SeaORM 2.0 dense entity for `oauth_device_requests`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oauth_device_requests")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub device_hash: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub user_code_hash: Vec<u8>,
    pub realm_id: Uuid,
    pub client_pk: Uuid,
    #[sea_orm(column_type = "Text")]
    pub requested_scope: String,
    #[sea_orm(column_type = "Text")]
    pub granted_scope: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub status: String,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_hash: Option<Vec<u8>>,
    pub interval_seconds: i32,
    pub last_polled_at: Option<DateTimeWithTimeZone>,
    pub created_at: DateTimeWithTimeZone,
    pub expires_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "Text")]
    pub kind: String,
    pub request_id: Uuid,
    pub target_user_id: Option<Uuid>,
    #[sea_orm(column_type = "Text")]
    pub binding_message: Option<String>,
    pub target_tenant_id: Option<Uuid>,
}

impl ActiveModelBehavior for ActiveModel {}
