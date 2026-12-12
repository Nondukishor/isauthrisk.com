//! SeaORM 2.0 dense entity for `saml_idp_sessions`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "saml_idp_sessions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_hash: Vec<u8>,
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub sp_client_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub name_id: String,
    #[sea_orm(column_type = "Text")]
    pub name_id_format: String,
    #[sea_orm(column_type = "Text")]
    pub session_index: String,
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
