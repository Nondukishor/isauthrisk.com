//! SeaORM 2.0 dense entity for `federation_saml_sessions`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "federation_saml_sessions")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub session_hash: Vec<u8>,
    pub realm_id: Uuid,
    pub provider_id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Option<Uuid>,
    #[sea_orm(column_type = "Text")]
    pub name_id: String,
    #[sea_orm(column_type = "Text")]
    pub name_id_format: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub session_index: Option<String>,
    pub created_at: DateTimeWithTimeZone,
    pub transient_subject: Option<Uuid>,
}

impl ActiveModelBehavior for ActiveModel {}
