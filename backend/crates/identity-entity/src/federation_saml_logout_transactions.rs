//! SeaORM 2.0 dense entity for `federation_saml_logout_transactions`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "federation_saml_logout_transactions")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub relay_hash: Vec<u8>,
    pub realm_id: Uuid,
    pub provider_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub request_id: String,
    pub user_id: Option<Uuid>,
    pub created_at: DateTimeWithTimeZone,
    pub expires_at: DateTimeWithTimeZone,
    pub tenant_id: Uuid,
    pub transient_subject: Option<Uuid>,
}

impl ActiveModelBehavior for ActiveModel {}
