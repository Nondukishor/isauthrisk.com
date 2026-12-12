//! SeaORM 2.0 dense entity for `transient_session_consents`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "transient_session_consents")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub session_hash: Vec<u8>,
    pub realm_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub client_pk: Uuid,
    #[sea_orm(primary_key, auto_increment = false, column_type = "Text")]
    pub scope: String,
    pub granted_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
