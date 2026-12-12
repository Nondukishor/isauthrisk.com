//! SeaORM 2.0 dense entity for `federation_saml_replay`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "federation_saml_replay")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub provider_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false, column_type = "Text")]
    pub assertion_id: String,
    #[sea_orm(column_type = "Text")]
    pub response_id: String,
    pub first_seen: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
