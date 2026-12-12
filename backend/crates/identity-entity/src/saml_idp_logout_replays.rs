//! SeaORM 2.0 dense entity for `saml_idp_logout_replays`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "saml_idp_logout_replays")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub sp_client_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false, column_type = "Text")]
    pub request_id: String,
    pub expires_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
