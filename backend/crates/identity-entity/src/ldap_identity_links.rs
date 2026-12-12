//! SeaORM 2.0 dense entity for `ldap_identity_links`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "ldap_identity_links")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub provider_id: Uuid,
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false, column_type = "Text")]
    pub external_id: String,
    pub user_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub distinguished_name: String,
    pub directory_enabled: bool,
    pub present: bool,
    pub seen_generation: Uuid,
}

impl ActiveModelBehavior for ActiveModel {}
