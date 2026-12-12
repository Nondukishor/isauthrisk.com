//! SeaORM 2.0 dense entity for `client_role_mappings`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "client_role_mappings")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub client_pk: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub role_id: Uuid,
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
}

impl ActiveModelBehavior for ActiveModel {}
