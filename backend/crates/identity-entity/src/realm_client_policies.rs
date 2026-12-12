//! SeaORM 2.0 dense entity for `realm_client_policies`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "realm_client_policies")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
    pub require_confidential: bool,
    pub client_auth_methods: Vec<String>,
    pub require_par: bool,
    pub require_dpop: bool,
    pub updated_at: DateTimeWithTimeZone,
    pub require_jar: bool,
}

impl ActiveModelBehavior for ActiveModel {}
