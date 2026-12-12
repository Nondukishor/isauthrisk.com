//! SeaORM 2.0 dense entity for `authz_permissions`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "authz_permissions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub name: String,
    pub resource_id: Option<Uuid>,
    pub scope_id: Option<Uuid>,
    pub policy_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub decision_strategy: String,
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
