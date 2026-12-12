//! SeaORM 2.0 dense entity for `docker_registry_clients`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "docker_registry_clients")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub service: String,
    pub enabled: bool,
    #[sea_orm(column_type = "JsonBinary")]
    pub allowed_repositories: Json,
    #[sea_orm(column_type = "JsonBinary")]
    pub allowed_actions: Json,
    pub token_ttl_seconds: i32,
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
