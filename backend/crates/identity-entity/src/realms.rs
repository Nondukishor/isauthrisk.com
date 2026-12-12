//! SeaORM 2.0 dense entity for `realms`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "realms")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub name: String,
    pub enabled: bool,
    #[sea_orm(column_type = "Text")]
    pub environment: String,
    pub workspace_id: Uuid,
    pub created_at: DateTimeWithTimeZone,
    pub login_theme_id: Option<Uuid>,
}

impl ActiveModelBehavior for ActiveModel {}
