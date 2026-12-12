//! SeaORM 2.0 dense entity for `user_form_responses`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "user_form_responses")]
pub struct Model {
    pub tenant_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub form_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: Uuid,
    pub form_version: i32,
    #[sea_orm(column_type = "JsonBinary")]
    pub answers: Json,
    pub submitted_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
