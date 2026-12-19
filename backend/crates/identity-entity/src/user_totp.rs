//! SeaORM 2.0 dense entity for `user_totp`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "user_totp")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub tenant_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: Uuid,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub seed_encrypted: Vec<u8>,
    pub enabled: bool,
    pub created_at: DateTimeWithTimeZone,
    pub last_counter: i64,
    pub setup_attempts: i32,
}

impl ActiveModelBehavior for ActiveModel {}
