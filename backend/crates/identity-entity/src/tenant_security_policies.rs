//! SeaORM 2.0 dense entity for `tenant_security_policies`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "tenant_security_policies")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub tenant_id: Uuid,
    pub password_min_bytes: i16,
    pub session_lifetime_minutes: i16,
    pub login_max_attempts: i16,
    pub login_window_minutes: i16,
    pub login_lockout_minutes: i16,
    pub updated_at: DateTimeWithTimeZone,
    pub password_min_character_classes: i16,
    pub password_history: i16,
    #[sea_orm(column_type = "Text")]
    pub breached_password_check: String,
}

impl ActiveModelBehavior for ActiveModel {}
