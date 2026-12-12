//! SeaORM 2.0 dense entity for `realm_authentication_policies`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "realm_authentication_policies")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub realm_id: Uuid,
    #[sea_orm(column_type = "String(StringLen::N(16))")]
    pub otp: String,
    pub otp_roles: Vec<Uuid>,
    pub verify_email: bool,
    pub terms_required: bool,
    pub reset_password_allowed: bool,
    pub updated_at: DateTimeWithTimeZone,
    pub passwordless_email: bool,
}

impl ActiveModelBehavior for ActiveModel {}
