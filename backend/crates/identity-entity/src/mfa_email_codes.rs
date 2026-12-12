//! SeaORM 2.0 dense entity for `mfa_email_codes`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "mfa_email_codes")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub challenge_hash: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub code_hash: Vec<u8>,
    pub expires_at: DateTimeWithTimeZone,
    pub sends: i32,
    pub last_sent_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
