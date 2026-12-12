//! SeaORM 2.0 dense entity for `user_session_retired_cookies`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "user_session_retired_cookies")]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        column_type = "VarBinary(StringLen::None)"
    )]
    pub cookie_hash: Vec<u8>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub session_token_hash: Vec<u8>,
    pub retired_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
