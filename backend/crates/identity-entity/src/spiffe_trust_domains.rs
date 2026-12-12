//! SeaORM 2.0 dense entity for `spiffe_trust_domains`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "spiffe_trust_domains")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub realm_id: Uuid,
    pub tenant_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub trust_domain: String,
    #[sea_orm(column_type = "JsonBinary")]
    pub bundle: Json,
    #[sea_orm(column_type = "Text")]
    pub bundle_endpoint: Option<String>,
    pub bundle_fetched_at: Option<DateTimeWithTimeZone>,
    pub enabled: bool,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}
