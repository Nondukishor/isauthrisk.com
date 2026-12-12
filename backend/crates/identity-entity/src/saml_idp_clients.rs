//! SeaORM 2.0 dense entity for `saml_idp_clients`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "saml_idp_clients")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub entity_id: String,
    #[sea_orm(column_type = "Text")]
    pub acs_url: String,
    #[sea_orm(column_type = "Text")]
    pub name_id_format: String,
    pub enabled: bool,
    pub created_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "Text")]
    pub sp_signing_cert_pem: Option<String>,
    pub want_authn_requests_signed: bool,
    pub include_attributes: bool,
    pub idp_initiated_sso_enabled: bool,
    #[sea_orm(column_type = "Text")]
    pub slo_url: Option<String>,
}

impl ActiveModelBehavior for ActiveModel {}
