//! SeaORM 2.0 dense entity for `oauth_clients`.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oauth_clients")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub realm_id: Uuid,
    #[sea_orm(column_type = "Text")]
    pub client_id: String,
    pub enabled: bool,
    #[sea_orm(column_type = "JsonBinary")]
    pub redirect_uris: Json,
    #[sea_orm(column_type = "Text")]
    pub client_type: String,
    #[sea_orm(column_type = "Text")]
    pub secret_hash: Option<String>,
    pub device_authorization_enabled: bool,
    pub ciba_enabled: bool,
    #[sea_orm(column_type = "JsonBinary")]
    pub post_logout_redirect_uris: Json,
    pub buyer_revision: i32,
    pub buyer_deleted_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub display_name: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub application_type: Option<String>,
    pub third_party: bool,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
    #[sea_orm(column_type = "Text")]
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub access_token_lifetime_seconds: Option<i32>,
    pub refresh_token_idle_seconds: Option<i32>,
    pub refresh_token_absolute_seconds: Option<i32>,
    pub refresh_token_leeway_seconds: i32,
    pub id_token_lifetime_seconds: Option<i32>,
    pub client_credentials_enabled: bool,
    #[sea_orm(column_type = "JsonBinary")]
    pub jwks: Option<Json>,
    #[sea_orm(column_type = "Text")]
    pub rotated_secret_hash: Option<String>,
    pub rotated_secret_expires_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(column_type = "Text")]
    pub jwks_uri: Option<String>,
    pub jwks_fetched_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub secret_jwt_encrypted: Option<Vec<u8>>,
    #[sea_orm(column_type = "Text")]
    pub builtin: Option<String>,
    pub federated_idp_id: Option<Uuid>,
    #[sea_orm(column_type = "Text")]
    pub federated_subject: Option<String>,
    pub spiffe_trust_domain_id: Option<Uuid>,
    #[sea_orm(column_type = "Text")]
    pub spiffe_id: Option<String>,
    pub k8s_cluster_id: Option<Uuid>,
    #[sea_orm(column_type = "Text")]
    pub k8s_namespace: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub k8s_service_account: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub client_type_name: Option<String>,
    pub standard_flow_enabled: bool,
    pub require_signed_request_object: bool,
    pub dynamically_registered: bool,
    #[sea_orm(column_type = "VarBinary(StringLen::None)")]
    pub registration_access_token_hash: Option<Vec<u8>>,
    #[sea_orm(column_type = "Text")]
    pub dcr_client_name: Option<String>,
}

impl ActiveModelBehavior for ActiveModel {}
