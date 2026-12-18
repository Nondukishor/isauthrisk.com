//! Administrative configuration for future federation modules, not a federation runtime.
use crate::db;
use crate::{ApiError, Shared, db_error, invalid};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use identity_entity::{external_identity_providers, realms};
use sea_orm::{EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

#[derive(Deserialize)]
pub(crate) struct NewProvider {
    realm_id: Uuid,
    alias: String,
    protocol: String,
    display_name: String,
    configuration: Option<Map<String, Value>>,
}
#[derive(Serialize)]
pub(crate) struct Provider {
    id: Uuid,
    realm_id: Uuid,
    alias: String,
    protocol: String,
    display_name: String,
    enabled: bool,
    configuration: Value,
}

fn validate_provider(p: &NewProvider) -> Result<(), ApiError> {
    if p.alias.len() < 2
        || p.alias.len() > 100
        || !p
            .alias
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(invalid("invalid provider alias"));
    }
    if p.display_name.trim().is_empty() || p.display_name.len() > 200 {
        return Err(invalid("invalid display name"));
    }
    if !matches!(p.protocol.as_str(), "oidc" | "saml" | "ldap" | "kerberos") {
        return Err(invalid("invalid protocol"));
    }
    let cfg = p.configuration.as_ref();
    // Store only public protocol metadata. Secrets must be supplied by a secret manager when runtime federation is implemented.
    if cfg.is_some_and(|m| {
        m.len() > 32
            || m.keys().any(|k| {
                let k = k.to_ascii_lowercase();
                k.contains("secret")
                    || k.contains("password")
                    || k.contains("private")
                    || k.contains("token")
                    || k.contains("credential")
            })
            || m.values().any(|v| v.to_string().len() > 2048)
    }) {
        return Err(invalid(
            "configuration exceeds limits or includes credential material",
        ));
    }
    if let Some(flow) = cfg.and_then(|m| m.get("first_login_flow"))
        && (matches!(p.protocol.as_str(), "ldap" | "kerberos")
            || !matches!(flow.as_str(), Some("link_only" | "create_or_link")))
    {
        return Err(invalid(
            "first_login_flow must be link_only or create_or_link (OIDC/SAML only)",
        ));
    }
    if let Some(transient) = cfg.and_then(|m| m.get("transient_users")) {
        let Some(flag) = transient.as_bool() else {
            return Err(invalid("transient_users must be a boolean"));
        };
        if !matches!(p.protocol.as_str(), "oidc" | "saml") {
            return Err(invalid(
                "transient_users is supported for OIDC and SAML providers only",
            ));
        }
        if flag
            && cfg
                .and_then(|m| m.get("first_login_flow"))
                .and_then(Value::as_str)
                == Some("create_or_link")
        {
            return Err(invalid(
                "transient_users cannot be combined with first_login_flow=create_or_link",
            ));
        }
    }
    if p.protocol == "ldap" {
        crate::federation_ldap::validate_config(&Value::Object(cfg.cloned().unwrap_or_default()))?;
    }
    if p.protocol == "kerberos" {
        crate::federation_kerberos::validate_config(&Value::Object(
            cfg.cloned().unwrap_or_default(),
        ))?;
    }
    if p.protocol == "saml" {
        for field in ["idp_entity_id", "sso_redirect_url"] {
            if cfg
                .and_then(|m| m.get(field))
                .and_then(Value::as_str)
                .filter(|v| !v.trim().is_empty() && v.len() < 2048)
                .is_none()
            {
                return Err(invalid("SAML IdP entity ID and SSO redirect URL required"));
            }
        }
        for field in ["sso_redirect_url", "slo_redirect_url"] {
            let Some(value) = cfg.and_then(|m| m.get(field)) else {
                continue;
            };
            let parsed = value
                .as_str()
                .filter(|v| v.len() < 2048)
                .and_then(|v| url::Url::parse(v).ok())
                .ok_or(invalid("invalid SAML endpoint URL"))?;
            if parsed.scheme() != "https"
                || parsed.host_str().is_none()
                || parsed.username() != ""
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(invalid("SAML endpoint URLs must use HTTPS"));
            }
        }
    }
    if p.protocol == "oidc" {
        let client = cfg
            .and_then(|m| m.get("client_id"))
            .and_then(Value::as_str)
            .ok_or(invalid("client_id required"))?;
        if client.trim().is_empty() || client.len() > 250 {
            return Err(invalid("invalid client_id"));
        }
        let issuer = cfg
            .and_then(|m| m.get("issuer"))
            .and_then(Value::as_str)
            .ok_or(invalid("issuer required"))?;
        let parsed = crate::federation_net::remote_url(issuer).map_err(|_| {
            invalid("issuer must be an HTTPS origin/path without query or credentials")
        })?;
        if parsed.query().is_some() {
            return Err(invalid(
                "issuer must be an HTTPS origin/path without query or credentials",
            ));
        }
    }
    Ok(())
}

pub(crate) async fn create(
    State(s): State<Shared>,
    Json(req): Json<NewProvider>,
) -> Result<(StatusCode, Json<Provider>), ApiError> {
    validate_provider(&req)?;
    let id = Uuid::new_v4();
    let cfg = Value::Object(req.configuration.unwrap_or_default());
    let row=db::raw("INSERT INTO external_identity_providers (id,realm_id,alias,protocol,display_name,configuration) SELECT $1,r.id,$3,$4,$5,$6 FROM realms r WHERE r.id=$2 AND r.enabled RETURNING id")
 .bind(id).bind(req.realm_id).bind(&req.alias).bind(&req.protocol).bind(&req.display_name).bind(&cfg).fetch_optional(&s.pool).await.map_err(db_error)?;
    if row.is_none() {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let tenant = realms::Entity::find_by_id(req.realm_id)
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?
        .tenant_id;
    crate::audit(&s.pool, tenant, "identity_provider.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(Provider {
            id,
            realm_id: req.realm_id,
            alias: req.alias,
            protocol: req.protocol,
            display_name: req.display_name,
            enabled: false,
            configuration: cfg,
        }),
    ))
}

pub(crate) async fn list(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Vec<Provider>>, ApiError> {
    let rows = external_identity_providers::Entity::find()
        .filter(external_identity_providers::COLUMN.realm_id.eq(realm))
        .order_by_asc(external_identity_providers::Column::Alias)
        .limit(500)
        .all(&s.pool)
        .await
        .map_err(db_error)?;
    let result = rows
        .into_iter()
        .map(|r| Provider {
            id: r.id,
            realm_id: r.realm_id,
            alias: r.alias,
            protocol: r.protocol,
            display_name: r.display_name,
            enabled: r.enabled,
            configuration: r.configuration,
        })
        .collect();
    Ok(Json(result))
}

pub(crate) async fn remove(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
) -> Result<StatusCode, ApiError> {
    let done = external_identity_providers::Entity::delete_many()
        .filter(external_identity_providers::COLUMN.realm_id.eq(realm))
        .filter(external_identity_providers::COLUMN.alias.eq(alias))
        .exec(&s.pool)
        .await
        .map_err(db_error)?
        .rows_affected;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "provider not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_secret_in_provider_metadata() {
        let p = NewProvider {
            realm_id: Uuid::nil(),
            alias: "enterprise".into(),
            protocol: "oidc".into(),
            display_name: "Enterprise".into(),
            configuration: Some(Map::from_iter([
                (
                    "issuer".into(),
                    Value::String("https://idp.example.org".into()),
                ),
                ("client_secret".into(), Value::String("leak".into())),
            ])),
        };
        assert!(validate_provider(&p).is_err());
    }
    fn public_oidc_provider() -> NewProvider {
        NewProvider {
            realm_id: Uuid::nil(),
            alias: "enterprise".into(),
            protocol: "oidc".into(),
            display_name: "Enterprise".into(),
            configuration: Some(Map::from_iter([
                (
                    "issuer".into(),
                    Value::String("https://idp.example.org/realms/example".into()),
                ),
                ("client_id".into(), Value::String("identity-test".into())),
            ])),
        }
    }
    #[test]
    fn accepts_public_oidc_config() {
        assert!(validate_provider(&public_oidc_provider()).is_ok());
        let mut t = public_oidc_provider();
        t.configuration
            .as_mut()
            .unwrap()
            .insert("transient_users".into(), Value::Bool(true));
        assert!(validate_provider(&t).is_ok());
        // Cannot combine transient_users with create_or_link or non-boolean values or LDAP.
        t.configuration.as_mut().unwrap().insert(
            "first_login_flow".into(),
            Value::String("create_or_link".into()),
        );
        assert!(validate_provider(&t).is_err());
        let mut bad_type = public_oidc_provider();
        bad_type
            .configuration
            .as_mut()
            .unwrap()
            .insert("transient_users".into(), Value::String("true".into()));
        assert!(validate_provider(&bad_type).is_err());
    }
    #[test]
    fn rejects_missing_client_and_unsafe_issuer() {
        let mut p = public_oidc_provider();
        p.configuration.as_mut().unwrap().remove("client_id");
        assert!(validate_provider(&p).is_err());
        for issuer in [
            "http://idp.example.org",
            "https://user:password@idp.example.org",
            "https://idp.example.org?query",
            "https://idp.example.org#fragment",
            "https://127.0.0.1/realms/a",
            "https://169.254.169.254",
            "https://[fd00::1]",
        ] {
            let mut p = public_oidc_provider();
            p.configuration
                .as_mut()
                .unwrap()
                .insert("issuer".into(), Value::String(issuer.into()));
            assert!(validate_provider(&p).is_err());
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct ProviderStatus {
    enabled: bool,
}
pub(crate) async fn set_enabled(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    Json(req): Json<ProviderStatus>,
) -> Result<StatusCode, ApiError> {
    let result=db::raw("UPDATE external_identity_providers SET enabled=$3,updated_at=now() WHERE realm_id=$1 AND alias=$2")
 .bind(realm).bind(alias).bind(req.enabled).execute(&s.pool).await.map_err(db_error)?;
    if result == 0 {
        return Err((StatusCode::NOT_FOUND, "provider not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}
