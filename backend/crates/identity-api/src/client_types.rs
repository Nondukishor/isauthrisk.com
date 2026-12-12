//! Named client types (`KC-CLIENT-TYPES`): reusable templates declaring default and locked
//! client settings, enforced at client registration, client/application updates, and realm import.
//!
//! Every realm automatically exposes two read-only built-in client types matching Keycloak's
//! standard profiles (`spa` and `service-account`), and operators may register custom per-realm
//! types at `/v1/realms/{realm_id}/client-types`.
use crate::db::RowExt;
use crate::*;
use serde_json::Value;

pub(crate) const BUILTIN_SPA: &str = "spa";
pub(crate) const BUILTIN_SERVICE_ACCOUNT: &str = "service-account";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule<T> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<T>,
    #[serde(default)]
    pub locked: bool,
}

impl<T: Clone + PartialEq + std::fmt::Display> Rule<T> {
    const fn locked_val(val: T) -> Self {
        Self {
            default: Some(val),
            locked: true,
        }
    }

    fn validate(&self, field: &str) -> Result<(), ApiError> {
        if self.locked && self.default.is_none() {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("client type rule '{field}' cannot be locked without a default value"),
            ));
        }
        Ok(())
    }

    /// Resolves a setting at registration: applies `default` when `provided` is `None`,
    /// and rejects `provided == Some(v)` when `locked` and `v != default`.
    fn resolve(&self, field: &str, provided: Option<T>, fallback: T) -> Result<T, ApiError> {
        match provided {
            Some(v) => {
                if self.locked
                    && let Some(expected) = &self.default
                    && &v != expected
                {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("client type locks '{field}' to {expected} (got {v})"),
                    ));
                }
                Ok(v)
            }
            None => Ok(self.default.clone().unwrap_or(fallback)),
        }
    }

    fn resolve_opt(&self, field: &str, provided: Option<T>) -> Result<Option<T>, ApiError> {
        match provided {
            Some(v) => {
                if self.locked
                    && let Some(expected) = &self.default
                    && &v != expected
                {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("client type locks '{field}' to {expected} (got {v})"),
                    ));
                }
                Ok(Some(v))
            }
            None => Ok(self.default.clone()),
        }
    }

    fn check_value(&self, field: &str, actual: &T) -> Result<(), ApiError> {
        if self.locked
            && let Some(expected) = &self.default
            && actual != expected
        {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("client type locks '{field}' to {expected} (got {actual})"),
            ));
        }
        Ok(())
    }

    fn check_opt(&self, field: &str, actual: Option<&T>) -> Result<(), ApiError> {
        if self.locked
            && let Some(expected) = &self.default
            && actual != Some(expected)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("client type locks '{field}' to {expected}"),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientTypeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidential: Option<Rule<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<Rule<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_flow_enabled: Option<Rule<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_credentials_enabled: Option<Rule<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_enabled: Option<Rule<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciba_enabled: Option<Rule<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub third_party: Option<Rule<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_session_required: Option<Rule<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_lifetime_seconds: Option<Rule<i32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token_idle_seconds: Option<Rule<i32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token_absolute_seconds: Option<Rule<i32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token_leeway_seconds: Option<Rule<i32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_lifetime_seconds: Option<Rule<i32>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ClientTypeView {
    pub name: String,
    pub description: String,
    pub builtin: bool,
    pub config: ClientTypeConfig,
}

pub(crate) fn builtin_spa() -> ClientTypeView {
    ClientTypeView {
        name: BUILTIN_SPA.into(),
        description:
            "Browser single-page application using public OAuth 2.0 Authorization Code + PKCE"
                .into(),
        builtin: true,
        config: ClientTypeConfig {
            confidential: Some(Rule::locked_val(false)),
            token_endpoint_auth_method: Some(Rule::locked_val("none".into())),
            standard_flow_enabled: Some(Rule::locked_val(true)),
            client_credentials_enabled: Some(Rule::locked_val(false)),
            device_authorization_enabled: Some(Rule::locked_val(false)),
            ciba_enabled: Some(Rule::locked_val(false)),
            ..Default::default()
        },
    }
}

pub(crate) fn builtin_service_account() -> ClientTypeView {
    ClientTypeView {
        name: BUILTIN_SERVICE_ACCOUNT.into(),
        description: "Confidential machine-to-machine workload with client_credentials only and no interactive browser flows".into(),
        builtin: true,
        config: ClientTypeConfig {
            confidential: Some(Rule::locked_val(true)),
            standard_flow_enabled: Some(Rule::locked_val(false)),
            client_credentials_enabled: Some(Rule::locked_val(true)),
            device_authorization_enabled: Some(Rule::locked_val(false)),
            ciba_enabled: Some(Rule::locked_val(false)),
            third_party: Some(Rule::locked_val(false)),
            ..Default::default()
        },
    }
}

pub(crate) fn validate_name(raw: &str) -> Result<String, ApiError> {
    let n = raw.trim();
    let ok = (2..=63).contains(&n.len())
        && n.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    if !ok {
        return Err(invalid(
            "client type name must be 2-63 lowercase letters, digits, dashes or underscores",
        ));
    }
    Ok(n.to_owned())
}

pub(crate) fn canonical_auth_method(raw: &str) -> Result<&'static str, ApiError> {
    match raw {
        "none" => Ok("none"),
        "client_secret" | "client_secret_basic" | "client_secret_post" => Ok("client_secret"),
        "client_secret_jwt" => Ok("client_secret_jwt"),
        "private_key_jwt" => Ok("private_key_jwt"),
        "federated_jwt" => Ok("federated_jwt"),
        "spiffe_jwt" => Ok("spiffe_jwt"),
        "kubernetes_jwt" => Ok("kubernetes_jwt"),
        _ => Err(invalid(
            "unsupported token_endpoint_auth_method in client type",
        )),
    }
}

impl ClientTypeConfig {
    pub(crate) fn validate(&mut self) -> Result<(), ApiError> {
        if let Some(r) = &self.confidential {
            r.validate("confidential")?;
        }
        if let Some(r) = &mut self.token_endpoint_auth_method {
            r.validate("token_endpoint_auth_method")?;
            if let Some(m) = &r.default {
                r.default = Some(canonical_auth_method(m)?.to_owned());
            }
        }
        if let Some(r) = &self.standard_flow_enabled {
            r.validate("standard_flow_enabled")?;
        }
        if let Some(r) = &self.client_credentials_enabled {
            r.validate("client_credentials_enabled")?;
        }
        if let Some(r) = &self.device_authorization_enabled {
            r.validate("device_authorization_enabled")?;
        }
        if let Some(r) = &self.ciba_enabled {
            r.validate("ciba_enabled")?;
        }
        if let Some(r) = &self.third_party {
            r.validate("third_party")?;
        }
        if let Some(r) = &self.backchannel_logout_session_required {
            r.validate("backchannel_logout_session_required")?;
        }
        let check_ttl =
            |r: &Option<Rule<i32>>, min: i32, max: i32, field: &str| -> Result<(), ApiError> {
                if let Some(rule) = r {
                    rule.validate(field)?;
                    if let Some(v) = rule.default
                        && !(min..=max).contains(&v)
                    {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            format!(
                                "client type '{field}' default must be between {min} and {max}"
                            ),
                        ));
                    }
                }
                Ok(())
            };
        check_ttl(
            &self.access_token_lifetime_seconds,
            60,
            86_400,
            "access_token_lifetime_seconds",
        )?;
        check_ttl(
            &self.refresh_token_idle_seconds,
            60,
            2_592_000,
            "refresh_token_idle_seconds",
        )?;
        check_ttl(
            &self.refresh_token_absolute_seconds,
            60,
            31_536_000,
            "refresh_token_absolute_seconds",
        )?;
        check_ttl(
            &self.refresh_token_leeway_seconds,
            0,
            300,
            "refresh_token_leeway_seconds",
        )?;
        check_ttl(
            &self.id_token_lifetime_seconds,
            60,
            86_400,
            "id_token_lifetime_seconds",
        )?;

        // Cross-field consistency checks so contradictory templates cannot be saved.
        let conf_default = self.confidential.as_ref().and_then(|r| r.default);
        let method_default = self
            .token_endpoint_auth_method
            .as_ref()
            .and_then(|r| r.default.as_deref());
        if conf_default == Some(false) {
            if method_default.is_some_and(|m| m != "none") {
                return Err(invalid(
                    "public client type cannot default to a confidential token_endpoint_auth_method",
                ));
            }
            if self
                .client_credentials_enabled
                .as_ref()
                .and_then(|r| r.default)
                == Some(true)
                || self.ciba_enabled.as_ref().and_then(|r| r.default) == Some(true)
            {
                return Err(invalid(
                    "public client type cannot enable client_credentials or ciba",
                ));
            }
        }
        if conf_default == Some(true) && method_default == Some("none") {
            return Err(invalid(
                "confidential client type cannot use token_endpoint_auth_method=none",
            ));
        }
        if self.standard_flow_enabled.as_ref().and_then(|r| r.default) == Some(false)
            && self.third_party.as_ref().and_then(|r| r.default) == Some(true)
        {
            return Err(invalid(
                "client type with standard_flow_enabled=false cannot set third_party=true",
            ));
        }
        Ok(())
    }
}

/// Input parameters at client registration, where `None` means omitted by caller.
pub(crate) struct RegistrationInput<'a> {
    pub confidential: Option<bool>,
    pub explicit_auth_method: Option<&'a str>,
    pub derived_auth_method: Option<&'a str>,
    pub standard_flow_enabled: Option<bool>,
    pub redirect_uris: &'a [String],
    pub post_logout_redirect_uris: &'a [String],
    pub backchannel_logout_uri: Option<&'a str>,
    pub backchannel_logout_session_required: Option<bool>,
    pub device_authorization_enabled: Option<bool>,
    pub ciba_enabled: Option<bool>,
    pub client_credentials_enabled: Option<bool>,
    pub third_party: Option<bool>,
    pub access_token_lifetime_seconds: Option<i32>,
    pub refresh_token_idle_seconds: Option<i32>,
    pub refresh_token_absolute_seconds: Option<i32>,
    pub refresh_token_leeway_seconds: Option<i32>,
    pub id_token_lifetime_seconds: Option<i32>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedSettings {
    pub confidential: bool,
    pub token_endpoint_auth_method: String,
    pub standard_flow_enabled: bool,
    pub backchannel_logout_session_required: bool,
    pub device_authorization_enabled: bool,
    pub ciba_enabled: bool,
    pub client_credentials_enabled: bool,
    pub third_party: bool,
    pub access_token_lifetime_seconds: Option<i32>,
    pub refresh_token_idle_seconds: Option<i32>,
    pub refresh_token_absolute_seconds: Option<i32>,
    pub refresh_token_leeway_seconds: i32,
    pub id_token_lifetime_seconds: Option<i32>,
}

/// Snapshot of an existing or merged client row for compliance / update checking.
pub(crate) struct ClientSnapshot<'a> {
    pub confidential: bool,
    pub token_endpoint_auth_method: &'a str,
    pub standard_flow_enabled: bool,
    pub redirect_uris: &'a [String],
    pub post_logout_redirect_uris: &'a [String],
    pub backchannel_logout_uri: Option<&'a str>,
    pub backchannel_logout_session_required: bool,
    pub device_authorization_enabled: bool,
    pub ciba_enabled: bool,
    pub client_credentials_enabled: bool,
    pub third_party: bool,
    pub access_token_lifetime_seconds: Option<i32>,
    pub refresh_token_idle_seconds: Option<i32>,
    pub refresh_token_absolute_seconds: Option<i32>,
    pub refresh_token_leeway_seconds: i32,
    pub id_token_lifetime_seconds: Option<i32>,
}

impl ClientTypeConfig {
    pub(crate) fn apply_registration(
        &self,
        inp: RegistrationInput<'_>,
    ) -> Result<ResolvedSettings, ApiError> {
        let map_rule =
            |opt: &Option<Rule<bool>>, field: &str, val: Option<bool>, fallback: bool| match opt {
                Some(r) => r.resolve(field, val, fallback),
                None => Ok(val.unwrap_or(fallback)),
            };
        let mut confidential_fallback = false;
        if let Some(m) = inp
            .explicit_auth_method
            .or(inp.derived_auth_method)
            .and_then(|m| canonical_auth_method(m).ok())
            && m != "none"
        {
            confidential_fallback = true;
        }
        if let Some(r) = &self.token_endpoint_auth_method
            && r.default.as_deref().is_some_and(|m| m != "none")
        {
            confidential_fallback = true;
        }
        let confidential = map_rule(
            &self.confidential,
            "confidential",
            inp.confidential,
            confidential_fallback,
        )?;
        let explicit_method = inp
            .explicit_auth_method
            .map(canonical_auth_method)
            .transpose()?
            .map(str::to_owned);
        let fallback_method = inp
            .derived_auth_method
            .unwrap_or(if confidential {
                "client_secret"
            } else {
                "none"
            })
            .to_owned();
        let token_endpoint_auth_method = match &self.token_endpoint_auth_method {
            Some(r) => r.resolve(
                "token_endpoint_auth_method",
                explicit_method.or_else(|| inp.derived_auth_method.map(str::to_owned)),
                fallback_method,
            )?,
            None => explicit_method.unwrap_or(fallback_method),
        };
        let client_credentials_enabled = map_rule(
            &self.client_credentials_enabled,
            "client_credentials_enabled",
            inp.client_credentials_enabled,
            false,
        )?;
        let standard_fallback = !(inp.redirect_uris.is_empty() && client_credentials_enabled);
        let standard_flow_enabled = map_rule(
            &self.standard_flow_enabled,
            "standard_flow_enabled",
            inp.standard_flow_enabled,
            standard_fallback,
        )?;
        if !standard_flow_enabled
            && (!inp.redirect_uris.is_empty()
                || !inp.post_logout_redirect_uris.is_empty()
                || inp.backchannel_logout_uri.is_some())
        {
            return Err(invalid(
                "client type disables standard_flow_enabled; redirect and logout URIs are not allowed",
            ));
        }
        if standard_flow_enabled && inp.redirect_uris.is_empty() && !client_credentials_enabled {
            return Err(invalid(
                "standard_flow_enabled requires at least one HTTPS redirect_uri",
            ));
        }
        let backchannel_logout_session_required = map_rule(
            &self.backchannel_logout_session_required,
            "backchannel_logout_session_required",
            inp.backchannel_logout_session_required,
            true,
        )?;
        let device_authorization_enabled = map_rule(
            &self.device_authorization_enabled,
            "device_authorization_enabled",
            inp.device_authorization_enabled,
            false,
        )?;
        let ciba_enabled = map_rule(&self.ciba_enabled, "ciba_enabled", inp.ciba_enabled, false)?;
        let third_party = map_rule(&self.third_party, "third_party", inp.third_party, false)?;

        let resolve_ttl = |opt: &Option<Rule<i32>>, field: &str, val: Option<i32>| match opt {
            Some(r) => r.resolve_opt(field, val),
            None => Ok(val),
        };
        let access_token_lifetime_seconds = resolve_ttl(
            &self.access_token_lifetime_seconds,
            "access_token_lifetime_seconds",
            inp.access_token_lifetime_seconds,
        )?;
        let refresh_token_idle_seconds = resolve_ttl(
            &self.refresh_token_idle_seconds,
            "refresh_token_idle_seconds",
            inp.refresh_token_idle_seconds,
        )?;
        let refresh_token_absolute_seconds = resolve_ttl(
            &self.refresh_token_absolute_seconds,
            "refresh_token_absolute_seconds",
            inp.refresh_token_absolute_seconds,
        )?;
        let refresh_token_leeway_seconds = match &self.refresh_token_leeway_seconds {
            Some(r) => r.resolve(
                "refresh_token_leeway_seconds",
                inp.refresh_token_leeway_seconds,
                0,
            )?,
            None => inp.refresh_token_leeway_seconds.unwrap_or(0),
        };
        let id_token_lifetime_seconds = resolve_ttl(
            &self.id_token_lifetime_seconds,
            "id_token_lifetime_seconds",
            inp.id_token_lifetime_seconds,
        )?;

        Ok(ResolvedSettings {
            confidential,
            token_endpoint_auth_method,
            standard_flow_enabled,
            backchannel_logout_session_required,
            device_authorization_enabled,
            ciba_enabled,
            client_credentials_enabled,
            third_party,
            access_token_lifetime_seconds,
            refresh_token_idle_seconds,
            refresh_token_absolute_seconds,
            refresh_token_leeway_seconds,
            id_token_lifetime_seconds,
        })
    }

    pub(crate) fn check_snapshot(&self, snap: &ClientSnapshot<'_>) -> Result<(), ApiError> {
        if let Some(r) = &self.confidential {
            r.check_value("confidential", &snap.confidential)?;
        }
        if let Some(r) = &self.token_endpoint_auth_method {
            let m = canonical_auth_method(snap.token_endpoint_auth_method)?.to_owned();
            r.check_value("token_endpoint_auth_method", &m)?;
        }
        if let Some(r) = &self.standard_flow_enabled {
            r.check_value("standard_flow_enabled", &snap.standard_flow_enabled)?;
        }
        if !snap.standard_flow_enabled
            && (!snap.redirect_uris.is_empty()
                || !snap.post_logout_redirect_uris.is_empty()
                || snap.backchannel_logout_uri.is_some())
        {
            return Err(invalid(
                "client type disables standard_flow_enabled; redirect and logout URIs are not allowed",
            ));
        }
        if let Some(r) = &self.client_credentials_enabled {
            r.check_value(
                "client_credentials_enabled",
                &snap.client_credentials_enabled,
            )?;
        }
        if let Some(r) = &self.device_authorization_enabled {
            r.check_value(
                "device_authorization_enabled",
                &snap.device_authorization_enabled,
            )?;
        }
        if let Some(r) = &self.ciba_enabled {
            r.check_value("ciba_enabled", &snap.ciba_enabled)?;
        }
        if let Some(r) = &self.third_party {
            r.check_value("third_party", &snap.third_party)?;
        }
        if let Some(r) = &self.backchannel_logout_session_required {
            r.check_value(
                "backchannel_logout_session_required",
                &snap.backchannel_logout_session_required,
            )?;
        }
        if let Some(r) = &self.access_token_lifetime_seconds {
            r.check_opt(
                "access_token_lifetime_seconds",
                snap.access_token_lifetime_seconds.as_ref(),
            )?;
        }
        if let Some(r) = &self.refresh_token_idle_seconds {
            r.check_opt(
                "refresh_token_idle_seconds",
                snap.refresh_token_idle_seconds.as_ref(),
            )?;
        }
        if let Some(r) = &self.refresh_token_absolute_seconds {
            r.check_opt(
                "refresh_token_absolute_seconds",
                snap.refresh_token_absolute_seconds.as_ref(),
            )?;
        }
        if let Some(r) = &self.refresh_token_leeway_seconds {
            r.check_value(
                "refresh_token_leeway_seconds",
                &snap.refresh_token_leeway_seconds,
            )?;
        }
        if let Some(r) = &self.id_token_lifetime_seconds {
            r.check_opt(
                "id_token_lifetime_seconds",
                snap.id_token_lifetime_seconds.as_ref(),
            )?;
        }
        Ok(())
    }
}

pub(crate) async fn resolve_type(
    pool: &crate::db::DbPool,
    realm: Uuid,
    name_raw: &str,
) -> Result<ClientTypeView, ApiError> {
    let name = validate_name(name_raw)?;
    if name == BUILTIN_SPA {
        return Ok(builtin_spa());
    }
    if name == BUILTIN_SERVICE_ACCOUNT {
        return Ok(builtin_service_account());
    }
    let row = crate::db::raw(
        "SELECT description, config FROM realm_client_types WHERE realm_id = $1 AND name = $2",
    )
    .bind(realm)
    .bind(&name)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("unknown client_type_name '{name}'"),
        )
    })?;
    let raw_cfg: Value = row.col("config").map_err(db_error)?;
    let config: ClientTypeConfig = serde_json::from_value(raw_cfg)
        .map_err(|_| invalid("invalid stored client type config"))?;
    Ok(ClientTypeView {
        name,
        description: row.col("description").map_err(db_error)?,
        builtin: false,
        config,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateClientType {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub config: ClientTypeConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateClientType {
    #[serde(default)]
    pub description: Option<String>,
    pub config: ClientTypeConfig,
}

pub(crate) async fn list(
    State(s): State<Shared>,
    Path(realm_id): Path<Uuid>,
) -> Result<Json<Vec<ClientTypeView>>, ApiError> {
    let exists: bool = crate::db::raw("SELECT EXISTS(SELECT 1 FROM realms WHERE id = $1)")
        .bind(realm_id)
        .fetch_scalar_one(&s.pool)
        .await
        .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "realm not found".into()));
    }
    let rows = crate::db::raw(
        "SELECT name, description, config FROM realm_client_types WHERE realm_id = $1 ORDER BY name",
    )
    .bind(realm_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = vec![builtin_spa(), builtin_service_account()];
    for r in rows {
        let raw: Value = r.col("config").map_err(db_error)?;
        let config: ClientTypeConfig = serde_json::from_value(raw)
            .map_err(|_| invalid("invalid stored client type config"))?;
        out.push(ClientTypeView {
            name: r.col("name").map_err(db_error)?,
            description: r.col("description").map_err(db_error)?,
            builtin: false,
            config,
        });
    }
    Ok(Json(out))
}

pub(crate) async fn create(
    State(s): State<Shared>,
    Path(realm_id): Path<Uuid>,
    Json(mut req): Json<CreateClientType>,
) -> Result<(StatusCode, Json<ClientTypeView>), ApiError> {
    let name = validate_name(&req.name)?;
    if matches!(name.as_str(), BUILTIN_SPA | BUILTIN_SERVICE_ACCOUNT) {
        return Err((
            StatusCode::CONFLICT,
            "cannot redefine built-in client type".into(),
        ));
    }
    let desc = req.description.trim().to_owned();
    if desc.chars().count() > 500 || desc.chars().any(char::is_control) {
        return Err(invalid(
            "client type description must be <= 500 non-control characters",
        ));
    }
    req.config.validate()?;
    let cfg_json = serde_json::to_value(&req.config).map_err(|_| invalid("invalid config"))?;
    let tenant_id: Uuid = crate::db::raw("SELECT tenant_id FROM realms WHERE id = $1 AND enabled")
        .bind(realm_id)
        .fetch_scalar_optional(&s.pool)
        .await
        .map_err(db_error)?
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))?;
    let id = Uuid::new_v4();
    crate::db::raw(
        "INSERT INTO realm_client_types(id, realm_id, tenant_id, name, description, config)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(realm_id)
    .bind(tenant_id)
    .bind(&name)
    .bind(&desc)
    .bind(&cfg_json)
    .execute(&s.pool)
    .await
    .map_err(|e| match &e {
        _ if crate::db::db_constraint(&e) == Some("realm_client_types_realm_name_unique") => (
            StatusCode::CONFLICT,
            "client type already exists in realm".into(),
        ),
        _ => db_error(e),
    })?;
    audit(&s.pool, tenant_id, "client_type.created", id).await?;
    Ok((
        StatusCode::CREATED,
        Json(ClientTypeView {
            name,
            description: desc,
            builtin: false,
            config: req.config,
        }),
    ))
}

pub(crate) async fn update(
    State(s): State<Shared>,
    Path((realm_id, raw_name)): Path<(Uuid, String)>,
    Json(mut req): Json<UpdateClientType>,
) -> Result<Json<ClientTypeView>, ApiError> {
    let name = validate_name(&raw_name)?;
    if matches!(name.as_str(), BUILTIN_SPA | BUILTIN_SERVICE_ACCOUNT) {
        return Err((
            StatusCode::FORBIDDEN,
            "built-in client types are read-only".into(),
        ));
    }
    req.config.validate()?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let row = crate::db::raw(
        "SELECT id, tenant_id, description FROM realm_client_types WHERE realm_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(realm_id)
    .bind(&name)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "client type not found".into()))?;
    let id: Uuid = row.col("id").map_err(db_error)?;
    let tenant_id: Uuid = row.col("tenant_id").map_err(db_error)?;
    let desc = match req.description {
        Some(d) => {
            let trimmed = d.trim().to_owned();
            if trimmed.chars().count() > 500 || trimmed.chars().any(char::is_control) {
                return Err(invalid(
                    "client type description must be <= 500 non-control characters",
                ));
            }
            trimmed
        }
        None => row.col("description").map_err(db_error)?,
    };

    // Verify all existing bound clients in the realm comply with the updated locked rules.
    let bound = crate::db::raw(
        "SELECT client_id, client_type, standard_flow_enabled, redirect_uris,
                post_logout_redirect_uris, backchannel_logout_uri,
                backchannel_logout_session_required, device_authorization_enabled,
                ciba_enabled, client_credentials_enabled, third_party,
                access_token_lifetime_seconds, refresh_token_idle_seconds,
                refresh_token_absolute_seconds, refresh_token_leeway_seconds,
                id_token_lifetime_seconds,
                CASE WHEN client_type='public' THEN 'none'
                     WHEN k8s_cluster_id IS NOT NULL THEN 'kubernetes_jwt'
                     WHEN spiffe_trust_domain_id IS NOT NULL THEN 'spiffe_jwt'
                     WHEN federated_idp_id IS NOT NULL THEN 'federated_jwt'
                     WHEN jwks IS NOT NULL THEN 'private_key_jwt'
                     WHEN secret_jwt_encrypted IS NOT NULL THEN 'client_secret_jwt'
                     ELSE 'client_secret' END AS method
         FROM oauth_clients
         WHERE realm_id = $1 AND client_type_name = $2 AND buyer_deleted_at IS NULL",
    )
    .bind(realm_id)
    .bind(&name)
    .fetch_all(&tx)
    .await
    .map_err(db_error)?;
    for c in bound {
        let client_id: String = c.col("client_id").map_err(db_error)?;
        let redirects: Vec<String> =
            serde_json::from_value(c.col("redirect_uris").map_err(db_error)?)
                .map_err(|_| invalid("invalid stored redirect_uris"))?;
        let post_logout: Vec<String> =
            serde_json::from_value(c.col("post_logout_redirect_uris").map_err(db_error)?)
                .map_err(|_| invalid("invalid stored post_logout_redirect_uris"))?;
        let bcl_uri: Option<String> = c.col("backchannel_logout_uri").map_err(db_error)?;
        let method: String = c.col("method").map_err(db_error)?;
        let snap = ClientSnapshot {
            confidential: c.col::<String>("client_type").map_err(db_error)? == "confidential",
            token_endpoint_auth_method: &method,
            standard_flow_enabled: c.col("standard_flow_enabled").map_err(db_error)?,
            redirect_uris: &redirects,
            post_logout_redirect_uris: &post_logout,
            backchannel_logout_uri: bcl_uri.as_deref(),
            backchannel_logout_session_required: c
                .col("backchannel_logout_session_required")
                .map_err(db_error)?,
            device_authorization_enabled: c
                .col("device_authorization_enabled")
                .map_err(db_error)?,
            ciba_enabled: c.col("ciba_enabled").map_err(db_error)?,
            client_credentials_enabled: c.col("client_credentials_enabled").map_err(db_error)?,
            third_party: c.col("third_party").map_err(db_error)?,
            access_token_lifetime_seconds: c
                .col("access_token_lifetime_seconds")
                .map_err(db_error)?,
            refresh_token_idle_seconds: c.col("refresh_token_idle_seconds").map_err(db_error)?,
            refresh_token_absolute_seconds: c
                .col("refresh_token_absolute_seconds")
                .map_err(db_error)?,
            refresh_token_leeway_seconds: c
                .col("refresh_token_leeway_seconds")
                .map_err(db_error)?,
            id_token_lifetime_seconds: c.col("id_token_lifetime_seconds").map_err(db_error)?,
        };
        if let Err((_, msg)) = req.config.check_snapshot(&snap) {
            return Err((
                StatusCode::CONFLICT,
                format!("existing client '{client_id}' violates updated type: {msg}"),
            ));
        }
    }

    let cfg_json = serde_json::to_value(&req.config).map_err(|_| invalid("invalid config"))?;
    crate::db::raw(
        "UPDATE realm_client_types SET description = $2, config = $3, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(&desc)
    .bind(&cfg_json)
    .execute(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    audit(&s.pool, tenant_id, "client_type.updated", id).await?;
    Ok(Json(ClientTypeView {
        name,
        description: desc,
        builtin: false,
        config: req.config,
    }))
}

pub(crate) async fn delete(
    State(s): State<Shared>,
    Path((realm_id, raw_name)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let name = validate_name(&raw_name)?;
    if matches!(name.as_str(), BUILTIN_SPA | BUILTIN_SERVICE_ACCOUNT) {
        return Err((
            StatusCode::FORBIDDEN,
            "built-in client types cannot be deleted".into(),
        ));
    }
    let in_use: bool = crate::db::raw(
        "SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE realm_id = $1 AND client_type_name = $2 AND buyer_deleted_at IS NULL)",
    )
    .bind(realm_id)
    .bind(&name)
    .fetch_scalar_one(&s.pool)
    .await
    .map_err(db_error)?;
    if in_use {
        return Err((
            StatusCode::CONFLICT,
            "client type is still assigned to one or more clients".into(),
        ));
    }
    let row = crate::db::raw(
        "DELETE FROM realm_client_types WHERE realm_id = $1 AND name = $2 RETURNING id, tenant_id",
    )
    .bind(realm_id)
    .bind(&name)
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    .ok_or((StatusCode::NOT_FOUND, "client type not found".into()))?;
    audit(
        &s.pool,
        row.col("tenant_id").map_err(db_error)?,
        "client_type.deleted",
        row.col("id").map_err(db_error)?,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_spa_and_service_account_apply_defaults_and_reject_locked_overrides() {
        let spa = builtin_spa();
        let redirect = vec!["https://spa.example/cb".to_string()];
        let resolved = spa
            .config
            .apply_registration(RegistrationInput {
                confidential: None,
                explicit_auth_method: None,
                derived_auth_method: None,
                standard_flow_enabled: None,
                redirect_uris: &redirect,
                post_logout_redirect_uris: &[],
                backchannel_logout_uri: None,
                backchannel_logout_session_required: None,
                device_authorization_enabled: None,
                ciba_enabled: None,
                client_credentials_enabled: None,
                third_party: None,
                access_token_lifetime_seconds: None,
                refresh_token_idle_seconds: None,
                refresh_token_absolute_seconds: None,
                refresh_token_leeway_seconds: None,
                id_token_lifetime_seconds: None,
            })
            .unwrap();
        assert!(!resolved.confidential);
        assert_eq!(resolved.token_endpoint_auth_method, "none");
        assert!(resolved.standard_flow_enabled);
        assert!(!resolved.client_credentials_enabled);

        // Overriding locked confidential=true on spa fails.
        assert!(
            spa.config
                .apply_registration(RegistrationInput {
                    confidential: Some(true),
                    explicit_auth_method: None,
                    derived_auth_method: None,
                    standard_flow_enabled: None,
                    redirect_uris: &redirect,
                    post_logout_redirect_uris: &[],
                    backchannel_logout_uri: None,
                    backchannel_logout_session_required: None,
                    device_authorization_enabled: None,
                    ciba_enabled: None,
                    client_credentials_enabled: None,
                    third_party: None,
                    access_token_lifetime_seconds: None,
                    refresh_token_idle_seconds: None,
                    refresh_token_absolute_seconds: None,
                    refresh_token_leeway_seconds: None,
                    id_token_lifetime_seconds: None,
                })
                .is_err()
        );

        // Built-in service-account defaults to confidential=true, client_credentials=true, standard_flow=false
        let sa = builtin_service_account();
        let sa_resolved = sa
            .config
            .apply_registration(RegistrationInput {
                confidential: None,
                explicit_auth_method: None,
                derived_auth_method: None,
                standard_flow_enabled: None,
                redirect_uris: &[],
                post_logout_redirect_uris: &[],
                backchannel_logout_uri: None,
                backchannel_logout_session_required: None,
                device_authorization_enabled: None,
                ciba_enabled: None,
                client_credentials_enabled: None,
                third_party: None,
                access_token_lifetime_seconds: None,
                refresh_token_idle_seconds: None,
                refresh_token_absolute_seconds: None,
                refresh_token_leeway_seconds: None,
                id_token_lifetime_seconds: None,
            })
            .unwrap();
        assert!(sa_resolved.confidential);
        assert!(sa_resolved.client_credentials_enabled);
        assert!(!sa_resolved.standard_flow_enabled);
        assert_eq!(sa_resolved.token_endpoint_auth_method, "client_secret");

        // Supplying redirect_uris on service-account fails because standard_flow_enabled is locked false.
        assert!(
            sa.config
                .apply_registration(RegistrationInput {
                    confidential: None,
                    explicit_auth_method: None,
                    derived_auth_method: None,
                    standard_flow_enabled: None,
                    redirect_uris: &redirect,
                    post_logout_redirect_uris: &[],
                    backchannel_logout_uri: None,
                    backchannel_logout_session_required: None,
                    device_authorization_enabled: None,
                    ciba_enabled: None,
                    client_credentials_enabled: None,
                    third_party: None,
                    access_token_lifetime_seconds: None,
                    refresh_token_idle_seconds: None,
                    refresh_token_absolute_seconds: None,
                    refresh_token_leeway_seconds: None,
                    id_token_lifetime_seconds: None,
                })
                .is_err()
        );
    }

    #[test]
    fn custom_type_validation_rejects_contradictions() {
        let mut bad_locked = ClientTypeConfig {
            access_token_lifetime_seconds: Some(Rule {
                default: None,
                locked: true,
            }),
            ..Default::default()
        };
        assert!(bad_locked.validate().is_err());

        let mut bad_pub_cc = ClientTypeConfig {
            confidential: Some(Rule::locked_val(false)),
            client_credentials_enabled: Some(Rule::locked_val(true)),
            ..Default::default()
        };
        assert!(bad_pub_cc.validate().is_err());
    }
}
