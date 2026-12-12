//! Client scopes, protocol mappers and the claims they may add.
//! A mapper runs only for a scope that was granted and consented. It cannot overwrite
//! protocol claims, and a realm role is included only when this client maps it and the
//! user holds it. Clients with no scope assignments keep the historical openid-only grant.
use crate::db::RowExt;
use crate::*;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{Map, Value, json};

const RESERVED: &[&str] = &[
    "acr",
    "amr",
    "at_hash",
    "aud",
    "auth_time",
    "azp",
    "c_hash",
    "exp",
    "iat",
    "iss",
    "jti",
    "nbf",
    "nonce",
    "sub",
    "sid",
    "typ",
];

pub(crate) struct Prepared {
    pub scope: String,
    pub consented: bool,
}

fn scope_name(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=64).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b':' | b'-' | b'.')
        })
}
/// The parameter of a dynamic scope request (`group:<parameter>`). Only a small, safe character
/// set is accepted before the client's pattern is tried, so `*`, `%`, quotes, slashes and
/// whitespace never reach a token or the consent page as a parameter.
fn parameter_ok(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn limited(pattern: &str) -> Result<Regex, &'static str> {
    RegexBuilder::new(pattern)
        .size_limit(1 << 16)
        .dfa_size_limit(1 << 16)
        .nest_limit(16)
        .build()
        .map_err(|_| "invalid parameter pattern")
}

/// Compiles a dynamic scope's parameter pattern so it must match the whole parameter. The pattern
/// is first parsed alone, so it cannot close the anchoring group (`a)|(.*`) and match anything.
pub(crate) fn parameter_pattern(pattern: &str) -> Result<Regex, &'static str> {
    if !(1..=200).contains(&pattern.len()) {
        return Err("invalid parameter pattern");
    }
    limited(pattern)?;
    limited(&format!("^(?:{pattern})$"))
}

/// A dynamic scope's name is a plain scope name without `:`, so `name:parameter` is unambiguous.
pub(crate) fn dynamic_scope_ok(name: &str, pattern: &str) -> Result<(), &'static str> {
    if !scope_name(name) || name.contains(':') || matches!(name, "openid" | "account") {
        return Err("invalid dynamic scope name");
    }
    parameter_pattern(pattern).map(|_| ())
}

fn mapper_name(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=64).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}
fn claim_name(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        && !RESERVED.contains(&v)
}

/// `assigned` is `(name, kind)` for the client's static scopes and `dynamic` is `(name, pattern)`
/// for its dynamic ones, which are always optional and are requested as `name:parameter`.
/// `blocked` scopes fail a role policy and are left out.
/// An empty static assignment list is the legacy client: the only legal request is `openid`.
pub(crate) fn resolve(
    requested: &str,
    assigned: &[(&str, &str)],
    dynamic: &[(&str, &Regex)],
    blocked: &[&str],
) -> Result<Vec<String>, ()> {
    let parts: Vec<&str> = requested.split_ascii_whitespace().collect();
    if assigned.is_empty() {
        return if parts == ["openid"] {
            Ok(vec!["openid".into()])
        } else {
            Err(())
        };
    }
    let mut seen = HashSet::new();
    let mut parameterized = Vec::new();
    for part in &parts {
        if !seen.insert(*part) {
            return Err(());
        }
        if assigned.iter().any(|(name, _)| name == part) {
            continue;
        }
        let (name, parameter) = part.split_once(':').ok_or(())?;
        let (_, pattern) = dynamic.iter().find(|(n, _)| *n == name).ok_or(())?;
        if !parameter_ok(parameter) || !pattern.is_match(parameter) {
            return Err(());
        }
        if !blocked.contains(&name) {
            parameterized.push((*part).to_string());
        }
    }
    let mut out: Vec<String> = assigned
        .iter()
        .filter(|(name, kind)| {
            (*kind == "default" || parts.contains(name)) && !blocked.contains(name)
        })
        .map(|(name, _)| (*name).to_string())
        .collect();
    out.extend(parameterized);
    if !out.iter().any(|s| s == "openid") {
        return Err(());
    }
    out.sort();
    Ok(out)
}

/// A client's assigned scopes, split into static `(name, kind)` and dynamic `(name, pattern)`.
struct Assigned {
    fixed: Vec<(String, String)>,
    dynamic: Vec<(String, Regex)>,
}
impl Assigned {
    fn from_rows(rows: &[crate::db::DbRow]) -> Result<Self, ApiError> {
        let mut out = Assigned {
            fixed: Vec::new(),
            dynamic: Vec::new(),
        };
        for r in rows {
            let name: String = r.col("name").map_err(db_error)?;
            match r
                .col::<Option<String>>("parameter_pattern")
                .map_err(db_error)?
            {
                // Patterns are validated when stored; a stored one that no longer compiles is a
                // server fault, never a reason to accept the scope.
                Some(p) => out.dynamic.push((
                    name,
                    parameter_pattern(&p).map_err(|_| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error".to_string(),
                        )
                    })?,
                )),
                None => out.fixed.push((name, r.col("kind").map_err(db_error)?)),
            }
        }
        Ok(out)
    }
    fn resolve(&self, requested: &str, blocked: &[&str]) -> Result<Vec<String>, ApiError> {
        let fixed: Vec<(&str, &str)> = self
            .fixed
            .iter()
            .map(|(n, k)| (n.as_str(), k.as_str()))
            .collect();
        let dynamic: Vec<(&str, &Regex)> =
            self.dynamic.iter().map(|(n, p)| (n.as_str(), p)).collect();
        resolve(requested, &fixed, &dynamic, blocked)
            .map_err(|()| (StatusCode::BAD_REQUEST, "invalid_scope".into()))
    }
}

/// Client-level scope validation before any user is authenticated (PAR/device).
pub(crate) async fn validate_requested(
    pool: &crate::db::DbPool,
    realm: Uuid,
    client: Uuid,
    requested: &str,
) -> Result<(), ApiError> {
    let rows = crate::db::raw("SELECT s.name,a.kind,s.parameter_pattern FROM client_scope_assignments a JOIN client_scopes s ON s.id=a.scope_id AND s.tenant_id=a.tenant_id WHERE a.client_pk=$1 AND a.realm_id=$2")
        .bind(client).bind(realm).fetch_all(pool).await.map_err(db_error)?;
    Assigned::from_rows(&rows)?.resolve(requested, &[])?;
    Ok(())
}

pub(crate) async fn prepare(
    pool: &crate::db::DbPool,
    realm: Uuid,
    client: Uuid,
    tenant: Uuid,
    user: Uuid,
    requested: &str,
) -> Result<Prepared, ApiError> {
    prepare_for_session(pool, realm, client, tenant, user, None, requested).await
}

pub(crate) async fn prepare_for_session(
    pool: &crate::db::DbPool,
    realm: Uuid,
    client: Uuid,
    tenant: Uuid,
    user: Uuid,
    session_hash: Option<&[u8]>,
    requested: &str,
) -> Result<Prepared, ApiError> {
    let rows = crate::db::raw(
        "SELECT s.name, a.kind, s.parameter_pattern, NOT EXISTS (SELECT 1 FROM client_scope_policies p WHERE p.scope_id=s.id AND p.tenant_id=s.tenant_id AND NOT user_has_role($4,$5,p.role_id)) AS allowed FROM client_scope_assignments a JOIN client_scopes s ON s.id=a.scope_id AND s.tenant_id=a.tenant_id WHERE a.client_pk=$1 AND a.realm_id=$2 AND a.tenant_id=$3",
    )
    .bind(client)
    .bind(realm)
    .bind(tenant)
    .bind(tenant)
    .bind(user)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let assigned = Assigned::from_rows(&rows)?;
    let blocked: Vec<String> = rows
        .iter()
        .filter(|r| r.col::<bool>("allowed").ok() == Some(false))
        .map(|r| r.col("name"))
        .collect::<Result<_, _>>()
        .map_err(db_error)?;
    let blocked_ref: Vec<&str> = blocked.iter().map(String::as_str).collect();
    let scopes = assigned.resolve(requested, &blocked_ref)?;
    let is_transient = match session_hash {
        Some(sh) => crate::transient::session_claims(pool, sh).await?.is_some(),
        None => false,
    };
    let count: i64 = if is_transient {
        crate::db::raw(
            "SELECT CASE WHEN EXISTS(SELECT 1 FROM oauth_clients WHERE id=$2 AND realm_id=$1 AND builtin IS NOT NULL) THEN cardinality($4::text[]) ELSE (SELECT count(*) FROM transient_session_consents WHERE session_hash=$3 AND realm_id=$1 AND client_pk=$2 AND scope = ANY($4)) END",
        )
        .bind(realm)
        .bind(client)
        .bind(session_hash)
        .bind(&scopes)
        .fetch_scalar_one(pool)
        .await
        .map_err(db_error)?
    } else {
        // A built-in client (the account console) never asks for consent, as in Keycloak.
        crate::db::raw(
            "SELECT CASE WHEN EXISTS(SELECT 1 FROM oauth_clients WHERE id=$2 AND realm_id=$1 AND builtin IS NOT NULL) THEN cardinality($5::text[]) ELSE (SELECT count(*) FROM oauth_consents WHERE realm_id=$1 AND client_pk=$2 AND tenant_id=$3 AND user_id=$4 AND scope = ANY($5)) END",
        )
        .bind(realm)
        .bind(client)
        .bind(tenant)
        .bind(user)
        .bind(&scopes)
        .fetch_scalar_one(pool)
        .await
        .map_err(db_error)?
    };
    Ok(Prepared {
        consented: count == scopes.len() as i64,
        scope: scopes.join(" "),
    })
}

/// Claims for the granted scope names. `id_token` selects the ID-token destination;
/// otherwise the claim is for UserInfo. Policy failure and a missing grant both omit the claim.
pub(crate) async fn claims(
    pool: &crate::db::DbPool,
    realm: Uuid,
    client: Uuid,
    tenant: Uuid,
    user: Uuid,
    scope: &str,
    id_token: bool,
) -> Result<Map<String, Value>, ApiError> {
    claims_for_session(pool, realm, client, (tenant, user), None, scope, id_token).await
}

pub(crate) async fn claims_for_session(
    pool: &crate::db::DbPool,
    realm: Uuid,
    client: Uuid,
    (tenant, user): (Uuid, Uuid),
    session_hash: Option<&[u8]>,
    scope: &str,
    id_token: bool,
) -> Result<Map<String, Value>, ApiError> {
    let granted: Vec<&str> = scope.split_ascii_whitespace().collect();
    let (username, email, verified, given, family, user_metadata, app_metadata, roles) = if let Some(
        sh,
    ) =
        session_hash
        && let Some((_, tc)) = crate::transient::session_claims(pool, sh).await?
    {
        (
            tc["username"].as_str().unwrap_or_default().to_owned(),
            tc["email"].as_str().map(str::to_owned),
            false,
            tc["first_name"].as_str().map(str::to_owned),
            tc["last_name"].as_str().map(str::to_owned),
            json!({}),
            json!({}),
            Vec::<String>::new(),
        )
    } else {
        let user_row = crate::db::raw(
                "SELECT username,email,email_verified,first_name,last_name,user_metadata,app_metadata FROM users WHERE tenant_id=$1 AND id=$2 AND enabled",
            )
            .bind(tenant)
            .bind(user)
            .fetch_optional(pool)
            .await
            .map_err(db_error)?
            .ok_or((StatusCode::UNAUTHORIZED, "invalid_token".into()))?;
        let roles: Vec<String> = crate::db::raw(
                "SELECT r.name FROM client_role_mappings m JOIN roles r ON r.tenant_id=m.tenant_id AND r.id=m.role_id WHERE m.client_pk=$1 AND m.realm_id=$2 AND m.tenant_id=$3 AND user_has_role($3,$4,r.id) ORDER BY r.name",
            )
            .bind(client)
            .bind(realm)
            .bind(tenant)
            .bind(user)
            .fetch_scalar_all(pool)
            .await
            .map_err(db_error)?;
        (
            user_row.col::<String>("username").map_err(db_error)?,
            user_row.col::<Option<String>>("email").map_err(db_error)?,
            user_row.col::<bool>("email_verified").map_err(db_error)?,
            user_row
                .col::<Option<String>>("first_name")
                .map_err(db_error)?,
            user_row
                .col::<Option<String>>("last_name")
                .map_err(db_error)?,
            user_row.col::<Value>("user_metadata").map_err(db_error)?,
            user_row.col::<Value>("app_metadata").map_err(db_error)?,
            roles,
        )
    };
    let mappers = crate::db::raw(
        "SELECT s.name, m.mapper_type, m.config FROM client_scope_mappers m JOIN client_scopes s ON s.id=m.scope_id AND s.tenant_id=m.tenant_id JOIN client_scope_assignments a ON a.scope_id=s.id AND a.tenant_id=s.tenant_id AND a.client_pk=$1 AND a.realm_id=$2 WHERE s.realm_id=$2 AND NOT EXISTS (SELECT 1 FROM client_scope_policies p WHERE p.scope_id=s.id AND p.tenant_id=s.tenant_id AND NOT user_has_role($3,$4,p.role_id))",
    )
    .bind(client)
    .bind(realm)
    .bind(tenant)
    .bind(user)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let mut out = Map::new();
    for row in mappers {
        let name: String = row.col("name").map_err(db_error)?;
        if !granted.iter().any(|g| *g == name) {
            continue;
        }
        let kind: String = row.col("mapper_type").map_err(db_error)?;
        let config: Value = row.col("config").map_err(db_error)?;
        let Some(claim) = config["claim"].as_str().filter(|c| claim_name(c)) else {
            continue;
        };
        let wanted = if id_token {
            config["id_token"].as_bool() == Some(true)
        } else {
            config["userinfo"].as_bool() == Some(true)
        };
        if !wanted {
            continue;
        }
        let value = match kind.as_str() {
            "user_property" => match config["property"].as_str() {
                Some("username") => Some(json!(username)),
                Some("email") => email.clone().map(|v| json!(v)),
                Some("email_verified") => email.is_some().then(|| json!(verified)),
                Some("given_name") => given.clone().map(|v| json!(v)),
                Some("family_name") => family.clone().map(|v| json!(v)),
                _ => None,
            },
            "realm_roles" if !roles.is_empty() => Some(json!(roles)),
            "user_metadata" => metadata_claim(&user_metadata, config["property"].as_str()),
            "app_metadata" => metadata_claim(&app_metadata, config["property"].as_str()),
            _ => None,
        };
        if let Some(value) = value
            && out.insert(claim.to_string(), value).is_some()
        {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()));
        }
    }
    Ok(out)
}

/// One top-level attribute, or the whole object when no property is configured. Absent, null
/// and empty values add no claim.
fn metadata_claim(metadata: &Value, property: Option<&str>) -> Option<Value> {
    let value = match property {
        Some(key) => metadata.get(key)?.clone(),
        None => metadata.clone(),
    };
    match &value {
        Value::Null => None,
        Value::Object(map) if map.is_empty() => None,
        _ => Some(value),
    }
}

pub(crate) async fn discovery_lists(
    pool: &crate::db::DbPool,
    realm: Uuid,
) -> Result<(Vec<String>, Vec<String>), ApiError> {
    let mut scopes: Vec<String> =
        // A dynamic scope's bare name is not requestable, so it is not advertised.
        crate::db::raw("SELECT name FROM client_scopes WHERE realm_id=$1 AND parameter_pattern IS NULL")
            .bind(realm)
            .fetch_scalar_all(pool)
            .await
            .map_err(db_error)?;
    if !scopes.iter().any(|s| s == "openid") {
        scopes.push("openid".into());
    }
    scopes.sort();
    let mut claims = [
        "iss",
        "sub",
        "sid",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "amr",
        "acr",
    ]
    .into_iter()
    .map(str::to_string)
    .collect::<Vec<_>>();
    let extra: Vec<String> = crate::db::raw(
        "SELECT DISTINCT m.config->>'claim' FROM client_scope_mappers m JOIN client_scopes s ON s.id=m.scope_id AND s.tenant_id=m.tenant_id WHERE s.realm_id=$1 AND m.config->>'claim' IS NOT NULL",
    )
    .bind(realm)
    .fetch_scalar_all(pool)
    .await
    .map_err(db_error)?;
    for claim in extra {
        if claim_name(&claim) && !claims.iter().any(|c| c == &claim) {
            claims.push(claim);
        }
    }
    Ok((scopes, claims))
}

fn not_found() -> ApiError {
    (StatusCode::NOT_FOUND, "not found".into())
}
fn bad(message: &'static str) -> ApiError {
    (StatusCode::BAD_REQUEST, message.into())
}

#[derive(Deserialize)]
pub(crate) struct NewScope {
    name: String,
    /// Makes the scope dynamic (KC-DYNAMIC-SCOPES): requested as `name:parameter`.
    #[serde(default)]
    parameter_pattern: Option<String>,
}
pub(crate) async fn create_scope(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(req): Json<NewScope>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !scope_name(&req.name) {
        return Err(bad("invalid scope name"));
    }
    if let Some(pattern) = &req.parameter_pattern {
        dynamic_scope_ok(&req.name, pattern).map_err(bad)?;
    }
    let id = Uuid::new_v4();
    let done = crate::db::raw(
        "INSERT INTO client_scopes(id,realm_id,tenant_id,name,parameter_pattern) SELECT $1,r.id,r.tenant_id,$3,$4 FROM realms r WHERE r.id=$2 AND r.enabled",
    )
    .bind(id)
    .bind(realm)
    .bind(&req.name)
    .bind(&req.parameter_pattern)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    if done == 0 {
        return Err(not_found());
    }
    audit(
        &s.pool,
        realm_tenant(&s.pool, realm).await?,
        "client_scope.created",
        id,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": req.name, "parameter_pattern": req.parameter_pattern})),
    ))
}

/// The realm's client scopes, including the built-in `openid` and `account` ones.
pub(crate) async fn list_scopes(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Vec<Value>>, ApiError> {
    realm_tenant(&s.pool, realm).await?;
    let rows = crate::db::raw(
        "SELECT id,name,parameter_pattern FROM client_scopes WHERE realm_id=$1 ORDER BY name",
    )
    .bind(realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    rows.iter()
        .map(|r| {
            Ok(json!({
                "id": r.col::<Uuid>("id").map_err(db_error)?,
                "name": r.col::<String>("name").map_err(db_error)?,
                "parameter_pattern": r.col::<Option<String>>("parameter_pattern").map_err(db_error)?,
            }))
        })
        .collect::<Result<Vec<_>, ApiError>>()
        .map(Json)
}

/// Whether the realm's scope is dynamic. An unknown scope is not dynamic; callers then report it.
async fn dynamic(pool: &crate::db::DbPool, realm: Uuid, scope: Uuid) -> Result<bool, ApiError> {
    Ok(crate::db::raw(
        "SELECT parameter_pattern IS NOT NULL FROM client_scopes WHERE id=$1 AND realm_id=$2",
    )
    .bind(scope)
    .bind(realm)
    .fetch_scalar_optional::<bool, _>(pool)
    .await
    .map_err(db_error)?
    .unwrap_or(false))
}

async fn realm_tenant(pool: &crate::db::DbPool, realm: Uuid) -> Result<Uuid, ApiError> {
    crate::db::raw("SELECT tenant_id FROM realms WHERE id=$1 AND enabled")
        .bind(realm)
        .fetch_scalar_optional(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(not_found)
}

#[derive(Deserialize)]
pub(crate) struct NewMapper {
    name: String,
    mapper_type: String,
    config: Value,
}
pub(crate) fn canonical_mapper(kind: &str, config: &Value) -> Result<Value, &'static str> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        claim: String,
        #[serde(default)]
        property: Option<String>,
        id_token: bool,
        userinfo: bool,
    }
    let fields: Fields = serde_json::from_value(config.clone()).map_err(|_| "invalid mapper")?;
    if !claim_name(&fields.claim) || (!fields.id_token && !fields.userinfo) {
        return Err("invalid mapper");
    }
    match kind {
        "user_property" => {
            if !matches!(
                fields.property.as_deref(),
                Some("username" | "email" | "email_verified" | "given_name" | "family_name")
            ) {
                return Err("invalid mapper");
            }
            Ok(
                json!({"claim": fields.claim, "property": fields.property, "id_token": fields.id_token, "userinfo": fields.userinfo}),
            )
        }
        "user_metadata" | "app_metadata" => {
            // `property` names one top-level metadata key; without it the whole object is mapped.
            if fields
                .property
                .as_deref()
                .is_some_and(|key| !crate::user_metadata::key_ok(key))
            {
                return Err("invalid mapper");
            }
            let mut out = json!({"claim": fields.claim, "id_token": fields.id_token, "userinfo": fields.userinfo});
            if let Some(property) = fields.property {
                out["property"] = json!(property);
            }
            Ok(out)
        }
        "realm_roles" => {
            if fields.property.is_some() {
                return Err("invalid mapper");
            }
            Ok(
                json!({"claim": fields.claim, "id_token": fields.id_token, "userinfo": fields.userinfo}),
            )
        }
        _ => Err("invalid mapper"),
    }
}
pub(crate) async fn create_mapper(
    Path((realm, scope)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(req): Json<NewMapper>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !mapper_name(&req.name) {
        return Err(bad("invalid mapper"));
    }
    let config = canonical_mapper(&req.mapper_type, &req.config).map_err(bad)?;
    let claim = config["claim"]
        .as_str()
        .ok_or_else(|| bad("invalid mapper"))?;
    let clash: Option<i32> = crate::db::raw(
        "SELECT 1 FROM client_scope_mappers WHERE scope_id=$1 AND tenant_id=(SELECT tenant_id FROM client_scopes WHERE id=$1 AND realm_id=$2) AND config->>'claim'=$3",
    )
    .bind(scope)
    .bind(realm)
    .bind(claim)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?;
    if clash.is_some() {
        return Err((StatusCode::CONFLICT, "duplicate claim".into()));
    }
    if dynamic(&s.pool, realm, scope).await? {
        return Err(bad("a dynamic scope has no protocol mappers"));
    }
    let id = Uuid::new_v4();
    let done = crate::db::raw(
        "INSERT INTO client_scope_mappers(id,scope_id,tenant_id,name,mapper_type,config) SELECT $1,s.id,s.tenant_id,$4,$5,$6 FROM client_scopes s WHERE s.id=$2 AND s.realm_id=$3 AND s.parameter_pattern IS NULL",
    )
    .bind(id)
    .bind(scope)
    .bind(realm)
    .bind(&req.name)
    .bind(&req.mapper_type)
    .bind(&config)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    if done == 0 {
        return Err(not_found());
    }
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

#[derive(Deserialize)]
pub(crate) struct NewPolicy {
    role_id: Uuid,
}
pub(crate) async fn create_policy(
    Path((realm, scope)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(req): Json<NewPolicy>,
) -> Result<StatusCode, ApiError> {
    let name: Option<String> =
        crate::db::raw("SELECT name FROM client_scopes WHERE id=$1 AND realm_id=$2")
            .bind(scope)
            .bind(realm)
            .fetch_scalar_optional(&s.pool)
            .await
            .map_err(db_error)?;
    if name.as_deref() == Some("openid") {
        return Err(bad("openid cannot require a role"));
    }
    let done = crate::db::raw(
        "INSERT INTO client_scope_policies(scope_id,role_id,tenant_id) SELECT s.id,r.id,s.tenant_id FROM client_scopes s JOIN realms realm ON realm.id=s.realm_id JOIN roles r ON r.tenant_id=realm.tenant_id AND r.id=$3 WHERE s.id=$1 AND s.realm_id=$2",
    )
    .bind(scope)
    .bind(realm)
    .bind(req.role_id)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    if done == 0 {
        return Err(not_found());
    }
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
pub(crate) struct Assignment {
    scope_id: Uuid,
    kind: String,
}
pub(crate) async fn assign_scope(
    Path((realm, client)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(req): Json<Assignment>,
) -> Result<StatusCode, ApiError> {
    if req.kind != "default" && req.kind != "optional" {
        return Err(bad("invalid scope assignment"));
    }
    // As in Keycloak, a dynamic scope is only ever optional: it needs a requested parameter.
    if req.kind == "default" && dynamic(&s.pool, realm, req.scope_id).await? {
        return Err(bad("a dynamic scope can only be optional"));
    }
    let clash: Option<i32> = crate::db::raw(
        "SELECT 1 FROM client_scope_mappers mine JOIN client_scope_mappers other ON other.tenant_id=mine.tenant_id AND other.scope_id<>mine.scope_id AND other.config->>'claim'=mine.config->>'claim' JOIN client_scope_assignments a ON a.scope_id=other.scope_id AND a.client_pk=$1 AND a.realm_id=$2 WHERE mine.scope_id=$3",
    )
    .bind(client)
    .bind(realm)
    .bind(req.scope_id)
    .fetch_scalar_optional(&s.pool)
    .await
    .map_err(db_error)?;
    if clash.is_some() {
        return Err((StatusCode::CONFLICT, "duplicate claim".into()));
    }
    let done = crate::db::raw(
        "INSERT INTO client_scope_assignments(client_pk,scope_id,realm_id,tenant_id,kind) SELECT c.id,s.id,c.realm_id,realm.tenant_id,$4 FROM oauth_clients c JOIN realms realm ON realm.id=c.realm_id JOIN client_scopes s ON s.id=$3 AND s.realm_id=c.realm_id AND s.tenant_id=realm.tenant_id AND (s.parameter_pattern IS NULL OR $4='optional') WHERE c.id=$1 AND c.realm_id=$2 AND c.enabled AND realm.enabled",
    )
    .bind(client)
    .bind(realm)
    .bind(req.scope_id)
    .bind(&req.kind)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    if done == 0 {
        return Err(not_found());
    }
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
pub(crate) struct RoleMapping {
    role_id: Uuid,
}
pub(crate) async fn map_role(
    Path((realm, client)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(req): Json<RoleMapping>,
) -> Result<StatusCode, ApiError> {
    let done = crate::db::raw(
        "INSERT INTO client_role_mappings(client_pk,role_id,realm_id,tenant_id) SELECT c.id,r.id,c.realm_id,realm.tenant_id FROM oauth_clients c JOIN realms realm ON realm.id=c.realm_id JOIN roles r ON r.tenant_id=realm.tenant_id AND r.id=$3 WHERE c.id=$1 AND c.realm_id=$2 AND c.enabled",
    )
    .bind(client)
    .bind(realm)
    .bind(req.role_id)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    if done == 0 {
        return Err(not_found());
    }
    Ok(StatusCode::CREATED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_resolution_and_legacy_clients() {
        assert_eq!(resolve("openid", &[], &[], &[]).unwrap(), vec!["openid"]);
        assert!(resolve("openid email", &[], &[], &[]).is_err());
        assert!(resolve("openid openid", &[], &[], &[]).is_err());
        let assigned = [
            ("openid", "default"),
            ("profile", "default"),
            ("email", "optional"),
            ("roles", "optional"),
        ];
        assert_eq!(
            resolve("openid", &assigned, &[], &[]).unwrap(),
            vec!["openid", "profile"]
        );
        assert_eq!(
            resolve("openid email roles", &assigned, &[], &["email"]).unwrap(),
            vec!["openid", "profile", "roles"]
        );
        assert!(resolve("openid calendar", &assigned, &[], &[]).is_err());
        assert!(resolve("openid openid", &assigned, &[], &[]).is_err());
        assert_eq!(
            resolve("email", &assigned, &[], &[]).unwrap(),
            vec!["email", "openid", "profile"]
        );
        let optional_openid = [("openid", "optional"), ("email", "optional")];
        assert!(resolve("email", &optional_openid, &[], &[]).is_err());
    }

    #[test]
    fn dynamic_scope_parameters() {
        let assigned = [("openid", "default"), ("profile", "default")];
        let group = parameter_pattern("[0-9]{1,6}").unwrap();
        let dynamic = [("group", &group)];
        assert_eq!(
            resolve("openid group:42", &assigned, &dynamic, &[]).unwrap(),
            vec!["group:42", "openid", "profile"]
        );
        assert_eq!(
            resolve("openid group:1 group:2", &assigned, &dynamic, &[]).unwrap(),
            vec!["group:1", "group:2", "openid", "profile"]
        );
        // A role policy on the dynamic scope drops every parameterized request for it.
        assert_eq!(
            resolve("openid group:42", &assigned, &dynamic, &["group"]).unwrap(),
            vec!["openid", "profile"]
        );
        for bad in [
            "openid group",
            "openid group:",
            "openid group:*",
            "openid group:.*",
            "openid group:42x",
            "openid group:1234567",
            "openid group:42 group:42",
            "openid group:4%32",
            "openid group:42:1",
            "openid team:42",
            "openid profile:42",
        ] {
            assert!(resolve(bad, &assigned, &dynamic, &[]).is_err(), "{bad}");
        }
        // The legacy openid-only client never gains a dynamic scope.
        assert!(resolve("openid group:42", &[], &dynamic, &[]).is_err());
        // Even a permissive pattern only sees the safe parameter character set.
        let any = parameter_pattern(".+").unwrap();
        let open = [("tag", &any)];
        assert!(resolve("openid tag:a-b.c_1", &assigned, &open, &[]).is_ok());
        for bad in [
            "openid tag:*",
            "openid tag:%2A",
            "openid tag:a/b",
            "openid tag:'x'",
        ] {
            assert!(resolve(bad, &assigned, &open, &[]).is_err(), "{bad}");
        }
        assert!(
            resolve(
                &format!("openid tag:{}", "a".repeat(65)),
                &assigned,
                &open,
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn dynamic_scope_patterns_are_anchored_and_bounded() {
        let p = parameter_pattern("a|b").unwrap();
        assert!(p.is_match("a") && p.is_match("b") && !p.is_match("ab") && !p.is_match("xa"));
        // The pattern cannot close the anchoring group to match everything.
        assert!(parameter_pattern("a)|(.*").is_err());
        assert!(parameter_pattern("").is_err());
        assert!(parameter_pattern(&"a".repeat(201)).is_err());
        assert!(parameter_pattern("(").is_err());
        assert!(parameter_pattern("a{1000}{1000}").is_err());
        assert!(dynamic_scope_ok("group", "[0-9]+").is_ok());
        assert!(dynamic_scope_ok("org:group", "[0-9]+").is_err());
        assert!(dynamic_scope_ok("openid", "[0-9]+").is_err());
        assert!(dynamic_scope_ok("Group", "[0-9]+").is_err());
    }

    #[test]
    fn metadata_claims_skip_absent_and_empty_values() {
        let md = json!({"plan":"pro","empty":{},"none":null});
        assert_eq!(metadata_claim(&md, Some("plan")), Some(json!("pro")));
        assert_eq!(metadata_claim(&md, Some("missing")), None);
        assert_eq!(metadata_claim(&md, Some("empty")), None);
        assert_eq!(metadata_claim(&md, Some("none")), None);
        assert_eq!(metadata_claim(&md, None), Some(md.clone()));
        assert_eq!(metadata_claim(&json!({}), None), None);
    }

    #[test]
    fn mapper_config_cannot_replace_protocol_claims() {
        let ok = json!({"claim":"email","property":"email","id_token":true,"userinfo":true});
        assert!(canonical_mapper("user_property", &ok).is_ok());
        let reserved =
            json!({"claim":"sub","property":"username","id_token":true,"userinfo":false});
        assert!(canonical_mapper("user_property", &reserved).is_err());
        let extra = json!({"claim":"email","property":"email","id_token":true,"userinfo":true,"script":"1"});
        assert!(canonical_mapper("user_property", &extra).is_err());
        let roles = json!({"claim":"roles","id_token":true,"userinfo":true});
        assert!(canonical_mapper("realm_roles", &roles).is_ok());
        assert!(canonical_mapper("script", &roles).is_err());
        let plan = json!({"claim":"plan","property":"plan","id_token":true,"userinfo":true});
        assert!(canonical_mapper("app_metadata", &plan).is_ok());
        assert!(
            canonical_mapper("user_metadata", &roles).is_ok(),
            "whole object"
        );
        let bad_key =
            json!({"claim":"plan","property":"__proto__","id_token":true,"userinfo":false});
        assert!(canonical_mapper("app_metadata", &bad_key).is_err());
        let reserved = json!({"claim":"sub","property":"plan","id_token":true,"userinfo":false});
        assert!(canonical_mapper("user_metadata", &reserved).is_err());
        assert!(canonical_mapper("openid-policy", &json!({})).is_err());
    }
}
