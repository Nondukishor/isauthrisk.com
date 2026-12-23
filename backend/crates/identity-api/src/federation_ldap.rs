//! Read-only LDAP federation: verified LDAPS, bounded critical paging, atomic import.
//! Never follows referrals, copies passwords, or links an existing user by name/email.
use crate::db::{self, DbPool, DbTx, RowExt};
use crate::*;
use ldap3::controls::{MakeCritical, PagedResults};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde_json::Value;
use std::{collections::HashSet, time::Duration};

fn unavailable() -> ApiError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "LDAP directory unavailable or invalid response".into(),
    )
}
fn conflict() -> ApiError {
    (
        StatusCode::CONFLICT,
        "LDAP identity mapping conflict; no changes applied".into(),
    )
}
fn default_username() -> String {
    "uid".into()
}
fn default_id() -> String {
    "entryUUID".into()
}
fn default_class() -> String {
    "inetOrgPerson".into()
}
fn default_page() -> i32 {
    500
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    url: String,
    base_dn: String,
    bind_dn: String,
    #[serde(default = "default_username")]
    username_attribute: String,
    #[serde(default = "default_id")]
    external_id_attribute: String,
    #[serde(default = "default_class")]
    object_class: String,
    #[serde(default = "default_page")]
    page_size: i32,
    disabled_attribute: Option<String>,
    disabled_value: Option<String>,
}
fn descriptor(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn endpoint(value: &str) -> Result<url::Url, ApiError> {
    let u = url::Url::parse(value).map_err(|_| invalid("invalid LDAPS URL"))?;
    if u.scheme() != "ldaps"
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || !matches!(u.path(), "" | "/")
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(invalid(
            "LDAP requires an LDAPS server URL without credentials or query",
        ));
    }
    Ok(u)
}
pub(crate) fn validate_config(value: &Value) -> Result<Config, ApiError> {
    let c: Config =
        serde_json::from_value(value.clone()).map_err(|_| invalid("invalid LDAP configuration"))?;
    endpoint(&c.url)?;
    if c.base_dn.trim().is_empty()
        || c.bind_dn.trim().is_empty()
        || c.base_dn.len() > 2048
        || c.bind_dn.len() > 2048
        || c.base_dn.contains('\0')
        || c.bind_dn.contains('\0')
        || !descriptor(&c.username_attribute)
        || !descriptor(&c.object_class)
        || !matches!(c.external_id_attribute.as_str(), "entryUUID" | "objectGUID")
        || !(1..=1000).contains(&c.page_size)
        || c.disabled_attribute
            .as_ref()
            .is_some_and(|s| !descriptor(s))
        || c.disabled_attribute.is_some() != c.disabled_value.is_some()
        || c.disabled_value
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > 200)
    {
        return Err(invalid("invalid LDAP mapping, base DN, or page size"));
    }
    Ok(c)
}
fn allowed_endpoint(c: &Config, allowlist: &str) -> Result<(), ApiError> {
    let target = endpoint(&c.url)?;
    if !allowlist
        .split(',')
        .filter_map(|v| endpoint(v.trim()).ok())
        .any(|u| {
            u.host_str() == target.host_str()
                && u.port().unwrap_or(636) == target.port().unwrap_or(636)
        })
    {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "LDAP endpoint is not operator-allowlisted".into(),
        ));
    }
    Ok(())
}
fn secret(alias: &str) -> Result<String, ApiError> {
    let name = format!(
        "FEDERATION_LDAP_SECRET_{}",
        alias.to_ascii_uppercase().replace('-', "_")
    );
    env::var(name)
        .ok()
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .ok_or_else(unavailable)
}
async fn connect(c: &Config, dn: &str, password: &str) -> Result<Ldap, ApiError> {
    if password.is_empty() || password.len() > 4096 || dn.is_empty() {
        return Err(unavailable());
    }
    allowed_endpoint(c, &env::var("LDAP_ALLOWED_ENDPOINTS").unwrap_or_default())?;
    let mut settings = LdapConnSettings::new().set_conn_timeout(Duration::from_secs(5));
    if let Ok(path) = env::var("LDAP_CA_FILE") {
        let pem = std::fs::read(path).map_err(|_| unavailable())?;
        let certs = openssl::x509::X509::stack_from_pem(&pem).map_err(|_| unavailable())?;
        if certs.is_empty() {
            return Err(unavailable());
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in certs {
            roots
                .add(cert.to_der().map_err(|_| unavailable())?.into())
                .map_err(|_| unavailable())?;
        }
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| unavailable())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        settings = settings.set_config(Arc::new(config));
    }
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &c.url)
        .await
        .map_err(|_| unavailable())?;
    // Do not use drive! logging: upstream errors can contain sensitive directory data.
    tokio::spawn(async move {
        let _ = conn.drive().await;
    });
    ldap.with_timeout(Duration::from_secs(10))
        .simple_bind(dn, password)
        .await
        .map_err(|_| unavailable())?
        .success()
        .map_err(|_| unavailable())?;
    Ok(ldap)
}
struct Provider {
    id: Uuid,
    realm: Uuid,
    tenant: Uuid,
    alias: String,
    config: Config,
}
async fn provider(pool: &DbPool, realm: Uuid, alias: &str) -> Result<Provider, ApiError> {
    let r=db::raw("SELECT p.id,r.tenant_id,p.configuration FROM external_identity_providers p JOIN realms r ON r.id=p.realm_id WHERE p.realm_id=$1 AND p.alias=$2 AND p.protocol='ldap' AND p.enabled AND r.enabled")
        .bind(realm).bind(alias).fetch_optional(pool).await.map_err(db_error)?.ok_or((StatusCode::NOT_FOUND,"LDAP provider unavailable".into()))?;
    Ok(Provider {
        id: r.col("id").map_err(db_error)?,
        realm,
        tenant: r.col("tenant_id").map_err(db_error)?,
        alias: alias.into(),
        config: validate_config(&r.col::<Value>("configuration").map_err(db_error)?)?,
    })
}
fn values<'a>(e: &'a SearchEntry, attr: &str) -> Option<&'a Vec<String>> {
    e.attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attr))
        .map(|(_, v)| v)
}
fn one(e: &SearchEntry, attr: &str) -> Result<String, ApiError> {
    let v = values(e, attr)
        .filter(|v| v.len() == 1)
        .and_then(|v| v.first())
        .ok_or_else(unavailable)?;
    if v.is_empty() || v.len() > 2048 || v.contains('\0') {
        return Err(unavailable());
    }
    Ok(v.clone())
}
fn canonical_time(value: &str) -> Result<String, ApiError> {
    let t = chrono::NaiveDateTime::parse_from_str(value, "%Y%m%d%H%M%S%.fZ")
        .map_err(|_| unavailable())?;
    Ok(t.format("%Y%m%d%H%M%SZ").to_string())
}
struct Entry {
    id: String,
    dn: String,
    username: String,
    modified: String,
    enabled: bool,
}
fn mapped(e: SearchEntry, c: &Config) -> Result<Entry, ApiError> {
    let id = if c.external_id_attribute == "entryUUID" {
        Uuid::parse_str(&one(&e, "entryUUID")?)
            .map_err(|_| unavailable())?
            .to_string()
    } else {
        // ldap3 places binary attributes in attrs when their bytes happen to
        // be valid UTF-8. objectGUID identity must be stable in either encoding.
        let bytes = e
            .bin_attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("objectGUID"))
            .and_then(|(_, v)| {
                if v.len() == 1 {
                    v.first().cloned()
                } else {
                    None
                }
            })
            .or_else(|| {
                values(&e, "objectGUID")
                    .filter(|v| v.len() == 1)
                    .map(|v| v[0].as_bytes().to_vec())
            })
            .filter(|v| v.len() == 16)
            .ok_or_else(unavailable)?;
        hex::encode(bytes)
    };
    let username = one(&e, &c.username_attribute)?;
    if username.trim() != username
        || username.len() > 200
        || username.chars().any(char::is_control)
        || e.dn.is_empty()
        || e.dn.len() > 2048
    {
        return Err(unavailable());
    }
    let mut enabled = values(&e, "pwdAccountLockedTime").is_none_or(|v| v.is_empty());
    if let Some(v) = values(&e, "userAccountControl") {
        if v.len() != 1 {
            return Err(unavailable());
        }
        enabled &= v[0].parse::<u32>().map_err(|_| unavailable())? & 2 == 0;
    }
    if let (Some(attr), Some(disabled)) = (&c.disabled_attribute, &c.disabled_value) {
        enabled &= values(&e, attr).is_none_or(|v| !v.contains(disabled));
    }
    Ok(Entry {
        id,
        dn: e.dn.clone(),
        username,
        modified: canonical_time(&one(&e, "modifyTimestamp")?)?,
        enabled,
    })
}
struct Snapshot {
    entries: Vec<Entry>,
    pages: usize,
}
async fn read_entries(p: &Provider, since: Option<&str>) -> Result<Snapshot, ApiError> {
    let c = &p.config;
    let mut ldap = connect(c, &c.bind_dn, &secret(&p.alias)?).await?;
    let filter = match since {
        Some(t) => format!(
            "(&(objectClass={})(modifyTimestamp>={}))",
            c.object_class,
            canonical_time(t)?
        ),
        None => format!("(objectClass={})", c.object_class),
    };
    let mut attrs = vec![
        c.username_attribute.as_str(),
        c.external_id_attribute.as_str(),
        "modifyTimestamp",
        "pwdAccountLockedTime",
        "userAccountControl",
    ];
    if let Some(a) = &c.disabled_attribute {
        attrs.push(a);
    }
    let mut cookie = Vec::new();
    let mut cookies = HashSet::new();
    let mut all = Vec::new();
    for page in 0..1000 {
        let (entries, result) = ldap
            .with_timeout(Duration::from_secs(10))
            .with_controls(
                PagedResults {
                    size: c.page_size,
                    cookie,
                }
                .critical(),
            )
            .search(&c.base_dn, Scope::Subtree, &filter, attrs.clone())
            .await
            .map_err(|_| unavailable())?
            .success()
            .map_err(|_| unavailable())?;
        if !result.refs.is_empty() {
            return Err(unavailable());
        }
        for entry in entries {
            if entry.is_ref() || all.len() >= 50_000 {
                return Err(unavailable());
            }
            all.push(mapped(SearchEntry::construct(entry), c)?);
        }
        let controls: Vec<_> = result
            .ctrls
            .iter()
            .filter(|c| c.1.ctype == "1.2.840.113556.1.4.319")
            .collect();
        if controls.len() != 1 {
            return Err(unavailable());
        }
        // ldap3's parser panics on malformed BER controls; contain it and fail closed.
        cookie = std::panic::catch_unwind(|| controls[0].1.parse::<PagedResults>())
            .map_err(|_| unavailable())?
            .cookie;
        if cookie.is_empty() {
            let _ = ldap.unbind().await;
            return Ok(Snapshot {
                entries: all,
                pages: page + 1,
            });
        }
        if cookie.len() > 4096 || !cookies.insert(cookie.clone()) {
            return Err(unavailable());
        }
    }
    Err(unavailable())
}
#[derive(Deserialize)]
pub(crate) struct SyncRequest {
    full: bool,
}
#[derive(Serialize)]
pub(crate) struct SyncResult {
    created: u64,
    updated: u64,
    disabled: u64,
    entries: usize,
    pages: usize,
    full: bool,
}
pub(crate) async fn sync(
    Path((realm, alias)): Path<(Uuid, String)>,
    State(s): State<Shared>,
    Json(req): Json<SyncRequest>,
) -> Result<Json<SyncResult>, ApiError> {
    let p = provider(&s.pool, realm, &alias).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    // Serialize provider syncs (including the network snapshot); partial results never commit.
    db::raw("INSERT INTO ldap_sync_state(provider_id) VALUES($1) ON CONFLICT DO NOTHING")
        .bind(p.id)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let row = db::raw("SELECT modified_since FROM ldap_sync_state WHERE provider_id=$1 FOR UPDATE")
        .bind(p.id)
        .fetch_one(&tx)
        .await
        .map_err(db_error)?;
    let since: Option<String> = row.col("modified_since").map_err(db_error)?;
    let full = req.full || since.is_none();
    let entries = tokio::time::timeout(
        Duration::from_secs(60),
        read_entries(&p, if full { None } else { since.as_deref() }),
    )
    .await
    .map_err(|_| unavailable())??;
    let pages = entries.pages;
    let entries = entries.entries;
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for e in &entries {
        if !ids.insert(&e.id) || !names.insert(e.username.to_lowercase()) {
            return Err(conflict());
        }
    }
    let generation = Uuid::new_v4();
    let mut result = SyncResult {
        created: 0,
        updated: 0,
        disabled: 0,
        entries: entries.len(),
        pages,
        full,
    };
    let mut watermark = since;
    // Serialize tenant imports to avoid inter-provider username races.
    db::raw("SELECT id FROM tenants WHERE id=$1 FOR UPDATE")
        .bind(p.tenant)
        .fetch_one(&tx)
        .await
        .map_err(db_error)?;
    for e in entries {
        let linked = ldap_identity_links::Entity::find_by_id((p.id, e.id.clone()))
            .one(&tx)
            .await
            .map_err(db_error)?;
        let user: Uuid = match linked {
            Some(row) => {
                result.updated += 1;
                row.user_id
            }
            None => {
                result.created += 1;
                Uuid::new_v4()
            }
        };
        let taken = db::raw(
            "SELECT id FROM users WHERE tenant_id=$1 AND realm_id=$4 AND lower(username)=lower($2) AND id<>$3",
        )
        .bind(p.tenant)
        .bind(&e.username)
        .bind(user)
        .bind(p.realm)
        .fetch_optional(&tx)
        .await
        .map_err(db_error)?;
        if taken.is_some() {
            return Err(conflict());
        }
        if linked_user_exists(&tx, p.tenant, user).await? {
            // A local disable remains effective until an administrator explicitly enables it.
            users::Entity::update_many()
                .col_expr(users::Column::Username, Expr::value(e.username.clone()))
                .filter(users::COLUMN.tenant_id.eq(p.tenant))
                .filter(users::COLUMN.id.eq(user))
                .exec(&tx)
                .await
                .map_err(db_error)?;
        } else {
            users::Entity::insert(users::ActiveModel {
                id: Set(user),
                tenant_id: Set(p.tenant),
                realm_id: Set(p.realm),
                username: Set(e.username.clone()),
                enabled: Set(true),
                ..Default::default()
            })
            .exec_without_returning(&tx)
            .await
            .map_err(db_error)?;
        }
        db::raw("INSERT INTO ldap_identity_links(provider_id,realm_id,tenant_id,external_id,user_id,distinguished_name,directory_enabled,present,seen_generation) VALUES($1,$2,$3,$4,$5,$6,$7,true,$8) ON CONFLICT(provider_id,external_id) DO UPDATE SET distinguished_name=EXCLUDED.distinguished_name,directory_enabled=EXCLUDED.directory_enabled,present=true,seen_generation=EXCLUDED.seen_generation")
            .bind(p.id).bind(p.realm).bind(p.tenant).bind(&e.id).bind(user).bind(&e.dn).bind(e.enabled).bind(generation).execute(&tx).await.map_err(db_error)?;
        if !e.enabled {
            result.disabled += 1;
            revoke_user(&tx, p.tenant, user).await?;
        }
        if watermark.as_ref().is_none_or(|t| e.modified > *t) {
            watermark = Some(e.modified);
        }
    }
    if full {
        let missing=db::raw("UPDATE ldap_identity_links SET present=false WHERE provider_id=$1 AND seen_generation<>$2 AND present RETURNING user_id").bind(p.id).bind(generation).fetch_all(&tx).await.map_err(db_error)?;
        for row in missing {
            result.disabled += 1;
            revoke_user(&tx, p.tenant, row.col("user_id").map_err(db_error)?).await?;
        }
    }
    db::raw("UPDATE ldap_sync_state SET modified_since=$2,completed_at=now() WHERE provider_id=$1")
        .bind(p.id)
        .bind(watermark)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(p.tenant),
        actor_kind: Set("operator".to_owned()),
        action: Set("ldap.sync".to_owned()),
        resource_id: Set(Some(p.id)),
        details: Set(serde_json::to_value(&result).map_err(|_| unavailable())?),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(result))
}
async fn linked_user_exists(tx: &DbTx, tenant: Uuid, user: Uuid) -> Result<bool, ApiError> {
    Ok(users::Entity::find()
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.id.eq(user))
        .one(tx)
        .await
        .map_err(db_error)?
        .is_some())
}
async fn revoke_user(tx: &DbTx, tenant: Uuid, user: Uuid) -> Result<(), ApiError> {
    users::Entity::update_many()
        .col_expr(users::Column::Enabled, Expr::value(false))
        .filter(users::COLUMN.tenant_id.eq(tenant))
        .filter(users::COLUMN.id.eq(user))
        .exec(tx)
        .await
        .map_err(db_error)?;
    user_sessions::Entity::delete_many()
        .filter(user_sessions::COLUMN.tenant_id.eq(tenant))
        .filter(user_sessions::COLUMN.user_id.eq(user))
        .exec(tx)
        .await
        .map_err(db_error)?;
    mfa_pending::Entity::delete_many()
        .filter(mfa_pending::COLUMN.tenant_id.eq(tenant))
        .filter(mfa_pending::COLUMN.user_id.eq(user))
        .exec(tx)
        .await
        .map_err(db_error)?;
    Ok(())
}
/// Some means this is a directory-owned account: failures must never fall back
/// to a local password. Existing accounts are never inferred from an email match.
pub(crate) async fn authenticate(
    s: &AppState,
    tenant: Uuid,
    realm: Option<Uuid>,
    username: &str,
    password: &str,
) -> Result<Option<Uuid>, ApiError> {
    let row=db::raw("SELECT u.id,u.enabled,l.realm_id,l.distinguished_name,l.present,l.directory_enabled,p.alias,p.enabled AS provider_enabled FROM users u JOIN ldap_identity_links l ON l.tenant_id=u.tenant_id AND l.user_id=u.id JOIN external_identity_providers p ON p.id=l.provider_id WHERE u.tenant_id=$1 AND u.username=$2 AND l.realm_id=u.realm_id AND ($3::uuid IS NULL OR u.realm_id=$3) LIMIT 2")
        .bind(tenant).bind(username).bind(realm).fetch_all(&s.pool).await.map_err(db_error)?;
    let denied = || (StatusCode::UNAUTHORIZED, "invalid credentials".into());
    // The same login name may exist in several environments; never pick one arbitrarily.
    let row = match row.as_slice() {
        [] => return Ok(None),
        [row] => row,
        _ => return Err(denied()),
    };
    for field in [
        "enabled",
        "present",
        "directory_enabled",
        "provider_enabled",
    ] {
        if !row.col::<bool>(field).map_err(db_error)? {
            return Err(denied());
        }
    }
    let p = provider(
        &s.pool,
        row.col("realm_id").map_err(db_error)?,
        &row.col::<String>("alias").map_err(db_error)?,
    )
    .await
    .map_err(|_| denied())?;
    let dn: String = row.col("distinguished_name").map_err(db_error)?;
    let mut ldap = tokio::time::timeout(Duration::from_secs(15), connect(&p.config, &dn, password))
        .await
        .map_err(|_| denied())?
        .map_err(|_| denied())?;
    let _ = ldap.unbind().await;
    Ok(Some(row.col("id").map_err(db_error)?))
}

fn clamp_sync_interval(secs: u64) -> u64 {
    secs.clamp(60, 86_400)
}

/// Optional background worker for periodic LDAP incremental sync (`LDAP_SCHEDULED_SYNC_ENABLED=true`).
/// Uses PostgreSQL transaction-level advisory lock per provider so only one replica syncs at a time.
pub(crate) fn spawn_sync_worker(state: Shared) {
    let enabled = env::var("LDAP_SCHEDULED_SYNC_ENABLED")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if !enabled {
        return;
    }
    let interval_secs = clamp_sync_interval(
        env::var("LDAP_SCHEDULED_SYNC_INTERVAL_SECONDS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(900),
    );
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        loop {
            ticker.tick().await;
            let rows = db::raw(
                "SELECT realm_id, alias FROM external_identity_providers WHERE protocol = 'ldap' AND enabled",
            )
            .fetch_all(&state.pool)
            .await;
            if let Ok(providers) = rows {
                for row in providers {
                    if let (Ok(realm_id), Ok(alias)) =
                        (row.col::<Uuid>("realm_id"), row.col::<String>("alias"))
                    {
                        let _ = sync(
                            Path((realm_id, alias)),
                            State(state.clone()),
                            Json(SyncRequest { full: false }),
                        )
                        .await;
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    fn config() -> Config {
        validate_config(&serde_json::json!({"url":"ldaps://directory.example:636","base_dn":"dc=example","bind_dn":"cn=reader,dc=example","page_size":2})).unwrap()
    }
    fn entry() -> SearchEntry {
        SearchEntry {
            dn: "uid=synthetic,dc=example".into(),
            attrs: HashMap::from([
                ("uid".into(), vec!["synthetic".into()]),
                ("entryUUID".into(), vec![Uuid::from_u128(1).to_string()]),
                ("modifyTimestamp".into(), vec!["20261027120000Z".into()]),
            ]),
            bin_attrs: HashMap::new(),
        }
    }
    #[test]
    fn ldap_secure_configuration_and_explicit_endpoint_allowlist() {
        let c = config();
        assert!(allowed_endpoint(&c, "ldaps://directory.example").is_ok());
        assert!(allowed_endpoint(&c, "").is_err());
        assert!(allowed_endpoint(&c, "ldaps://directory.example.evil").is_err());
        assert!(allowed_endpoint(&c, "ldaps://directory.example:1636").is_err());
        for url in [
            "ldap://directory.example",
            "ldapi:///socket",
            "ldaps://user:pass@directory.example",
            "ldaps://directory.example/dc=example",
            "ldaps://directory.example?filter",
        ] {
            assert!(endpoint(url).is_err());
        }
    }
    #[test]
    fn ldap_rejects_filter_injection_and_mutable_identity_keys() {
        for (field, value) in [
            ("username_attribute", "uid)(objectClass=*)"),
            ("object_class", "inetOrgPerson)(uid=*)"),
            ("external_id_attribute", "mail"),
            ("bind_dn", ""),
        ] {
            let mut v = serde_json::json!({"url":"ldaps://directory.example","base_dn":"dc=example","bind_dn":"cn=reader,dc=example"});
            v[field] = serde_json::json!(value);
            assert!(validate_config(&v).is_err());
        }
    }
    #[test]
    fn ldap_maps_stable_ids_without_email_linking() {
        let e = mapped(entry(), &config()).unwrap();
        assert_eq!(e.id, Uuid::from_u128(1).to_string());
        assert_eq!(e.username, "synthetic");
        assert!(e.enabled);
        let mut source = entry();
        source
            .attrs
            .insert("uid".into(), vec!["a".into(), "b".into()]);
        assert!(mapped(source, &config()).is_err());
        let mut source = entry();
        source.attrs.remove("entryUUID");
        assert!(mapped(source, &config()).is_err());
    }
    #[test]
    fn ldap_ad_guid_disabled_flag_and_bad_timestamp() {
        let mut c = config();
        c.external_id_attribute = "objectGUID".into();
        let mut source = entry();
        source
            .bin_attrs
            .insert("objectGUID".into(), vec![vec![3; 16]]);
        source
            .attrs
            .insert("userAccountControl".into(), vec!["514".into()]);
        let e = mapped(source, &c).unwrap();
        assert_eq!(e.id, "03".repeat(16));
        let mut text_guid = entry();
        text_guid
            .attrs
            .insert("objectGUID".into(), vec!["0123456789abcdef".into()]);
        assert_eq!(
            mapped(text_guid, &c).unwrap().id,
            hex::encode(b"0123456789abcdef")
        );
        assert!(!e.enabled);
        assert_eq!(
            canonical_time("20261027120000.0Z").unwrap(),
            "20261027120000Z"
        );
        assert!(canonical_time("20261027120000Z)(uid=*)").is_err());
        let mut source = entry();
        source
            .attrs
            .insert("modifyTimestamp".into(), vec!["bad".into()]);
        assert!(mapped(source, &config()).is_err());
    }
    #[test]
    fn ldap_lock_and_configured_disable_mapping_fail_closed() {
        let mut source = entry();
        source
            .attrs
            .insert("pwdAccountLockedTime".into(), vec!["000001010000Z".into()]);
        assert!(!mapped(source, &config()).unwrap().enabled);
        let mut c = config();
        c.disabled_attribute = Some("employeeType".into());
        c.disabled_value = Some("disabled".into());
        let mut source = entry();
        source
            .attrs
            .insert("employeeType".into(), vec!["disabled".into()]);
        assert!(!mapped(source, &c).unwrap().enabled);
    }

    #[test]
    fn scheduled_sync_config_clamps_interval_bounds() {
        assert_eq!(clamp_sync_interval(10), 60);
        assert_eq!(clamp_sync_interval(900), 900);
        assert_eq!(clamp_sync_interval(999_999), 86_400);
    }
}
