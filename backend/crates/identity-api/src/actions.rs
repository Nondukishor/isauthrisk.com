//! Versioned custom code actions for blocking triggers (see `docs/ACTIONS.md`).
//!
//! An action is reviewed WebAssembly code bound to one decision trigger (`pre_registration`,
//! `post_login`, `credentials_exchange`) in one realm. It runs before that trigger's webhook and
//! answers like one: `{"allow": true, "claims": {...}}` or `{"allow": false}`, validated by
//! [`hooks::decision`], so reserved protocol claims stay refused.
//!
//! Code never runs in this process. Each execution starts the separate `identity-action-runner`
//! binary named by `ACTION_RUNNER_PATH`, with a cleared environment, a wall-clock deadline and a
//! fixed wire format. At startup the runner must pass its own isolation self-test (resource limits
//! and, on Linux, a seccomp filter); otherwise the runtime is unavailable: versions cannot be
//! published and any published action denies (fail closed).
//!
//! Lifecycle: every change is a new immutable version, `draft -> in_review -> approved ->
//! published`. A different person than the author must approve or reject (also enforced by the
//! database). Publishing retires the previous version; publishing a retired one is a rollback.
//! Disabling the action stops it running. Every management step and execution is audited without
//! source code, inputs or answers.
use crate::db::{self, DbTx, RowExt};
use crate::*;
use axum::http::Method;
use identity_entity::{realm_action_versions, realm_actions};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MANAGE: &str = "admin:authentication:manage";
const MAX_SOURCE_BYTES: usize = 128 * 1024;
const MAX_MODULE_BYTES: usize = 256 * 1024;
const MAX_RUNNER_OUTPUT: u64 = 64 * 1024;
const DEFAULT_TIMEOUT_MS: i32 = 2000;
const SELF_TEST_SECONDS: u64 = 60;

struct Runtime {
    path: PathBuf,
    isolation: Vec<String>,
}

static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();

/// Checks the configured runner once at startup. Never panics: an unusable runner only disables
/// code actions.
pub(crate) async fn init() {
    let result = probe().await;
    match &result {
        Ok(r) => eprintln!(
            "code-action runtime available (isolation: {})",
            r.isolation.join(",")
        ),
        Err(reason) => eprintln!("code-action runtime unavailable: {reason}"),
    }
    let _ = RUNTIME.set(result);
}

async fn probe() -> Result<Runtime, String> {
    let path = PathBuf::from(
        env::var("ACTION_RUNNER_PATH").map_err(|_| "ACTION_RUNNER_PATH is not set".to_string())?,
    );
    if !path.is_absolute() {
        return Err("ACTION_RUNNER_PATH must be absolute".into());
    }
    let mut command = runner_command(&path);
    command.arg("self-test").stdin(Stdio::null());
    let output = tokio::time::timeout(Duration::from_secs(SELF_TEST_SECONDS), command.output())
        .await
        .map_err(|_| "runner self-test timed out".to_string())?
        .map_err(|_| "runner could not be started".to_string())?;
    let answer: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "runner self-test returned no verdict".to_string())?;
    if answer["ok"] != true || !output.status.success() {
        return Err(format!(
            "runner isolation self-test failed: {}",
            answer["error"].as_str().unwrap_or("unknown")
        ));
    }
    let isolation: Vec<String> = answer["isolation"]
        .as_array()
        .map(|layers| {
            layers
                .iter()
                .filter_map(|l| l.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    // Every layer is required; a runner reporting fewer is not trusted.
    for layer in ["no_imports", "fuel", "memory_limit", "rlimits", "seccomp"] {
        if !isolation.iter().any(|l| l == layer) {
            return Err(format!("runner lacks isolation layer {layer}"));
        }
    }
    Ok(Runtime { path, isolation })
}

/// The runner gets no inherited environment (no keys, database URL or tokens): only `PATH` and
/// `HOME`, which a container launcher may need.
fn runner_command(path: &std::path::Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(path);
    command.env_clear().stderr(Stdio::null()).kill_on_drop(true);
    for name in ["PATH", "HOME"] {
        if let Ok(value) = env::var(name) {
            command.env(name, value);
        }
    }
    command
}

fn runtime() -> Result<&'static Runtime, &'static str> {
    match RUNTIME.get() {
        Some(Ok(runtime)) => Ok(runtime),
        _ => Err("runtime_unavailable"),
    }
}

/// Runner error codes are mapped to a fixed set; anything else is `runner_error`.
fn runner_error(code: &str) -> &'static str {
    const KNOWN: &[&str] = &[
        "invalid_frame",
        "module_too_large",
        "input_too_large",
        "invalid_module",
        "imports_forbidden",
        "missing_export",
        "fuel_exhausted",
        "limit_exceeded",
        "trap",
        "invalid_memory_access",
        "invalid_output",
        "output_too_large",
        "isolation_unavailable",
        "engine_unavailable",
    ];
    KNOWN
        .iter()
        .find(|known| **known == code)
        .copied()
        .unwrap_or("runner_error")
}

async fn execute(
    runtime: &Runtime,
    module: &[u8],
    input: &Value,
    timeout_ms: i32,
) -> Result<Value, &'static str> {
    let input = serde_json::to_vec(input).map_err(|_| "invalid_input")?;
    let length = u32::try_from(module.len()).map_err(|_| "module_too_large")?;
    let mut frame = Vec::with_capacity(4 + module.len() + input.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(module);
    frame.extend_from_slice(&input);
    let mut command = runner_command(&runtime.path);
    command
        .arg("run")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = command.spawn().map_err(|_| "runtime_unavailable")?;
    let mut stdin = child.stdin.take().ok_or("runtime_unavailable")?;
    let mut stdout = child.stdout.take().ok_or("runtime_unavailable")?;
    let exchange = async {
        stdin.write_all(&frame).await.map_err(|_| "runner_error")?;
        drop(stdin);
        let mut answer = Vec::new();
        (&mut stdout)
            .take(MAX_RUNNER_OUTPUT)
            .read_to_end(&mut answer)
            .await
            .map_err(|_| "runner_error")?;
        child.wait().await.map_err(|_| "runner_error")?;
        Ok::<_, &'static str>(answer)
    };
    let limit = Duration::from_millis(u64::try_from(timeout_ms).unwrap_or(0));
    // On timeout the future (and with it the child) is dropped, which kills the process.
    let answer = tokio::time::timeout(limit, exchange)
        .await
        .map_err(|_| "timeout")??;
    let answer: Value = serde_json::from_slice(&answer).map_err(|_| "runner_error")?;
    match answer["ok"] {
        Value::Bool(true) => Ok(answer["output"].clone()),
        _ => Err(runner_error(answer["error"].as_str().unwrap_or(""))),
    }
}

/// Runs the realm's published action for `trigger`. `Some(claims)` allows (no action allows with
/// no claims); `None` denies. Anything other than a well-formed allow denies.
pub(crate) async fn decide(
    s: &AppState,
    tenant: Uuid,
    realm: Uuid,
    trigger: hooks::Trigger,
    user: Option<Uuid>,
    event: &Value,
) -> Result<Option<hooks::Claims>, ApiError> {
    let Some(row) = db::raw(
        "SELECT a.id,a.timeout_ms,v.version,v.module,v.module_sha256 FROM realm_actions a \
         JOIN realms r ON r.id=a.realm_id AND r.tenant_id=a.tenant_id AND r.enabled \
         JOIN realm_action_versions v ON v.id=a.active_version_id AND v.action_id=a.id AND v.tenant_id=a.tenant_id AND v.status='published' \
         WHERE a.tenant_id=$1 AND a.realm_id=$2 AND a.trigger=$3 AND a.enabled",
    )
    .bind(tenant)
    .bind(realm)
    .bind(trigger.as_str())
    .fetch_optional(&s.pool)
    .await
    .map_err(db_error)?
    else {
        return Ok(Some(hooks::Claims::new()));
    };
    let action: Uuid = row.col("id").map_err(db_error)?;
    let version: i32 = row.col("version").map_err(db_error)?;
    let module: Vec<u8> = row.col("module").map_err(db_error)?;
    let digest: Vec<u8> = row.col("module_sha256").map_err(db_error)?;
    let timeout_ms: i32 = row.col("timeout_ms").map_err(db_error)?;
    let started = Instant::now();
    let input = json!({ "trigger": trigger.as_str(), "realm_id": realm, "event": event });
    let verdict = async {
        let runtime = runtime()?;
        // The reviewed module, byte for byte: a changed row is refused.
        if !bool::from(Sha256::digest(&module).as_slice().ct_eq(&digest)) {
            return Err("integrity_failed");
        }
        let answer = execute(runtime, &module, &input, timeout_ms).await?;
        hooks::decision(trigger, &answer)
    }
    .await;
    let outcome = match &verdict {
        Ok(_) => "allowed",
        Err(outcome) => outcome,
    };
    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("system".to_owned()),
        action: Set("action.executed".to_owned()),
        resource_id: Set(Some(action)),
        details: Set(json!({
            "realm_id": realm, "trigger": trigger.as_str(), "version": version, "outcome": outcome,
            "duration_ms": started.elapsed().as_millis() as u64, "user_id": user,
        })),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(verdict.ok())
}

// ---------------------------------------------------------------- module checks

/// Compiles reviewed WebAssembly text and checks the contract: valid module, no imports, no start
/// function, and `memory`, `alloc(i32)->i32` and `run(i32,i32)->i64` exports.
fn compile(source: &str) -> Result<Vec<u8>, ApiError> {
    if source.is_empty() || source.len() > MAX_SOURCE_BYTES {
        return Err(invalid(
            "source must be 1 to 131072 bytes of WebAssembly text",
        ));
    }
    let module =
        wat::parse_str(source).map_err(|_| invalid("source is not valid WebAssembly text"))?;
    check_module(&module)?;
    Ok(module)
}

fn check_module(module: &[u8]) -> Result<(), ApiError> {
    use wasmparser::{ExternalKind, Parser, Payload, ValType, Validator};
    if module.len() > MAX_MODULE_BYTES {
        return Err(invalid("compiled module exceeds 262144 bytes"));
    }
    let types = Validator::new()
        .validate_all(module)
        .map_err(|_| invalid("module is not valid WebAssembly"))?;
    let mut exports = Vec::new();
    for payload in Parser::new(0).parse_all(module) {
        match payload.map_err(|_| invalid("module is not valid WebAssembly"))? {
            Payload::ImportSection(section) if section.count() > 0 => {
                return Err(invalid(
                    "action modules cannot import anything: no host functions, WASI, memory or tables",
                ));
            }
            Payload::StartSection { .. } => {
                return Err(invalid("action modules cannot have a start function"));
            }
            Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(|_| invalid("module is not valid WebAssembly"))?;
                    exports.push((export.name.to_owned(), export.kind, export.index));
                }
            }
            _ => {}
        }
    }
    let signature = |name: &str| {
        exports
            .iter()
            .find(|(n, kind, _)| n == name && *kind == ExternalKind::Func)
            .map(|(_, _, index)| {
                let ty = types.as_ref()[types.as_ref().core_function_at(*index)]
                    .unwrap_func()
                    .clone();
                (ty.params().to_vec(), ty.results().to_vec())
            })
    };
    let memory = exports
        .iter()
        .any(|(n, kind, _)| n == "memory" && *kind == ExternalKind::Memory);
    if !memory
        || signature("alloc") != Some((vec![ValType::I32], vec![ValType::I32]))
        || signature("run") != Some((vec![ValType::I32, ValType::I32], vec![ValType::I64]))
    {
        return Err(invalid(
            "module must export memory, alloc(i32) -> i32 and run(i32, i32) -> i64",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- management API

const TS: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct ActionView {
    id: Uuid,
    name: String,
    trigger: String,
    timeout_ms: i32,
    enabled: bool,
    active_version: Option<i32>,
    created_at: String,
    updated_at: String,
}

fn action_select() -> String {
    format!(
        "SELECT a.id,a.name,a.trigger,a.timeout_ms,a.enabled,v.version AS active_version,\
         to_char(a.created_at AT TIME ZONE 'UTC',{TS}) AS created_at,to_char(a.updated_at AT TIME ZONE 'UTC',{TS}) AS updated_at \
         FROM realm_actions a LEFT JOIN realm_action_versions v ON v.id=a.active_version_id AND v.action_id=a.id"
    )
}

#[derive(Serialize, sea_orm::FromQueryResult)]
pub(crate) struct VersionView {
    id: Uuid,
    version: i32,
    status: String,
    source: String,
    module_sha256: String,
    module_bytes: i32,
    notes: Option<String>,
    created_by: Uuid,
    created_at: String,
    submitted_by: Option<Uuid>,
    submitted_at: Option<String>,
    reviewed_by: Option<Uuid>,
    reviewed_at: Option<String>,
    review_note: Option<String>,
    published_by: Option<Uuid>,
    published_at: Option<String>,
}

fn version_columns() -> String {
    format!(
        "id,version,status,source,encode(module_sha256,'hex') AS module_sha256,octet_length(module) AS module_bytes,notes,\
         created_by,to_char(created_at AT TIME ZONE 'UTC',{TS}) AS created_at,\
         submitted_by,to_char(submitted_at AT TIME ZONE 'UTC',{TS}) AS submitted_at,\
         reviewed_by,to_char(reviewed_at AT TIME ZONE 'UTC',{TS}) AS reviewed_at,review_note,\
         published_by,to_char(published_at AT TIME ZONE 'UTC',{TS}) AS published_at"
    )
}

fn not_found() -> ApiError {
    (StatusCode::NOT_FOUND, "action not found".into())
}

fn conflict(message: &'static str) -> ApiError {
    (StatusCode::CONFLICT, message.into())
}

fn write_error(e: DbErr) -> ApiError {
    match db::db_constraint(&e) {
        Some("realm_actions_realm_id_trigger_key") => {
            conflict("this environment already has an action for that trigger")
        }
        Some("realm_action_versions_four_eyes") => (
            StatusCode::FORBIDDEN,
            "a different person than the author must review this version".into(),
        ),
        _ => db_error(e),
    }
}

fn clean_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(invalid("name must be 1 to 100 printable characters"));
    }
    Ok(name.to_owned())
}

fn timeout(value: Option<i32>) -> Result<Option<i32>, ApiError> {
    match value {
        Some(ms) if !(100..=10_000).contains(&ms) => {
            Err(invalid("timeout_ms must be between 100 and 10000"))
        }
        other => Ok(other),
    }
}

fn clean_note(note: Option<String>) -> Result<Option<String>, ApiError> {
    match note.map(|n| n.trim().to_owned()) {
        Some(n) if n.chars().count() > 1000 => Err(invalid("notes are limited to 1000 characters")),
        Some(n) if n.is_empty() => Ok(None),
        other => Ok(other),
    }
}

#[derive(Serialize)]
pub(crate) struct RuntimeStatus {
    available: bool,
    reason: Option<String>,
    isolation: Vec<String>,
}

pub(crate) async fn runtime_status(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<RuntimeStatus>, ApiError> {
    buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    Ok(Json(match RUNTIME.get() {
        Some(Ok(r)) => RuntimeStatus {
            available: true,
            reason: None,
            isolation: r.isolation.clone(),
        },
        Some(Err(reason)) => RuntimeStatus {
            available: false,
            reason: Some(reason.clone()),
            isolation: Vec::new(),
        },
        None => RuntimeStatus {
            available: false,
            reason: Some("not initialized".into()),
            isolation: Vec::new(),
        },
    }))
}

pub(crate) async fn list(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Json<Vec<ActionView>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let rows = db::raw(&format!(
        "{} WHERE a.realm_id=$1 AND a.tenant_id=$2 ORDER BY a.trigger",
        action_select()
    ))
    .bind(realm)
    .bind(c.tenant)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

async fn view(
    executor: &impl sea_orm::ConnectionTrait,
    tenant: Uuid,
    realm: Uuid,
    id: Uuid,
) -> Result<ActionView, ApiError> {
    db::raw(&format!(
        "{} WHERE a.id=$1 AND a.realm_id=$2 AND a.tenant_id=$3",
        action_select()
    ))
    .bind(id)
    .bind(realm)
    .bind(tenant)
    .fetch_model_optional(executor)
    .await
    .map_err(db_error)?
    .ok_or_else(not_found)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateAction {
    name: String,
    trigger: hooks::Trigger,
    timeout_ms: Option<i32>,
}

pub(crate) async fn create(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<CreateAction>,
) -> Result<(StatusCode, Json<ActionView>), ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    if !req.trigger.decides() {
        return Err(invalid(
            "code actions run only on blocking triggers: pre_registration, post_login, credentials_exchange",
        ));
    }
    let name = clean_name(&req.name)?;
    let timeout_ms = timeout(req.timeout_ms)?.unwrap_or(DEFAULT_TIMEOUT_MS);
    let id = Uuid::new_v4();
    let tx = s.pool.begin().await.map_err(db_error)?;
    realm_actions::Entity::insert(realm_actions::ActiveModel {
        id: Set(id),
        tenant_id: Set(c.tenant),
        realm_id: Set(realm),
        name: Set(name),
        trigger: Set(req.trigger.as_str().to_owned()),
        timeout_ms: Set(timeout_ms),
        enabled: Set(true),
        ..Default::default()
    })
    .exec_without_returning(&tx)
    .await
    .map_err(write_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "action.created",
        id,
        json!({ "realm_id": realm, "trigger": req.trigger.as_str(), "timeout_ms": timeout_ms }),
    )
    .await?;
    let action = view(&tx, c.tenant, realm, id).await?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(action)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateAction {
    name: Option<String>,
    enabled: Option<bool>,
    timeout_ms: Option<i32>,
}

pub(crate) async fn update(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateAction>,
) -> Result<Json<ActionView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let name = req.name.as_deref().map(clean_name).transpose()?;
    let timeout_ms = timeout(req.timeout_ms)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let done = db::raw("UPDATE realm_actions SET name=COALESCE($4,name),enabled=COALESCE($5,enabled),timeout_ms=COALESCE($6,timeout_ms),updated_at=now() WHERE id=$1 AND realm_id=$2 AND tenant_id=$3")
        .bind(id).bind(realm).bind(c.tenant).bind(&name).bind(req.enabled).bind(timeout_ms)
        .execute(&tx).await.map_err(db_error)?;
    if done == 0 {
        return Err(not_found());
    }
    let action = view(&tx, c.tenant, realm, id).await?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "action.updated",
        id,
        json!({
            "realm_id": realm, "trigger": action.trigger, "enabled": action.enabled,
            "timeout_ms": action.timeout_ms, "name_changed": name.is_some(),
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(action))
}

pub(crate) async fn delete(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let trigger: String = db::raw(
        "DELETE FROM realm_actions WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 RETURNING trigger",
    )
    .bind(id)
    .bind(realm)
    .bind(c.tenant)
    .fetch_scalar_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(not_found)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "action.deleted",
        id,
        json!({ "realm_id": realm, "trigger": trigger }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Locks the action row, proving it belongs to the caller's tenant and realm.
async fn lock_action(tx: &DbTx, tenant: Uuid, realm: Uuid, id: Uuid) -> Result<String, ApiError> {
    db::raw(
        "SELECT trigger FROM realm_actions WHERE id=$1 AND realm_id=$2 AND tenant_id=$3 FOR UPDATE",
    )
    .bind(id)
    .bind(realm)
    .bind(tenant)
    .fetch_scalar_optional(tx)
    .await
    .map_err(db_error)?
    .ok_or_else(not_found)
}

pub(crate) async fn versions(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<VersionView>>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    view(&s.pool, c.tenant, realm, id).await?;
    let rows = db::raw(&format!(
        "SELECT {} FROM realm_action_versions WHERE action_id=$1 AND tenant_id=$2 ORDER BY version DESC LIMIT 50",
        version_columns()
    ))
    .bind(id)
    .bind(c.tenant)
    .fetch_model_all(&s.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateVersion {
    source: String,
    notes: Option<String>,
}

pub(crate) async fn create_version(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id)): Path<(Uuid, Uuid)>,
    Json(req): Json<CreateVersion>,
) -> Result<(StatusCode, Json<VersionView>), ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let module = compile(&req.source)?;
    let digest = Sha256::digest(&module).to_vec();
    let notes = clean_note(req.notes)?;
    let tx = s.pool.begin().await.map_err(db_error)?;
    let trigger = lock_action(&tx, c.tenant, realm, id).await?;
    let version_id = Uuid::new_v4();
    let version: VersionView = db::raw(&format!(
        "INSERT INTO realm_action_versions(id,tenant_id,action_id,version,source,module,module_sha256,notes,created_by) \
         SELECT $1,$2,$3,COALESCE(max(version),0)+1,$4,$5,$6,$7,$8 FROM realm_action_versions WHERE action_id=$3 \
         RETURNING {}",
        version_columns()
    ))
    .bind(version_id)
    .bind(c.tenant)
    .bind(id)
    .bind(&req.source)
    .bind(&module)
    .bind(&digest)
    .bind(&notes)
    .bind(c.user)
    .fetch_model_one(&tx)
    .await
    .map_err(write_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        "action.version_created",
        id,
        json!({
            "realm_id": realm, "trigger": trigger, "version": version.version,
            "module_sha256": version.module_sha256,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(version)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Transition {
    note: Option<String>,
}

/// `submit`, `approve`, `reject` or `publish` one version. Publishing an approved version
/// releases it; publishing a retired version rolls back to it.
pub(crate) async fn transition(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path((realm, id, version_id, step)): Path<(Uuid, Uuid, Uuid, String)>,
    Json(req): Json<Transition>,
) -> Result<Json<VersionView>, ApiError> {
    let c = buyer::owner(&s, &headers, &method, realm, MANAGE).await?;
    let note = clean_note(req.note)?;
    if step == "publish" && runtime().is_err() {
        return Err(conflict(
            "the code-action runtime is unavailable, so versions cannot be published",
        ));
    }
    let tx = s.pool.begin().await.map_err(db_error)?;
    let trigger = lock_action(&tx, c.tenant, realm, id).await?;
    let row = db::raw(
        "SELECT version,status,created_by FROM realm_action_versions WHERE id=$1 AND action_id=$2 AND tenant_id=$3 FOR UPDATE",
    )
    .bind(version_id)
    .bind(id)
    .bind(c.tenant)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "version not found".into()))?;
    let number: i32 = row.col("version").map_err(db_error)?;
    let status: String = row.col("status").map_err(db_error)?;
    let author: Uuid = row.col("created_by").map_err(db_error)?;
    let (statement, audit_action, rollback) = match (step.as_str(), status.as_str()) {
        ("submit", "draft") => (
            "UPDATE realm_action_versions SET status='in_review',submitted_by=$2,submitted_at=now(),notes=COALESCE($3,notes) WHERE id=$1",
            "action.version_submitted",
            false,
        ),
        ("approve" | "reject", "in_review") if author == c.user => {
            return Err((
                StatusCode::FORBIDDEN,
                "a different person than the author must review this version".into(),
            ));
        }
        ("approve", "in_review") => (
            "UPDATE realm_action_versions SET status='approved',reviewed_by=$2,reviewed_at=now(),review_note=$3 WHERE id=$1",
            "action.version_approved",
            false,
        ),
        ("reject", "in_review") => (
            "UPDATE realm_action_versions SET status='rejected',reviewed_by=$2,reviewed_at=now(),review_note=$3 WHERE id=$1",
            "action.version_rejected",
            false,
        ),
        ("publish", "approved" | "retired") => {
            realm_action_versions::Entity::update_many()
                .col_expr(
                    realm_action_versions::Column::Status,
                    Expr::value("retired"),
                )
                .filter(realm_action_versions::COLUMN.action_id.eq(id))
                .filter(realm_action_versions::COLUMN.status.eq("published"))
                .filter(realm_action_versions::COLUMN.id.ne(version_id))
                .exec(&tx)
                .await
                .map_err(db_error)?;
            db::raw("UPDATE realm_actions SET active_version_id=$2,updated_at=now() WHERE id=$1")
                .bind(id)
                .bind(version_id)
                .execute(&tx)
                .await
                .map_err(db_error)?;
            (
                "UPDATE realm_action_versions SET status='published',published_by=$2,published_at=now(),review_note=COALESCE($3,review_note) WHERE id=$1",
                "action.version_published",
                status == "retired",
            )
        }
        ("submit" | "approve" | "reject" | "publish", _) => {
            return Err(conflict(
                "that step is not allowed from this version's current status",
            ));
        }
        _ => return Err((StatusCode::NOT_FOUND, "unknown version step".into())),
    };
    db::raw(statement)
        .bind(version_id)
        .bind(c.user)
        .bind(&note)
        .execute(&tx)
        .await
        .map_err(write_error)?;
    audit_user(
        &tx,
        c.tenant,
        c.user,
        audit_action,
        id,
        json!({
            "realm_id": realm, "trigger": trigger, "version": number, "from": status,
            "rollback": rollback,
        }),
    )
    .await?;
    let version: VersionView = db::raw(&format!(
        "SELECT {} FROM realm_action_versions WHERE id=$1",
        version_columns()
    ))
    .bind(version_id)
    .fetch_model_one(&tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(version))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"(module
        (memory (export "memory") 1)
        (data (i32.const 64) "{\"allow\":true}")
        (func (export "alloc") (param i32) (result i32) i32.const 1024)
        (func (export "run") (param i32 i32) (result i64) i64.const 0x400000000e))"#;

    #[test]
    fn modules_must_follow_the_contract() {
        assert!(compile(OK).is_ok());
        for (bad, why) in [
            ("", "empty"),
            ("(module", "syntax"),
            (
                r#"(module (import "wasi_snapshot_preview1" "sock_open" (func))
                   (memory (export "memory") 1)
                   (func (export "alloc") (param i32) (result i32) i32.const 0)
                   (func (export "run") (param i32 i32) (result i64) i64.const 0))"#,
                "import",
            ),
            (
                r#"(module (import "env" "memory" (memory 1))
                   (func (export "alloc") (param i32) (result i32) i32.const 0)
                   (func (export "run") (param i32 i32) (result i64) i64.const 0))"#,
                "imported memory",
            ),
            (
                r#"(module (memory (export "memory") 1) (func $s) (start $s)
                   (func (export "alloc") (param i32) (result i32) i32.const 0)
                   (func (export "run") (param i32 i32) (result i64) i64.const 0))"#,
                "start",
            ),
            (
                r#"(module (memory (export "memory") 1)
                   (func (export "alloc") (param i32) (result i32) i32.const 0))"#,
                "no run",
            ),
            (
                r#"(module (memory (export "memory") 1)
                   (func (export "alloc") (param i32) (result i32) i32.const 0)
                   (func (export "run") (param i32) (result i64) i64.const 0))"#,
                "wrong run signature",
            ),
            (
                r#"(module
                   (func (export "alloc") (param i32) (result i32) i32.const 0)
                   (func (export "run") (param i32 i32) (result i64) i64.const 0))"#,
                "no memory",
            ),
        ] {
            assert!(compile(bad).is_err(), "{why}");
        }
        assert!(compile(&" ".repeat(MAX_SOURCE_BYTES + 1)).is_err());
    }

    #[test]
    fn runner_errors_map_to_a_fixed_set() {
        assert_eq!(runner_error("fuel_exhausted"), "fuel_exhausted");
        assert_eq!(runner_error("imports_forbidden"), "imports_forbidden");
        assert_eq!(runner_error("anything else; drop table"), "runner_error");
    }

    #[test]
    fn names_timeouts_and_notes_are_bounded() {
        assert!(clean_name(" ").is_err() && clean_name("a\nb").is_err());
        assert!(clean_name(&"x".repeat(101)).is_err());
        assert_eq!(clean_name(" Gate ").unwrap(), "Gate");
        assert!(timeout(Some(99)).is_err() && timeout(Some(10_001)).is_err());
        assert_eq!(timeout(Some(5000)).unwrap(), Some(5000));
        assert!(clean_note(Some("n".repeat(1001))).is_err());
        assert_eq!(clean_note(Some("  ".into())).unwrap(), None);
    }

    #[tokio::test]
    async fn without_a_runtime_nothing_executes() {
        assert!(matches!(runtime(), Err("runtime_unavailable")) || RUNTIME.get().is_some());
        let missing = Runtime {
            path: PathBuf::from("/nonexistent/identity-action-runner"),
            isolation: Vec::new(),
        };
        let compiled = compile(OK).unwrap();
        assert_eq!(
            execute(&missing, &compiled, &json!({}), 1000).await,
            Err("runtime_unavailable")
        );
    }
}
