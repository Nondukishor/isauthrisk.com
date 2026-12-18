//! Data-defined user lifecycle automation workflows (`KC-WORKFLOWS`).
//!
//! Workflows are purely declarative records scoped to a single `(tenant_id, realm_id)`:
//! - Triggers: `user.inactive`, `user.unverified`, `user.created`
//! - Conditions: `inactive_days`, `unverified_hours`, `after_seconds`, `email_verified`,
//!   `has_role_id`, `in_organization_id`
//! - Steps (1..=8 ordered): `require_action`, `revoke_sessions`, `disable_user`, `notify_webhook`
//!
//! Security & safe-failure invariants:
//! - No arbitrary script or code expressions are accepted or evaluated.
//! - Workspace-operator accounts (`roles.workspace_operator = true`) and foreign-realm users are
//!   never matched by automated lifecycle rules.
//! - Outbound `notify_webhook` steps validate public HTTPS URLs via [`federation_net`] both at
//!   save time and again at send time, sign payloads with HMAC-SHA256 (`Identity-Signature`) using
//!   an AES-256-GCM realm/workflow-bound secret (`wfsec_...` shown once), enforce per-step timeouts
//!   (`100..=5000` ms), and emit IDs only (never PII, credentials, or tokens).
//! - Each candidate user runs independently with stop-on-failure semantics: if a step fails,
//!   subsequent steps for that user are skipped, `workflow_executions` records `status = 'failed'`,
//!   `audit_events` records `workflow.step_failed`, and remaining users/workflows continue safely.
use crate::db::{self, DbPool, DbRow, RowExt};
use crate::*;
use axum::extract::Path;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use identity_entity::realm_workflows;
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

const LEASE_SECONDS: i64 = 60;
const SCHEDULER_TICK_SECONDS: u64 = 3;
const MAX_CANDIDATES_PER_PASS: i64 = 100;
const MAX_FAILED_RUNS_PER_USER: i64 = 3;
const DEFAULT_WEBHOOK_TIMEOUT_MS: i32 = 2000;

const LAST_SIGN_IN_SQL: &str = "(SELECT max(a.recorded_at) FROM audit_events a WHERE a.tenant_id=u.tenant_id AND a.actor_id=u.id AND a.action='session.started')";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkflowConditions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive_days: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified_hours: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_seconds: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_role_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_organization_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WorkflowStep {
    RequireAction {
        action: String,
    },
    RevokeSessions,
    DisableUser,
    NotifyWebhook {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<i32>,
    },
}

impl WorkflowStep {
    fn label(&self) -> &'static str {
        match self {
            Self::RequireAction { .. } => "require_action",
            Self::RevokeSessions => "revoke_sessions",
            Self::DisableUser => "disable_user",
            Self::NotifyWebhook { .. } => "notify_webhook",
        }
    }

    fn is_webhook(&self) -> bool {
        matches!(self, Self::NotifyWebhook { .. })
    }
}

fn default_interval() -> i32 {
    300
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpsertWorkflow {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub trigger: String,
    #[serde(default = "empty_conditions")]
    pub conditions: WorkflowConditions,
    pub steps: Vec<WorkflowStep>,
    #[serde(default = "default_interval")]
    pub schedule_interval_seconds: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn empty_conditions() -> WorkflowConditions {
    WorkflowConditions {
        inactive_days: None,
        unverified_hours: None,
        after_seconds: None,
        email_verified: None,
        has_role_id: None,
        in_organization_id: None,
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct WorkflowView {
    pub id: Uuid,
    pub realm_id: Uuid,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub trigger: String,
    pub conditions: WorkflowConditions,
    pub steps: Vec<WorkflowStep>,
    pub schedule_interval_seconds: i32,
    pub enabled: bool,
    pub has_webhook_secret: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_evaluated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ExecutionView {
    pub id: Uuid,
    pub workflow_id: Uuid,
    pub user_id: Uuid,
    pub trigger: String,
    pub status: String,
    pub steps_completed: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub executed_at: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct EvaluationSummary {
    pub workflows_evaluated: usize,
    pub executions_completed: usize,
    pub executions_failed: usize,
}

fn valid_name(v: &str) -> bool {
    let b = v.as_bytes();
    (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

fn secret_aad(realm: Uuid, workflow_id: Uuid) -> String {
    format!("identity-workflow-webhook-secret:v1:{realm}:{workflow_id}")
}

fn generate_webhook_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    format!("wfsec_{}", URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn sign_payload(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!(
        "t={timestamp},v1={}",
        hex::encode(mac.finalize().into_bytes())
    )
}

pub(crate) fn validate_definition(input: &UpsertWorkflow) -> Result<(), ApiError> {
    if !valid_name(&input.name) {
        return Err(invalid(
            "workflow name must be 2-64 lowercase alphanumeric, '_' or '-' characters",
        ));
    }
    if input
        .description
        .as_deref()
        .is_some_and(|d| d.chars().count() > 500 || d.chars().any(char::is_control))
    {
        return Err(invalid("invalid workflow description"));
    }
    if !(2..=86_400).contains(&input.schedule_interval_seconds) {
        return Err(invalid(
            "schedule_interval_seconds must be between 2 and 86400",
        ));
    }
    match input.trigger.as_str() {
        "user.inactive" => {
            let Some(days) = input.conditions.inactive_days else {
                return Err(invalid("user.inactive requires conditions.inactive_days"));
            };
            if !(1..=3650).contains(&days) {
                return Err(invalid("inactive_days must be between 1 and 3650"));
            }
            if input.conditions.unverified_hours.is_some()
                || input.conditions.after_seconds.is_some()
            {
                return Err(invalid(
                    "unverified_hours and after_seconds are not valid for user.inactive",
                ));
            }
        }
        "user.unverified" => {
            let Some(hours) = input.conditions.unverified_hours else {
                return Err(invalid(
                    "user.unverified requires conditions.unverified_hours",
                ));
            };
            if !(0..=8760).contains(&hours) {
                return Err(invalid("unverified_hours must be between 0 and 8760"));
            }
            if input.conditions.inactive_days.is_some()
                || input.conditions.after_seconds.is_some()
                || input.conditions.email_verified == Some(true)
            {
                return Err(invalid("contradictory conditions for user.unverified"));
            }
        }
        "user.created" => {
            if let Some(secs) = input.conditions.after_seconds
                && !(0..=2_592_000).contains(&secs)
            {
                return Err(invalid("after_seconds must be between 0 and 2592000"));
            }
            if input.conditions.inactive_days.is_some()
                || input.conditions.unverified_hours.is_some()
            {
                return Err(invalid(
                    "inactive_days and unverified_hours are not valid for user.created",
                ));
            }
        }
        _ => {
            return Err(invalid(
                "trigger must be user.inactive, user.unverified or user.created",
            ));
        }
    }

    if input.steps.is_empty() || input.steps.len() > 8 {
        return Err(invalid("workflow must contain between 1 and 8 steps"));
    }
    for step in &input.steps {
        match step {
            WorkflowStep::RequireAction { action } => {
                if !required_actions::supported(action) {
                    return Err(invalid("unsupported required_action in workflow step"));
                }
            }
            WorkflowStep::RevokeSessions | WorkflowStep::DisableUser => {}
            WorkflowStep::NotifyWebhook { url, timeout_ms } => {
                if url.len() > 2048 {
                    return Err(invalid("notify_webhook url is too long"));
                }
                federation_net::remote_url(url).map_err(|_| {
                    invalid(
                        "notify_webhook url must be a public HTTPS URL without credentials or fragment",
                    )
                })?;
                if let Some(ms) = timeout_ms
                    && !(100..=5000).contains(ms)
                {
                    return Err(invalid(
                        "notify_webhook timeout_ms must be between 100 and 5000",
                    ));
                }
            }
        }
    }
    Ok(())
}

async fn realm_tenant_checked(pool: &DbPool, realm: Uuid) -> Result<Uuid, ApiError> {
    realms::Entity::find_by_id(realm)
        .filter(realms::COLUMN.enabled.eq(true))
        .one(pool)
        .await
        .map_err(db_error)?
        .map(|r| r.tenant_id)
        .ok_or((StatusCode::NOT_FOUND, "realm not found".into()))
}

async fn validate_realm_references(
    pool: &DbPool,
    tenant: Uuid,
    realm: Uuid,
    cond: &WorkflowConditions,
) -> Result<(), ApiError> {
    if let Some(role_id) = cond.has_role_id {
        let ok = roles::Entity::find()
            .filter(roles::COLUMN.tenant_id.eq(tenant))
            .filter(roles::COLUMN.realm_id.eq(realm))
            .filter(roles::COLUMN.id.eq(role_id))
            .one(pool)
            .await
            .map_err(db_error)?
            .is_some();
        if !ok {
            return Err(invalid("conditions.has_role_id must belong to this realm"));
        }
    }
    if let Some(org_id) = cond.in_organization_id {
        let ok = organizations::Entity::find()
            .filter(organizations::COLUMN.tenant_id.eq(tenant))
            .filter(organizations::COLUMN.realm_id.eq(realm))
            .filter(organizations::COLUMN.id.eq(org_id))
            .one(pool)
            .await
            .map_err(db_error)?
            .is_some();
        if !ok {
            return Err(invalid(
                "conditions.in_organization_id must belong to this realm",
            ));
        }
    }
    Ok(())
}

fn row_to_view(r: DbRow, one_time_secret: Option<String>) -> Result<WorkflowView, ApiError> {
    let raw_cond: Value = r.col("conditions").map_err(db_error)?;
    let raw_steps: Value = r.col("steps").map_err(db_error)?;
    let conditions: WorkflowConditions = serde_json::from_value(raw_cond)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "corrupt workflow".into()))?;
    let steps: Vec<WorkflowStep> = serde_json::from_value(raw_steps)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "corrupt workflow".into()))?;
    Ok(WorkflowView {
        id: r.col("id").map_err(db_error)?,
        realm_id: r.col("realm_id").map_err(db_error)?,
        name: r.col("name").map_err(db_error)?,
        description: r.col("description").map_err(db_error)?,
        trigger: r.col("trigger").map_err(db_error)?,
        conditions,
        steps,
        schedule_interval_seconds: r.col("schedule_interval_seconds").map_err(db_error)?,
        enabled: r.col("enabled").map_err(db_error)?,
        has_webhook_secret: r.col("has_secret").map_err(db_error)?,
        last_evaluated_at: r.col("last_evaluated_at").map_err(db_error)?,
        webhook_secret: one_time_secret,
    })
}

const SELECT_WORKFLOW_COLS: &str = "id,realm_id,name,description,trigger,conditions,steps,schedule_interval_seconds,enabled,encrypted_webhook_secret IS NOT NULL AS has_secret,to_char(last_evaluated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS last_evaluated_at";

pub(crate) async fn list(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<Vec<WorkflowView>>, ApiError> {
    realm_tenant_checked(&s.pool, realm).await?;
    let rows = db::raw(&format!(
        "SELECT {SELECT_WORKFLOW_COLS} FROM realm_workflows WHERE realm_id=$1 ORDER BY name"
    ))
    .bind(realm)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let out: Result<Vec<_>, ApiError> = rows.into_iter().map(|r| row_to_view(r, None)).collect();
    Ok(Json(out?))
}

pub(crate) async fn create(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
    Json(input): Json<UpsertWorkflow>,
) -> Result<(StatusCode, Json<WorkflowView>), ApiError> {
    let tenant = realm_tenant_checked(&s.pool, realm).await?;
    validate_definition(&input)?;
    validate_realm_references(&s.pool, tenant, realm, &input.conditions).await?;

    let id = Uuid::new_v4();
    let needs_secret = input.steps.iter().any(WorkflowStep::is_webhook);
    let (plain_secret, encrypted_secret) = if needs_secret {
        let sec = generate_webhook_secret();
        let enc = s.oidc.seal_bound(&secret_aad(realm, id), sec.as_bytes())?;
        (Some(sec), Some(enc))
    } else {
        (None, None)
    };

    let cond_json =
        serde_json::to_value(&input.conditions).map_err(|_| invalid("invalid conditions"))?;
    let steps_json = serde_json::to_value(&input.steps).map_err(|_| invalid("invalid steps"))?;
    let desc = input
        .description
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_owned);

    let row = db::raw(&format!(
        "INSERT INTO realm_workflows(id,realm_id,tenant_id,name,description,trigger,conditions,steps,encrypted_webhook_secret,schedule_interval_seconds,enabled)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
         RETURNING {SELECT_WORKFLOW_COLS}"
    ))
    .bind(id)
    .bind(realm)
    .bind(tenant)
    .bind(&input.name)
    .bind(desc)
    .bind(&input.trigger)
    .bind(cond_json)
    .bind(steps_json)
    .bind(encrypted_secret)
    .bind(input.schedule_interval_seconds)
    .bind(input.enabled)
    .fetch_one(&s.pool)
    .await
    .map_err(db_error)?;

    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("operator".to_owned()),
        actor_id: Set(None),
        action: Set("workflow.created".to_owned()),
        resource_id: Set(Some(id)),
        details: Set(json!({
            "realm_id": realm,
            "name": input.name,
            "trigger": input.trigger,
            "step_count": input.steps.len(),
        })),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;

    Ok((StatusCode::CREATED, Json(row_to_view(row, plain_secret)?)))
}

pub(crate) async fn update(
    Path((realm, workflow_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
    Json(input): Json<UpsertWorkflow>,
) -> Result<Json<WorkflowView>, ApiError> {
    let tenant = realm_tenant_checked(&s.pool, realm).await?;
    validate_definition(&input)?;
    validate_realm_references(&s.pool, tenant, realm, &input.conditions).await?;

    let existing_secret = realm_workflows::Entity::find_by_id(workflow_id)
        .filter(realm_workflows::COLUMN.realm_id.eq(realm))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .map(|w| w.encrypted_webhook_secret);
    let Some(existing_secret) = existing_secret else {
        return Err((StatusCode::NOT_FOUND, "workflow not found".into()));
    };

    let needs_secret = input.steps.iter().any(WorkflowStep::is_webhook);
    let (plain_secret, next_secret) = match (needs_secret, existing_secret) {
        (true, Some(enc)) => (None, Some(enc)),
        (true, None) => {
            let sec = generate_webhook_secret();
            let enc = s
                .oidc
                .seal_bound(&secret_aad(realm, workflow_id), sec.as_bytes())?;
            (Some(sec), Some(enc))
        }
        (false, _) => (None, None),
    };

    let cond_json =
        serde_json::to_value(&input.conditions).map_err(|_| invalid("invalid conditions"))?;
    let steps_json = serde_json::to_value(&input.steps).map_err(|_| invalid("invalid steps"))?;
    let desc = input
        .description
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_owned);

    let row = db::raw(&format!(
        "UPDATE realm_workflows
         SET name=$3,description=$4,trigger=$5,conditions=$6,steps=$7,encrypted_webhook_secret=$8,
             schedule_interval_seconds=$9,enabled=$10,updated_at=now()
         WHERE realm_id=$1 AND id=$2
         RETURNING {SELECT_WORKFLOW_COLS}"
    ))
    .bind(realm)
    .bind(workflow_id)
    .bind(&input.name)
    .bind(desc)
    .bind(&input.trigger)
    .bind(cond_json)
    .bind(steps_json)
    .bind(next_secret)
    .bind(input.schedule_interval_seconds)
    .bind(input.enabled)
    .fetch_one(&s.pool)
    .await
    .map_err(db_error)?;

    audit_events::Entity::insert(audit_events::ActiveModel {
        tenant_id: Set(tenant),
        actor_kind: Set("operator".to_owned()),
        actor_id: Set(None),
        action: Set("workflow.updated".to_owned()),
        resource_id: Set(Some(workflow_id)),
        details: Set(json!({
            "realm_id": realm,
            "name": input.name,
            "trigger": input.trigger,
            "enabled": input.enabled,
        })),
        ..Default::default()
    })
    .exec_without_returning(&s.pool)
    .await
    .map_err(db_error)?;

    Ok(Json(row_to_view(row, plain_secret)?))
}

pub(crate) async fn rotate_secret(
    Path((realm, workflow_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<Json<Value>, ApiError> {
    let tenant = realm_tenant_checked(&s.pool, realm).await?;
    let raw_steps = realm_workflows::Entity::find_by_id(workflow_id)
        .filter(realm_workflows::COLUMN.realm_id.eq(realm))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .map(|w| w.steps)
        .ok_or((StatusCode::NOT_FOUND, "workflow not found".into()))?;
    let steps: Vec<WorkflowStep> = serde_json::from_value(raw_steps)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "corrupt workflow".into()))?;
    if !steps.iter().any(WorkflowStep::is_webhook) {
        return Err(invalid("workflow has no notify_webhook step"));
    }
    let sec = generate_webhook_secret();
    let enc = s
        .oidc
        .seal_bound(&secret_aad(realm, workflow_id), sec.as_bytes())?;
    db::raw(
        "UPDATE realm_workflows SET encrypted_webhook_secret=$3,updated_at=now() WHERE realm_id=$1 AND id=$2",
    )
    .bind(realm)
    .bind(workflow_id)
    .bind(enc)
    .execute(&s.pool)
    .await
    .map_err(db_error)?;
    audit(&s.pool, tenant, "workflow.secret_rotated", workflow_id).await?;
    Ok(Json(json!({
        "workflow_id": workflow_id,
        "webhook_secret": sec,
    })))
}

pub(crate) async fn remove(
    Path((realm, workflow_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<StatusCode, ApiError> {
    let tenant = realm_tenant_checked(&s.pool, realm).await?;
    let done = realm_workflows::Entity::delete_many()
        .filter(realm_workflows::COLUMN.realm_id.eq(realm))
        .filter(realm_workflows::COLUMN.id.eq(workflow_id))
        .exec(&s.pool)
        .await
        .map_err(db_error)?
        .rows_affected;
    if done == 0 {
        return Err((StatusCode::NOT_FOUND, "workflow not found".into()));
    }
    audit(&s.pool, tenant, "workflow.deleted", workflow_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn executions(
    Path((realm, workflow_id)): Path<(Uuid, Uuid)>,
    State(s): State<Shared>,
) -> Result<Json<Vec<ExecutionView>>, ApiError> {
    realm_tenant_checked(&s.pool, realm).await?;
    let exists = realm_workflows::Entity::find_by_id(workflow_id)
        .filter(realm_workflows::COLUMN.realm_id.eq(realm))
        .one(&s.pool)
        .await
        .map_err(db_error)?
        .is_some();
    if !exists {
        return Err((StatusCode::NOT_FOUND, "workflow not found".into()));
    }
    let rows = db::raw(
        "SELECT id,workflow_id,user_id,trigger,status,steps_completed,failed_step,error_code,
                to_char(executed_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS executed_at
         FROM workflow_executions
         WHERE realm_id=$1 AND workflow_id=$2
         ORDER BY executed_at DESC, id DESC
         LIMIT 200",
    )
    .bind(realm)
    .bind(workflow_id)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(ExecutionView {
            id: r.col("id").map_err(db_error)?,
            workflow_id: r.col("workflow_id").map_err(db_error)?,
            user_id: r.col("user_id").map_err(db_error)?,
            trigger: r.col("trigger").map_err(db_error)?,
            status: r.col("status").map_err(db_error)?,
            steps_completed: r.col("steps_completed").map_err(db_error)?,
            failed_step: r.col("failed_step").map_err(db_error)?,
            error_code: r.col("error_code").map_err(db_error)?,
            executed_at: r.col("executed_at").map_err(db_error)?,
        });
    }
    Ok(Json(out))
}

pub(crate) async fn evaluate_realm(
    Path(realm): Path<Uuid>,
    State(s): State<Shared>,
) -> Result<Json<EvaluationSummary>, ApiError> {
    realm_tenant_checked(&s.pool, realm).await?;
    let summary = run_due_workflows(&s, Some(realm), true).await?;
    Ok(Json(summary))
}

/// Spawns the background lifecycle workflow scheduler.
pub(crate) fn spawn_worker(s: Shared) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(SCHEDULER_TICK_SECONDS));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let res = run_due_workflows(&s, None, false).await;
            telemetry::record_background_job("workflows_scheduler", res.is_ok());
            if let Err(e) = res {
                eprintln!("workflow scheduler round failed: {}", e.1);
            }
        }
    });
}

struct LeasedWorkflow {
    id: Uuid,
    realm_id: Uuid,
    tenant_id: Uuid,
    name: String,
    trigger: String,
    conditions: WorkflowConditions,
    steps: Vec<WorkflowStep>,
    encrypted_secret: Option<Vec<u8>>,
}

async fn run_due_workflows(
    s: &AppState,
    only_realm: Option<Uuid>,
    force_due: bool,
) -> Result<EvaluationSummary, ApiError> {
    let rows = db::raw(
        "UPDATE realm_workflows w
         SET lease_until=now()+make_interval(secs => $1),
             last_evaluated_at=now(),
             updated_at=now()
         WHERE w.id IN (
           SELECT q.id FROM realm_workflows q
           JOIN realms r ON r.id=q.realm_id AND r.tenant_id=q.tenant_id AND r.enabled
           WHERE q.enabled
             AND ($2::uuid IS NULL OR q.realm_id=$2)
             AND (q.lease_until IS NULL OR q.lease_until < now())
             AND ($3 OR COALESCE(q.last_evaluated_at, q.created_at) + make_interval(secs => q.schedule_interval_seconds) <= now())
           ORDER BY q.last_evaluated_at ASC NULLS FIRST
           LIMIT 25
           FOR UPDATE OF q SKIP LOCKED
         )
         RETURNING w.id,w.realm_id,w.tenant_id,w.name,w.trigger,w.conditions,w.steps,w.encrypted_webhook_secret",
    )
    .bind(LEASE_SECONDS as f64)
    .bind(only_realm)
    .bind(force_due)
    .fetch_all(&s.pool)
    .await
    .map_err(db_error)?;

    let mut summary = EvaluationSummary {
        workflows_evaluated: rows.len(),
        executions_completed: 0,
        executions_failed: 0,
    };

    for r in rows {
        let wf_id: Uuid = r.col("id").map_err(db_error)?;
        let realm_id: Uuid = r.col("realm_id").map_err(db_error)?;
        let tenant_id: Uuid = r.col("tenant_id").map_err(db_error)?;
        let raw_cond: Value = r.col("conditions").map_err(db_error)?;
        let raw_steps: Value = r.col("steps").map_err(db_error)?;
        let (Ok(conditions), Ok(steps)) = (
            serde_json::from_value::<WorkflowConditions>(raw_cond),
            serde_json::from_value::<Vec<WorkflowStep>>(raw_steps),
        ) else {
            audit_events::Entity::insert(audit_events::ActiveModel {
                tenant_id: Set(tenant_id),
                actor_kind: Set("system".to_owned()),
                action: Set("workflow.corrupt_definition".to_owned()),
                resource_id: Set(Some(wf_id)),
                details: Set(json!({"realm_id": realm_id})),
                ..Default::default()
            })
            .exec_without_returning(&s.pool)
            .await
            .map_err(db_error)?;
            let _ = release_lease(&s.pool, wf_id).await;
            continue;
        };

        let wf = LeasedWorkflow {
            id: wf_id,
            realm_id,
            tenant_id,
            name: r.col("name").map_err(db_error)?,
            trigger: r.col("trigger").map_err(db_error)?,
            conditions,
            steps,
            encrypted_secret: r.col("encrypted_webhook_secret").map_err(db_error)?,
        };

        if let Ok((ok_cnt, fail_cnt)) = execute_workflow_for_candidates(s, &wf).await {
            summary.executions_completed += ok_cnt;
            summary.executions_failed += fail_cnt;
        }
        let _ = release_lease(&s.pool, wf.id).await;
    }

    Ok(summary)
}

async fn release_lease(pool: &DbPool, workflow_id: Uuid) -> Result<(), DbErr> {
    db::raw("UPDATE realm_workflows SET lease_until=NULL WHERE id=$1")
        .bind(workflow_id)
        .execute(pool)
        .await?;
    Ok(())
}

async fn find_candidates(pool: &DbPool, wf: &LeasedWorkflow) -> Result<Vec<Uuid>, ApiError> {
    let inactive_days = wf.conditions.inactive_days.unwrap_or(90);
    let unverified_hours = wf.conditions.unverified_hours.unwrap_or(0);
    let after_seconds = wf.conditions.after_seconds.unwrap_or(0);
    let query = format!(
        "SELECT u.id
         FROM users u
         WHERE u.tenant_id=$1
           AND u.realm_id=$2
           AND u.enabled
           AND NOT EXISTS (
             SELECT 1 FROM role_assignments ra
             JOIN roles ro ON ro.tenant_id=ra.tenant_id AND ro.id=ra.role_id
             WHERE ra.tenant_id=u.tenant_id AND ra.user_id=u.id AND ro.workspace_operator
           )
           AND ($3::boolean IS NULL OR u.email_verified=$3)
           AND ($4::uuid IS NULL OR user_has_role(u.tenant_id, u.id, $4))
           AND ($5::uuid IS NULL OR EXISTS (
             SELECT 1 FROM memberships m
             WHERE m.tenant_id=u.tenant_id AND m.organization_id=$5 AND m.user_id=u.id AND m.active
           ))
           AND CASE $6
             WHEN 'user.inactive' THEN
               COALESCE({LAST_SIGN_IN_SQL}, u.created_at) IS NOT NULL
               AND COALESCE({LAST_SIGN_IN_SQL}, u.created_at) <= now() - make_interval(days => $7)
               AND NOT EXISTS (
                 SELECT 1 FROM workflow_executions e
                 WHERE e.workflow_id=$10 AND e.user_id=u.id AND e.status='completed'
                   AND COALESCE({LAST_SIGN_IN_SQL}, u.created_at) <= e.executed_at
               )
             WHEN 'user.unverified' THEN
               NOT u.email_verified
               AND u.created_at IS NOT NULL
               AND u.created_at <= now() - make_interval(hours => $8)
               AND NOT EXISTS (
                 SELECT 1 FROM workflow_executions e
                 WHERE e.workflow_id=$10 AND e.user_id=u.id AND e.status='completed'
               )
             WHEN 'user.created' THEN
               u.created_at IS NOT NULL
               AND u.created_at <= now() - make_interval(secs => $9)
               AND NOT EXISTS (
                 SELECT 1 FROM workflow_executions e
                 WHERE e.workflow_id=$10 AND e.user_id=u.id AND e.status='completed'
               )
             ELSE false
           END
           AND (
             SELECT count(*) FROM workflow_executions ef
             WHERE ef.workflow_id=$10 AND ef.user_id=u.id AND ef.status='failed'
           ) < $11
         ORDER BY u.id
         LIMIT $12"
    );

    db::raw(&query)
        .bind(wf.tenant_id)
        .bind(wf.realm_id)
        .bind(wf.conditions.email_verified)
        .bind(wf.conditions.has_role_id)
        .bind(wf.conditions.in_organization_id)
        .bind(&wf.trigger)
        .bind(inactive_days)
        .bind(unverified_hours)
        .bind(after_seconds as f64)
        .bind(wf.id)
        .bind(MAX_FAILED_RUNS_PER_USER)
        .bind(MAX_CANDIDATES_PER_PASS)
        .fetch_scalar_all(pool)
        .await
        .map_err(db_error)
}

async fn execute_workflow_for_candidates(
    s: &AppState,
    wf: &LeasedWorkflow,
) -> Result<(usize, usize), ApiError> {
    let candidates = find_candidates(&s.pool, wf).await?;
    let mut completed = 0usize;
    let mut failed = 0usize;

    for user_id in candidates {
        let execution_id = Uuid::new_v4();
        let mut steps_done = 0i32;
        let mut step_failure: Option<(&'static str, &'static str)> = None;

        for step in &wf.steps {
            let outcome = match step {
                WorkflowStep::RequireAction { action } => {
                    execute_require_action(&s.pool, wf.tenant_id, wf.realm_id, user_id, action)
                        .await
                }
                WorkflowStep::RevokeSessions => {
                    execute_revoke_sessions(&s.pool, wf.tenant_id, wf.realm_id, user_id).await
                }
                WorkflowStep::DisableUser => {
                    execute_disable_user(&s.pool, wf.tenant_id, wf.realm_id, user_id).await
                }
                WorkflowStep::NotifyWebhook { url, timeout_ms } => {
                    execute_notify_webhook(
                        s,
                        wf,
                        execution_id,
                        user_id,
                        url,
                        timeout_ms.unwrap_or(DEFAULT_WEBHOOK_TIMEOUT_MS),
                    )
                    .await
                }
            };
            match outcome {
                Ok(()) => steps_done += 1,
                Err(err_code) => {
                    step_failure = Some((step.label(), err_code));
                    break;
                }
            }
        }

        if let Some((failed_step, error_code)) = step_failure {
            failed += 1;
            let _ = record_execution(
                &s.pool,
                execution_id,
                wf,
                user_id,
                "failed",
                steps_done,
                Some(failed_step),
                Some(error_code),
            )
            .await;
        } else {
            completed += 1;
            let _ = record_execution(
                &s.pool,
                execution_id,
                wf,
                user_id,
                "completed",
                steps_done,
                None,
                None,
            )
            .await;
        }
    }

    Ok((completed, failed))
}

#[allow(clippy::too_many_arguments)]
async fn record_execution(
    pool: &DbPool,
    execution_id: Uuid,
    wf: &LeasedWorkflow,
    user_id: Uuid,
    status: &str,
    steps_completed: i32,
    failed_step: Option<&str>,
    error_code: Option<&str>,
) -> Result<(), DbErr> {
    let tx = pool.begin().await?;
    db::raw(
        "INSERT INTO workflow_executions(id,workflow_id,realm_id,tenant_id,user_id,trigger,status,steps_completed,failed_step,error_code)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(execution_id)
    .bind(wf.id)
    .bind(wf.realm_id)
    .bind(wf.tenant_id)
    .bind(user_id)
    .bind(&wf.trigger)
    .bind(status)
    .bind(steps_completed)
    .bind(failed_step)
    .bind(error_code)
    .execute(&tx)
    .await?;

    let audit_action = if status == "completed" {
        "workflow.executed"
    } else {
        "workflow.step_failed"
    };
    let details = json!({
        "execution_id": execution_id,
        "realm_id": wf.realm_id,
        "workflow_id": wf.id,
        "workflow_name": wf.name,
        "trigger": wf.trigger,
        "user_id": user_id,
        "steps_completed": steps_completed,
        "failed_step": failed_step,
        "error_code": error_code,
    });
    db::raw(
        "INSERT INTO audit_events(tenant_id,actor_kind,actor_id,action,resource_id,details)
         VALUES($1,'system',NULL,$2,$3,$4)",
    )
    .bind(wf.tenant_id)
    .bind(audit_action)
    .bind(wf.id)
    .bind(details)
    .execute(&tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn execute_require_action(
    pool: &DbPool,
    tenant: Uuid,
    realm: Uuid,
    user: Uuid,
    action: &str,
) -> Result<(), &'static str> {
    if !required_actions::supported(action) {
        return Err("invalid_action");
    }
    let res = db::raw(
        "INSERT INTO user_required_actions(tenant_id,user_id,action,completed_at)
         SELECT $1,u.id,$4,NULL FROM users u WHERE u.tenant_id=$1 AND u.realm_id=$2 AND u.id=$3
         ON CONFLICT(tenant_id,user_id,action) DO UPDATE SET completed_at=NULL,user_requested=false",
    )
    .bind(tenant)
    .bind(realm)
    .bind(user)
    .bind(action)
    .execute(pool)
    .await
    .map_err(|_| "db_error")?;
    if res == 0 {
        return Err("user_not_found");
    }
    Ok(())
}

async fn execute_revoke_sessions(
    pool: &DbPool,
    tenant: Uuid,
    realm: Uuid,
    user: Uuid,
) -> Result<(), &'static str> {
    let tx = pool.begin().await.map_err(|_| "db_error")?;
    let exists: bool =
        db::raw("SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND realm_id=$2 AND id=$3)")
            .bind(tenant)
            .bind(realm)
            .bind(user)
            .fetch_scalar_one(&tx)
            .await
            .map_err(|_| "db_error")?;
    if !exists {
        return Err("user_not_found");
    }
    db::raw("DELETE FROM mfa_pending WHERE tenant_id=$1 AND user_id=$2")
        .bind(tenant)
        .bind(user)
        .execute(&tx)
        .await
        .map_err(|_| "db_error")?;
    db::raw("DELETE FROM user_sessions WHERE tenant_id=$1 AND realm_id=$2 AND user_id=$3")
        .bind(tenant)
        .bind(realm)
        .bind(user)
        .execute(&tx)
        .await
        .map_err(|_| "db_error")?;
    db::raw(
        "UPDATE oauth_tokens SET revoked_at=now()
         WHERE tenant_id=$1 AND realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(realm)
    .bind(user)
    .execute(&tx)
    .await
    .map_err(|_| "db_error")?;
    tx.commit().await.map_err(|_| "db_error")?;
    Ok(())
}

async fn execute_disable_user(
    pool: &DbPool,
    tenant: Uuid,
    realm: Uuid,
    user: Uuid,
) -> Result<(), &'static str> {
    let tx = pool.begin().await.map_err(|_| "db_error")?;
    let updated =
        db::raw("UPDATE users SET enabled=false WHERE tenant_id=$1 AND realm_id=$2 AND id=$3")
            .bind(tenant)
            .bind(realm)
            .bind(user)
            .execute(&tx)
            .await
            .map_err(|_| "db_error")?;
    if updated == 0 {
        return Err("user_not_found");
    }
    db::raw("DELETE FROM mfa_pending WHERE tenant_id=$1 AND user_id=$2")
        .bind(tenant)
        .bind(user)
        .execute(&tx)
        .await
        .map_err(|_| "db_error")?;
    db::raw("DELETE FROM user_sessions WHERE tenant_id=$1 AND realm_id=$2 AND user_id=$3")
        .bind(tenant)
        .bind(realm)
        .bind(user)
        .execute(&tx)
        .await
        .map_err(|_| "db_error")?;
    db::raw(
        "UPDATE oauth_tokens SET revoked_at=now()
         WHERE tenant_id=$1 AND realm_id=$2 AND user_id=$3 AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(realm)
    .bind(user)
    .execute(&tx)
    .await
    .map_err(|_| "db_error")?;
    tx.commit().await.map_err(|_| "db_error")?;
    Ok(())
}

async fn execute_notify_webhook(
    s: &AppState,
    wf: &LeasedWorkflow,
    execution_id: Uuid,
    user_id: Uuid,
    raw_url: &str,
    timeout_ms: i32,
) -> Result<(), &'static str> {
    let Some(enc) = wf.encrypted_secret.as_deref() else {
        return Err("secret_unavailable");
    };
    let Ok(secret) = s.oidc.open_bound(&secret_aad(wf.realm_id, wf.id), enc) else {
        return Err("secret_unavailable");
    };
    let Ok(url) = federation_net::remote_url(raw_url) else {
        return Err("insecure_url");
    };
    let Ok(client) = federation_net::client() else {
        return Err("client_unavailable");
    };
    let timestamp = chrono::Utc::now().timestamp();
    let payload = json!({
        "execution_id": execution_id,
        "workflow_id": wf.id,
        "workflow_name": wf.name,
        "tenant_id": wf.tenant_id,
        "realm_id": wf.realm_id,
        "trigger": wf.trigger,
        "user_id": user_id,
        "occurred_at": timestamp,
    });
    let body = payload.to_string().into_bytes();
    let sig = sign_payload(&secret, timestamp, &body);
    let limit = Duration::from_millis(u64::try_from(timeout_ms.clamp(100, 5000)).unwrap_or(2000));
    let req = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .header("Identity-Workflow-Id", wf.id.to_string())
        .header("Identity-Execution-Id", execution_id.to_string())
        .header("Identity-Signature", sig)
        .body(body);

    match tokio::time::timeout(limit, req.send()).await {
        Err(_) => Err("timeout"),
        Ok(Err(e)) => {
            if e.is_timeout() {
                Err("timeout")
            } else {
                Err("unreachable")
            }
        }
        Ok(Ok(resp)) => {
            if resp.status().is_success() {
                Ok(())
            } else {
                Err("http_error")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_validation_enforces_triggers_conditions_and_ssrf_guards() {
        let good = UpsertWorkflow {
            name: "disable-inactive-90d".into(),
            description: Some("Disable accounts after 90 days without sign-in".into()),
            trigger: "user.inactive".into(),
            conditions: WorkflowConditions {
                inactive_days: Some(90),
                ..empty_conditions()
            },
            steps: vec![
                WorkflowStep::NotifyWebhook {
                    url: "https://ops.example.com/identity-workflows".into(),
                    timeout_ms: Some(1500),
                },
                WorkflowStep::RevokeSessions,
                WorkflowStep::DisableUser,
            ],
            schedule_interval_seconds: 300,
            enabled: true,
        };
        assert!(validate_definition(&good).is_ok());

        // Missing inactive_days for user.inactive fails.
        let missing_days = UpsertWorkflow {
            conditions: empty_conditions(),
            ..UpsertWorkflow {
                name: "bad-wf".into(),
                description: None,
                trigger: "user.inactive".into(),
                conditions: empty_conditions(),
                steps: vec![WorkflowStep::DisableUser],
                schedule_interval_seconds: 60,
                enabled: true,
            }
        };
        assert!(validate_definition(&missing_days).is_err());

        // Private IP / non-HTTPS webhook target rejected at save time.
        for bad_url in [
            "http://ops.example.com/hook",
            "https://127.0.0.1:8443/hook",
            "https://169.254.169.254/latest/meta-data",
        ] {
            let ssrf = UpsertWorkflow {
                name: "ssrf-wf".into(),
                description: None,
                trigger: "user.created".into(),
                conditions: empty_conditions(),
                steps: vec![WorkflowStep::NotifyWebhook {
                    url: bad_url.into(),
                    timeout_ms: None,
                }],
                schedule_interval_seconds: 60,
                enabled: true,
            };
            assert!(validate_definition(&ssrf).is_err(), "{bad_url}");
        }
    }

    #[test]
    fn signature_header_is_deterministic_hmac_sha256() {
        let sig = sign_payload(b"wfsec_testsecret", 1_700_000_000, br#"{"ok":true}"#);
        assert!(sig.starts_with("t=1700000000,v1="));
        assert_eq!(sig.len(), "t=1700000000,v1=".len() + 64);
    }
}
