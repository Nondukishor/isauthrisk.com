//! Tamper-evident audit log integrity: per-tenant SHA-256 hash chaining, Ed25519-signed
//! checkpoints, offline-verifiable export, and full chain verification.
//!
//! Each `audit_events` row is linked to its tenant predecessor by PostgreSQL trigger
//! `audit_events_zz_hash_chain` (`0114_audit_integrity.sql`). Signed checkpoints bind a tenant's
//! chain tip with an Ed25519 key whose private seed is sealed under the root key-encryption key
//! (`OidcConfig::seal_bound`), never stored in plaintext. Emitting each checkpoint also appends an
//! `audit.checkpoint` event so external HTTPS SIEM streams anchor the signed tip off-box.
use crate::db::RowExt;
use crate::*;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

const ENTRY_HASH_DOMAIN: &str = "identity-audit-entry:v1";
const CHECKPOINT_DOMAIN: &str = "identity-audit-checkpoint:v1";
const KEY_AAD_PREFIX: &str = "identity-audit-signing-key:v1:";
const KEY_LOCK_ID: i64 = 4_109_115;
const TENANT_CHAIN_LOCK_SEED: i64 = 4_109_114;
const MAX_REPORTED_FAILURES: usize = 100;
const DEFAULT_EXPORT_LIMIT: i64 = 200;
const MAX_EXPORT_LIMIT: i64 = 1000;
const BUYER_AUDIT_PERMISSION: &str = "admin:audit:read";

/// Formats a UTC timestamp with exact 6-digit microseconds, matching PostgreSQL
/// `to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`.
pub(crate) fn format_utc_micros(ts: DateTime<Utc>) -> String {
    ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// Deterministic SHA-256 entry hash matching PostgreSQL `audit_entry_hash(...)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_entry_hash(
    id: Uuid,
    tenant_id: Uuid,
    chain_seq: i64,
    prev_hash: &[u8; 32],
    actor_kind: &str,
    actor_id: Option<Uuid>,
    action: &str,
    resource_id: Option<Uuid>,
    recorded_at_utc: &str,
    details_canonical: &str,
) -> [u8; 32] {
    let preimage = format!(
        "{ENTRY_HASH_DOMAIN}\n{id}\n{tenant_id}\n{chain_seq}\n{}\n{actor_kind}\n{}\n{}:{action}\n{}\n{recorded_at_utc}\n{}:{details_canonical}",
        hex::encode(prev_hash),
        actor_id.map(|u| u.to_string()).unwrap_or_default(),
        action.len(),
        resource_id.map(|u| u.to_string()).unwrap_or_default(),
        details_canonical.len(),
    );
    Sha256::digest(preimage.as_bytes()).into()
}

/// Canonical Ed25519 signing payload for an audit checkpoint.
#[allow(clippy::too_many_arguments)]
pub(crate) fn checkpoint_payload(
    checkpoint_id: Uuid,
    tenant_id: Uuid,
    chain_seq: i64,
    tip_hash: &[u8; 32],
    prev_checkpoint_id: Option<Uuid>,
    prev_checkpoint_hash: Option<&[u8; 32]>,
    signing_kid: &str,
    issued_at_utc: &str,
) -> Vec<u8> {
    format!(
        "{CHECKPOINT_DOMAIN}\n{checkpoint_id}\n{tenant_id}\n{chain_seq}\n{}\n{}\n{}\n{signing_kid}\n{issued_at_utc}",
        hex::encode(tip_hash),
        prev_checkpoint_id.map(|u| u.to_string()).unwrap_or_default(),
        prev_checkpoint_hash.map(hex::encode).unwrap_or_default(),
    )
    .into_bytes()
}

pub(crate) fn checkpoint_digest(payload: &[u8]) -> [u8; 32] {
    Sha256::digest(payload).into()
}

pub(crate) fn checkpoint_kid(public_key: &[u8; 32]) -> String {
    format!(
        "aud-{}",
        URL_SAFE_NO_PAD.encode(&Sha256::digest(public_key)[..12])
    )
}

fn key_aad(kid: &str) -> String {
    format!("{KEY_AAD_PREFIX}{kid}")
}

fn no_store_json<T: Serialize>(status: StatusCode, body: T) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn decode_fixed_hex<const N: usize>(value: &str, label: &'static str) -> Result<[u8; N], ApiError> {
    let bytes = hex::decode(value.trim()).map_err(|_| invalid(label))?;
    bytes.try_into().map_err(|_| invalid(label))
}

fn decode_fixed_b64url<const N: usize>(
    value: &str,
    label: &'static str,
) -> Result<[u8; N], ApiError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value.trim())
        .map_err(|_| invalid(label))?;
    bytes.try_into().map_err(|_| invalid(label))
}

fn to_fixed<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct PublicKeyView {
    pub kty: &'static str,
    pub crv: &'static str,
    pub alg: &'static str,
    #[serde(rename = "use")]
    pub key_use: &'static str,
    pub kid: String,
    pub x: String,
    pub state: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct PublicKeySet {
    pub keys: Vec<PublicKeyView>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CheckpointView {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub chain_seq: i64,
    pub tip_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_checkpoint_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_checkpoint_hash: Option<String>,
    pub signing_kid: String,
    pub issued_at: String,
    pub signature: String,
    pub checkpoint_hash: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct VerifyRequest {
    #[serde(default)]
    pub external_checkpoint: Option<ExternalCheckpointAnchor>,
}

/// Externally anchored checkpoint (for example, pinned in an external SIEM stream) used to detect
/// full-chain rewrites or truncation even if database triggers and checkpoint rows were bypassed.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct ExternalCheckpointAnchor {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub chain_seq: i64,
    pub tip_hash: String,
    #[serde(default)]
    pub prev_checkpoint_id: Option<Uuid>,
    #[serde(default)]
    pub prev_checkpoint_hash: Option<String>,
    pub signing_kid: String,
    pub issued_at: String,
    pub signature: String,
    /// Optional externally pinned base64url 32-byte Ed25519 public key (`x`). When present,
    /// verification uses this pinned key and rejects DB key substitution.
    #[serde(default)]
    pub public_key: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct IntegrityFailure {
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<Uuid>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct VerificationReport {
    pub valid: bool,
    pub tenant_id: Uuid,
    pub entries_verified: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tip_hash: Option<String>,
    pub checkpoints_verified: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_anchor_verified: Option<bool>,
    pub failures: Vec<IntegrityFailure>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct ExportQuery {
    pub from_seq: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ExportedAuditEntry {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub chain_seq: i64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub actor_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<Uuid>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<Uuid>,
    pub recorded_at: String,
    pub details: Value,
    /// Exact PostgreSQL `details::text` hashed into `entry_hash` for offline verification.
    pub details_canonical: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct AuditExportBundle {
    pub format: &'static str,
    pub tenant_id: Uuid,
    pub from_seq: i64,
    pub next_seq: Option<i64>,
    pub entries: Vec<ExportedAuditEntry>,
    pub checkpoints: Vec<CheckpointView>,
    pub keys: Vec<PublicKeyView>,
}

fn push_failure(
    failures: &mut Vec<IntegrityFailure>,
    code: &'static str,
    chain_seq: Option<i64>,
    checkpoint_id: Option<Uuid>,
    detail: impl Into<String>,
) {
    if failures.len() < MAX_REPORTED_FAILURES {
        failures.push(IntegrityFailure {
            code,
            chain_seq,
            checkpoint_id,
            detail: detail.into(),
        });
    }
}

async fn insert_new_signing_key(
    tx: &crate::db::DbTx,
    oidc: &oidc::OidcConfig,
) -> Result<PublicKeyView, ApiError> {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let public_bytes = signing_key.verifying_key().to_bytes();
    let kid = checkpoint_kid(&public_bytes);
    let sealed = oidc.seal_bound(&key_aad(&kid), &seed)?;
    let row = crate::db::raw(
        "INSERT INTO audit_signing_keys(kid, encrypted_seed, public_key, state)
         VALUES($1, $2, $3, 'active')
         RETURNING to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at",
    )
    .bind(&kid)
    .bind(sealed)
    .bind(public_bytes.as_slice())
    .fetch_one(tx)
    .await
    .map_err(db_error)?;
    Ok(PublicKeyView {
        kty: "OKP",
        crv: "Ed25519",
        alg: "EdDSA",
        key_use: "sig",
        kid,
        x: URL_SAFE_NO_PAD.encode(public_bytes),
        state: "active".into(),
        created_at: row.col("created_at").map_err(db_error)?,
        retired_at: None,
    })
}

/// Ensures an active Ed25519 audit checkpoint signing key exists and validates that its sealed
/// private seed can be opened by the configured root key-encryption key.
pub(crate) async fn ensure_signing_key(
    pool: &crate::db::DbPool,
    oidc: &oidc::OidcConfig,
) -> Result<String, ApiError> {
    let tx = pool.begin().await.map_err(db_error)?;
    crate::db::raw("SELECT pg_advisory_xact_lock($1)")
        .bind(KEY_LOCK_ID)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    let existing = crate::db::raw(
        "SELECT kid, encrypted_seed, public_key FROM audit_signing_keys WHERE state = 'active' LIMIT 1",
    )
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    let kid = if let Some(row) = existing {
        let kid: String = row.col("kid").map_err(db_error)?;
        let encrypted_seed: Vec<u8> = row.col("encrypted_seed").map_err(db_error)?;
        let public_key: Vec<u8> = row.col("public_key").map_err(db_error)?;
        let raw_seed = oidc.open_bound(&key_aad(&kid), &encrypted_seed)?;
        let seed: [u8; 32] = to_fixed(&raw_seed).ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit signing key unavailable".into(),
        ))?;
        let derived = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        if derived.as_slice() != public_key.as_slice() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "audit signing key mismatch".into(),
            ));
        }
        kid
    } else {
        insert_new_signing_key(&tx, oidc).await?.kid
    };
    tx.commit().await.map_err(db_error)?;
    Ok(kid)
}

pub(crate) async fn rotate_signing_key(
    pool: &crate::db::DbPool,
    oidc: &oidc::OidcConfig,
) -> Result<PublicKeyView, ApiError> {
    let tx = pool.begin().await.map_err(db_error)?;
    crate::db::raw("SELECT pg_advisory_xact_lock($1)")
        .bind(KEY_LOCK_ID)
        .execute(&tx)
        .await
        .map_err(db_error)?;
    crate::db::raw(
        "UPDATE audit_signing_keys SET state = 'retiring', retired_at = now() WHERE state = 'active'",
    )
    .execute(&tx)
    .await
    .map_err(db_error)?;
    let created = insert_new_signing_key(&tx, oidc).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(created)
}

pub(crate) async fn list_public_keys(pool: &crate::db::DbPool) -> Result<PublicKeySet, ApiError> {
    let rows = crate::db::raw(
        "SELECT kid, public_key, state,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at,
                CASE WHEN retired_at IS NULL THEN NULL
                     ELSE to_char(retired_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
                END AS retired_at
         FROM audit_signing_keys
         ORDER BY created_at ASC, kid ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let public_key: Vec<u8> = row.col("public_key").map_err(db_error)?;
        keys.push(PublicKeyView {
            kty: "OKP",
            crv: "Ed25519",
            alg: "EdDSA",
            key_use: "sig",
            kid: row.col("kid").map_err(db_error)?,
            x: URL_SAFE_NO_PAD.encode(public_key),
            state: row.col("state").map_err(db_error)?,
            created_at: row.col("created_at").map_err(db_error)?,
            retired_at: row.col("retired_at").map_err(db_error)?,
        });
    }
    Ok(PublicKeySet { keys })
}

async fn ensure_tenant_exists(pool: &crate::db::DbPool, tenant_id: Uuid) -> Result<(), ApiError> {
    let exists: bool = crate::db::raw("SELECT EXISTS(SELECT 1 FROM tenants WHERE id = $1)")
        .bind(tenant_id)
        .fetch_scalar_one(pool)
        .await
        .map_err(db_error)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "tenant not found".into()));
    }
    Ok(())
}

fn checkpoint_row_to_view(row: &crate::db::DbRow) -> Result<CheckpointView, ApiError> {
    let id: Uuid = row.col("id").map_err(db_error)?;
    let tenant_id: Uuid = row.col("tenant_id").map_err(db_error)?;
    let chain_seq: i64 = row.col("chain_seq").map_err(db_error)?;
    let tip_hash_vec: Vec<u8> = row.col("tip_hash").map_err(db_error)?;
    let tip_hash: [u8; 32] = to_fixed(&tip_hash_vec).ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "corrupt checkpoint tip hash".into(),
    ))?;
    let prev_checkpoint_id: Option<Uuid> = row.col("prev_checkpoint_id").map_err(db_error)?;
    let prev_checkpoint_hash_vec: Option<Vec<u8>> =
        row.col("prev_checkpoint_hash").map_err(db_error)?;
    let prev_checkpoint_hash: Option<[u8; 32]> = match prev_checkpoint_hash_vec {
        Some(v) => Some(to_fixed(&v).ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            "corrupt checkpoint parent hash".into(),
        ))?),
        None => None,
    };
    let signing_kid: String = row.col("signing_kid").map_err(db_error)?;
    let issued_at: String = row.col("issued_at_utc").map_err(db_error)?;
    let signature_vec: Vec<u8> = row.col("signature").map_err(db_error)?;
    let payload = checkpoint_payload(
        id,
        tenant_id,
        chain_seq,
        &tip_hash,
        prev_checkpoint_id,
        prev_checkpoint_hash.as_ref(),
        &signing_kid,
        &issued_at,
    );
    Ok(CheckpointView {
        id,
        tenant_id,
        chain_seq,
        tip_hash: hex::encode(tip_hash),
        prev_checkpoint_id,
        prev_checkpoint_hash: prev_checkpoint_hash.map(hex::encode),
        signing_kid,
        issued_at,
        signature: URL_SAFE_NO_PAD.encode(signature_vec),
        checkpoint_hash: hex::encode(checkpoint_digest(&payload)),
    })
}

pub(crate) async fn list_checkpoints(
    pool: &crate::db::DbPool,
    tenant_id: Uuid,
) -> Result<Vec<CheckpointView>, ApiError> {
    ensure_tenant_exists(pool, tenant_id).await?;
    let rows = crate::db::raw(
        "SELECT id, tenant_id, chain_seq, tip_hash, prev_checkpoint_id, prev_checkpoint_hash,
                signing_kid,
                to_char(issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS issued_at_utc,
                signature
         FROM audit_checkpoints
         WHERE tenant_id = $1
         ORDER BY chain_seq DESC, issued_at DESC, id DESC
         LIMIT 200",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;
    rows.iter().map(checkpoint_row_to_view).collect()
}

/// Signs and stores a new Ed25519 checkpoint at `tenant_id`'s current audit tip, verifying the tip
/// entry before signing and appending an `audit.checkpoint` event so configured SIEM streams
/// receive the signed checkpoint externally.
pub(crate) async fn create_checkpoint(
    pool: &crate::db::DbPool,
    oidc: &oidc::OidcConfig,
    tenant_id: Uuid,
) -> Result<CheckpointView, ApiError> {
    ensure_tenant_exists(pool, tenant_id).await?;
    ensure_signing_key(pool, oidc).await?;

    let tx = pool.begin().await.map_err(db_error)?;
    // Acquire the same per-tenant advisory lock used by `chain_audit_event()` before touching
    // `audit_chain_heads` or `audit_events` so lock ordering stays uniform and deadlock-free.
    crate::db::raw("SELECT pg_advisory_xact_lock(hashtextextended($1::text, $2))")
        .bind(tenant_id)
        .bind(TENANT_CHAIN_LOCK_SEED)
        .execute(&tx)
        .await
        .map_err(db_error)?;

    let head = crate::db::raw(
        "SELECT chain_seq, tip_hash FROM audit_chain_heads WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    let Some(head) = head else {
        return Err((
            StatusCode::CONFLICT,
            "tenant has no audit events to checkpoint".into(),
        ));
    };
    let head_seq: i64 = head.col("chain_seq").map_err(db_error)?;
    let head_tip_vec: Vec<u8> = head.col("tip_hash").map_err(db_error)?;
    let head_tip: [u8; 32] = to_fixed(&head_tip_vec).ok_or((
        StatusCode::CONFLICT,
        "audit chain head hash length invalid".into(),
    ))?;
    if head_seq < 1 {
        return Err((
            StatusCode::CONFLICT,
            "tenant has no audit events to checkpoint".into(),
        ));
    }

    // Fail closed if the tip entry is missing or tampered before issuing a signed checkpoint.
    let tip_row = crate::db::raw(
        "SELECT id, tenant_id, chain_seq, prev_hash, entry_hash, actor_kind, actor_id, action,
                resource_id,
                to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS recorded_at_utc,
                details::text AS details_canonical
         FROM audit_events
         WHERE tenant_id = $1 AND chain_seq = $2",
    )
    .bind(tenant_id)
    .bind(head_seq)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::CONFLICT,
        "audit chain integrity error: tip entry missing".into(),
    ))?;

    let tip_prev: [u8; 32] = to_fixed(&tip_row.col::<Vec<u8>>("prev_hash").map_err(db_error)?)
        .ok_or((
            StatusCode::CONFLICT,
            "audit chain tip prev_hash corrupt".into(),
        ))?;
    let tip_entry: [u8; 32] = to_fixed(&tip_row.col::<Vec<u8>>("entry_hash").map_err(db_error)?)
        .ok_or((
            StatusCode::CONFLICT,
            "audit chain tip entry_hash corrupt".into(),
        ))?;
    let recomputed = compute_entry_hash(
        tip_row.col("id").map_err(db_error)?,
        tenant_id,
        head_seq,
        &tip_prev,
        &tip_row.col::<String>("actor_kind").map_err(db_error)?,
        tip_row.col("actor_id").map_err(db_error)?,
        &tip_row.col::<String>("action").map_err(db_error)?,
        tip_row.col("resource_id").map_err(db_error)?,
        &tip_row.col::<String>("recorded_at_utc").map_err(db_error)?,
        &tip_row
            .col::<String>("details_canonical")
            .map_err(db_error)?,
    );
    if tip_entry != head_tip || recomputed != head_tip {
        return Err((
            StatusCode::CONFLICT,
            "audit chain integrity error at tip; refusing to sign checkpoint".into(),
        ));
    }

    // Link to the previous checkpoint if one exists.
    let prev_cp = crate::db::raw(
        "SELECT id, tenant_id, chain_seq, tip_hash, prev_checkpoint_id, prev_checkpoint_hash,
                signing_kid,
                to_char(issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS issued_at_utc
         FROM audit_checkpoints
         WHERE tenant_id = $1
         ORDER BY issued_at DESC, chain_seq DESC, id DESC
         LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?;
    let (prev_checkpoint_id, prev_checkpoint_hash) = if let Some(prev) = prev_cp {
        let prev_seq: i64 = prev.col("chain_seq").map_err(db_error)?;
        if head_seq < prev_seq {
            return Err((
                StatusCode::CONFLICT,
                "audit chain regressed behind prior checkpoint; refusing to sign".into(),
            ));
        }
        let prev_id: Uuid = prev.col("id").map_err(db_error)?;
        let prev_tip: [u8; 32] = to_fixed(&prev.col::<Vec<u8>>("tip_hash").map_err(db_error)?)
            .ok_or((StatusCode::CONFLICT, "corrupt prior checkpoint".into()))?;
        let prev_parent_id: Option<Uuid> = prev.col("prev_checkpoint_id").map_err(db_error)?;
        let prev_parent_hash_vec: Option<Vec<u8>> =
            prev.col("prev_checkpoint_hash").map_err(db_error)?;
        let prev_parent_hash: Option<[u8; 32]> = match prev_parent_hash_vec {
            Some(v) => Some(to_fixed(&v).ok_or((
                StatusCode::CONFLICT,
                "corrupt prior checkpoint parent".into(),
            ))?),
            None => None,
        };
        let prev_kid: String = prev.col("signing_kid").map_err(db_error)?;
        let prev_issued: String = prev.col("issued_at_utc").map_err(db_error)?;
        let prev_payload = checkpoint_payload(
            prev_id,
            tenant_id,
            prev_seq,
            &prev_tip,
            prev_parent_id,
            prev_parent_hash.as_ref(),
            &prev_kid,
            &prev_issued,
        );
        (Some(prev_id), Some(checkpoint_digest(&prev_payload)))
    } else {
        (None, None)
    };

    let key_row = crate::db::raw(
        "SELECT kid, encrypted_seed, public_key FROM audit_signing_keys WHERE state = 'active' LIMIT 1",
    )
    .fetch_optional(&tx)
    .await
    .map_err(db_error)?
    .ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "audit signing key unavailable".into(),
    ))?;
    let signing_kid: String = key_row.col("kid").map_err(db_error)?;
    let encrypted_seed: Vec<u8> = key_row.col("encrypted_seed").map_err(db_error)?;
    let raw_seed = oidc.open_bound(&key_aad(&signing_kid), &encrypted_seed)?;
    let seed: [u8; 32] = to_fixed(&raw_seed).ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "audit signing key unavailable".into(),
    ))?;
    let signing_key = SigningKey::from_bytes(&seed);

    let checkpoint_id = Uuid::new_v4();
    // Truncate to microsecond resolution so PostgreSQL `timestamptz` stores the exact signed instant.
    let issued_at =
        DateTime::<Utc>::from_timestamp_micros(Utc::now().timestamp_micros()).ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            "system clock unavailable".into(),
        ))?;
    let issued_at_utc = format_utc_micros(issued_at);
    let payload = checkpoint_payload(
        checkpoint_id,
        tenant_id,
        head_seq,
        &head_tip,
        prev_checkpoint_id,
        prev_checkpoint_hash.as_ref(),
        &signing_kid,
        &issued_at_utc,
    );
    let cp_digest = checkpoint_digest(&payload);
    let sig_bytes = signing_key.sign(&payload).to_bytes();

    crate::db::raw(
        "INSERT INTO audit_checkpoints(
            id, tenant_id, chain_seq, tip_hash, prev_checkpoint_id, prev_checkpoint_hash,
            signing_kid, issued_at, signature
         ) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(checkpoint_id)
    .bind(tenant_id)
    .bind(head_seq)
    .bind(head_tip.as_slice())
    .bind(prev_checkpoint_id)
    .bind(prev_checkpoint_hash.as_ref().map(|h| h.as_slice()))
    .bind(&signing_kid)
    .bind(issued_at)
    .bind(sig_bytes.as_slice())
    .execute(&tx)
    .await
    .map_err(db_error)?;

    // Record the signed checkpoint as a system audit event so external SIEM streams subscribed to
    // `security` automatically receive and anchor the signed tip off-box.
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
    let tip_hex = hex::encode(head_tip);
    let cp_digest_hex = hex::encode(cp_digest);
    crate::db::raw(
        "INSERT INTO audit_events(tenant_id, actor_kind, action, resource_id, details)
         VALUES($1, 'system', 'audit.checkpoint', $2, $3)",
    )
    .bind(tenant_id)
    .bind(checkpoint_id)
    .bind(json!({
        "checkpoint_id": checkpoint_id,
        "checkpoint_seq": head_seq,
        "checkpoint_tip_digest": tip_hex,
        "checkpoint_digest": cp_digest_hex,
        "prev_checkpoint_id": prev_checkpoint_id,
        "prev_checkpoint_digest": prev_checkpoint_hash.map(hex::encode),
        "signing_kid": signing_kid,
        "issued_at": issued_at_utc,
        "signature_b64": sig_b64,
    }))
    .execute(&tx)
    .await
    .map_err(db_error)?;

    tx.commit().await.map_err(db_error)?;

    Ok(CheckpointView {
        id: checkpoint_id,
        tenant_id,
        chain_seq: head_seq,
        tip_hash: hex::encode(head_tip),
        prev_checkpoint_id,
        prev_checkpoint_hash: prev_checkpoint_hash.map(hex::encode),
        signing_kid,
        issued_at: issued_at_utc,
        signature: sig_b64,
        checkpoint_hash: cp_digest_hex,
    })
}

fn verify_ed25519(public_bytes: &[u8; 32], message: &[u8], sig_bytes: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public_bytes) else {
        return false;
    };
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(message, &sig).is_ok()
}

/// Verifies a tenant's complete `audit_events` hash chain, `audit_chain_heads` agreement, all
/// stored `audit_checkpoints` signatures/links, and an optional externally pinned checkpoint.
pub(crate) async fn verify_tenant(
    pool: &crate::db::DbPool,
    tenant_id: Uuid,
    external_anchor: Option<&ExternalCheckpointAnchor>,
) -> Result<VerificationReport, ApiError> {
    ensure_tenant_exists(pool, tenant_id).await?;

    let mut failures: Vec<IntegrityFailure> = Vec::new();
    let entries = crate::db::raw(
        "SELECT id, tenant_id, chain_seq, prev_hash, entry_hash, actor_kind, actor_id, action,
                resource_id, recorded_at,
                to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS recorded_at_utc,
                details::text AS details_canonical
         FROM audit_events
         WHERE tenant_id = $1
         ORDER BY chain_seq ASC, id ASC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;

    let mut expected_seq: i64 = 1;
    let mut expected_prev: [u8; 32] = [0u8; 32];
    let mut seq_hashes: HashMap<i64, [u8; 32]> = HashMap::with_capacity(entries.len());
    let mut first_seq: Option<i64> = None;
    let mut last_seq: Option<i64> = None;
    let mut last_hash: Option<[u8; 32]> = None;

    for row in &entries {
        let id: Uuid = row.col("id").map_err(db_error)?;
        let chain_seq: i64 = row.col("chain_seq").map_err(db_error)?;
        let prev_vec: Vec<u8> = row.col("prev_hash").map_err(db_error)?;
        let entry_vec: Vec<u8> = row.col("entry_hash").map_err(db_error)?;
        let actor_kind: String = row.col("actor_kind").map_err(db_error)?;
        let actor_id: Option<Uuid> = row.col("actor_id").map_err(db_error)?;
        let action: String = row.col("action").map_err(db_error)?;
        let resource_id: Option<Uuid> = row.col("resource_id").map_err(db_error)?;
        let recorded_at: DateTime<Utc> = row.col("recorded_at").map_err(db_error)?;
        let recorded_at_utc: String = row.col("recorded_at_utc").map_err(db_error)?;
        let details_canonical: String = row.col("details_canonical").map_err(db_error)?;

        if first_seq.is_none() {
            first_seq = Some(chain_seq);
        }
        if chain_seq != expected_seq {
            push_failure(
                &mut failures,
                "sequence_gap",
                Some(chain_seq),
                None,
                format!("expected chain_seq {expected_seq}, found {chain_seq}"),
            );
        }
        if format_utc_micros(recorded_at) != recorded_at_utc {
            push_failure(
                &mut failures,
                "timestamp_mismatch",
                Some(chain_seq),
                None,
                "recorded_at UTC serialization mismatch",
            );
        }

        let Some(prev_arr) = to_fixed::<32>(&prev_vec) else {
            push_failure(
                &mut failures,
                "invalid_prev_hash",
                Some(chain_seq),
                None,
                "prev_hash is not 32 bytes",
            );
            expected_seq = chain_seq.saturating_add(1);
            continue;
        };
        let Some(entry_arr) = to_fixed::<32>(&entry_vec) else {
            push_failure(
                &mut failures,
                "invalid_entry_hash",
                Some(chain_seq),
                None,
                "entry_hash is not 32 bytes",
            );
            expected_seq = chain_seq.saturating_add(1);
            continue;
        };

        if prev_arr != expected_prev {
            push_failure(
                &mut failures,
                "prev_hash_mismatch",
                Some(chain_seq),
                None,
                format!(
                    "prev_hash {} does not match predecessor {}",
                    hex::encode(prev_arr),
                    hex::encode(expected_prev)
                ),
            );
        }

        let computed = compute_entry_hash(
            id,
            tenant_id,
            chain_seq,
            &prev_arr,
            &actor_kind,
            actor_id,
            &action,
            resource_id,
            &recorded_at_utc,
            &details_canonical,
        );
        if computed != entry_arr {
            push_failure(
                &mut failures,
                "entry_hash_mismatch",
                Some(chain_seq),
                None,
                format!(
                    "stored entry_hash {} does not match recomputed {}",
                    hex::encode(entry_arr),
                    hex::encode(computed)
                ),
            );
        }

        seq_hashes.insert(chain_seq, entry_arr);
        expected_prev = entry_arr;
        expected_seq = chain_seq.saturating_add(1);
        last_seq = Some(chain_seq);
        last_hash = Some(entry_arr);
    }

    // Verify `audit_chain_heads` matches the observed chain tip.
    let head_row =
        crate::db::raw("SELECT chain_seq, tip_hash FROM audit_chain_heads WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .map_err(db_error)?;
    match (head_row, last_seq, last_hash) {
        (None, None, None) => {}
        (Some(head), None, None) => {
            let head_seq: i64 = head.col("chain_seq").map_err(db_error)?;
            let head_tip: Vec<u8> = head.col("tip_hash").map_err(db_error)?;
            if head_seq != 0 || head_tip.as_slice() != [0u8; 32].as_slice() {
                push_failure(
                    &mut failures,
                    "head_mismatch",
                    Some(head_seq),
                    None,
                    format!(
                        "audit_chain_heads reports chain_seq={head_seq} but audit_events has 0 rows"
                    ),
                );
            }
        }
        (None, Some(seq), _) => {
            push_failure(
                &mut failures,
                "head_missing",
                Some(seq),
                None,
                "audit_chain_heads row missing for tenant with audit_events",
            );
        }
        (Some(head), Some(seq), Some(hash)) => {
            let head_seq: i64 = head.col("chain_seq").map_err(db_error)?;
            let head_tip: Vec<u8> = head.col("tip_hash").map_err(db_error)?;
            if head_seq != seq || head_tip.as_slice() != hash.as_slice() {
                push_failure(
                    &mut failures,
                    "head_mismatch",
                    Some(seq),
                    None,
                    format!(
                        "audit_chain_heads ({head_seq}, {}) disagrees with audit_events tip ({seq}, {})",
                        hex::encode(&head_tip),
                        hex::encode(hash)
                    ),
                );
            }
        }
        _ => {}
    }

    // Load all Ed25519 checkpoint verification keys.
    let key_rows = crate::db::raw("SELECT kid, public_key FROM audit_signing_keys")
        .fetch_all(pool)
        .await
        .map_err(db_error)?;
    let mut pub_keys: HashMap<String, [u8; 32]> = HashMap::with_capacity(key_rows.len());
    for row in key_rows {
        let kid: String = row.col("kid").map_err(db_error)?;
        let pk: Vec<u8> = row.col("public_key").map_err(db_error)?;
        if let Some(arr) = to_fixed::<32>(&pk) {
            pub_keys.insert(kid, arr);
        }
    }

    // Verify all stored checkpoints in chronological order.
    let cp_rows = crate::db::raw(
        "SELECT id, tenant_id, chain_seq, tip_hash, prev_checkpoint_id, prev_checkpoint_hash,
                signing_kid,
                to_char(issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS issued_at_utc,
                signature
         FROM audit_checkpoints
         WHERE tenant_id = $1
         ORDER BY issued_at ASC, chain_seq ASC, id ASC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;

    let mut prev_cp_id: Option<Uuid> = None;
    let mut prev_cp_digest: Option<[u8; 32]> = None;
    let mut prev_cp_seq: i64 = 0;

    for row in &cp_rows {
        let cp_id: Uuid = row.col("id").map_err(db_error)?;
        let cp_seq: i64 = row.col("chain_seq").map_err(db_error)?;
        let tip_vec: Vec<u8> = row.col("tip_hash").map_err(db_error)?;
        let parent_id: Option<Uuid> = row.col("prev_checkpoint_id").map_err(db_error)?;
        let parent_hash_vec: Option<Vec<u8>> = row.col("prev_checkpoint_hash").map_err(db_error)?;
        let signing_kid: String = row.col("signing_kid").map_err(db_error)?;
        let issued_at_utc: String = row.col("issued_at_utc").map_err(db_error)?;
        let sig_vec: Vec<u8> = row.col("signature").map_err(db_error)?;

        let Some(tip_arr) = to_fixed::<32>(&tip_vec) else {
            push_failure(
                &mut failures,
                "checkpoint_corrupt",
                Some(cp_seq),
                Some(cp_id),
                "checkpoint tip_hash is not 32 bytes",
            );
            continue;
        };
        let parent_arr: Option<[u8; 32]> = match parent_hash_vec {
            Some(v) => match to_fixed::<32>(&v) {
                Some(a) => Some(a),
                None => {
                    push_failure(
                        &mut failures,
                        "checkpoint_corrupt",
                        Some(cp_seq),
                        Some(cp_id),
                        "checkpoint prev_checkpoint_hash is not 32 bytes",
                    );
                    continue;
                }
            },
            None => None,
        };
        let Some(sig_arr) = to_fixed::<64>(&sig_vec) else {
            push_failure(
                &mut failures,
                "checkpoint_signature_invalid",
                Some(cp_seq),
                Some(cp_id),
                "checkpoint signature is not 64 bytes",
            );
            continue;
        };

        if parent_id != prev_cp_id || parent_arr != prev_cp_digest {
            push_failure(
                &mut failures,
                "checkpoint_chain_broken",
                Some(cp_seq),
                Some(cp_id),
                "checkpoint prev_checkpoint_id/hash does not match preceding checkpoint",
            );
        }
        if cp_seq < prev_cp_seq {
            push_failure(
                &mut failures,
                "checkpoint_regression",
                Some(cp_seq),
                Some(cp_id),
                format!("checkpoint chain_seq {cp_seq} regressed behind {prev_cp_seq}"),
            );
        }

        let payload = checkpoint_payload(
            cp_id,
            tenant_id,
            cp_seq,
            &tip_arr,
            parent_id,
            parent_arr.as_ref(),
            &signing_kid,
            &issued_at_utc,
        );
        match pub_keys.get(&signing_kid) {
            Some(pk) if verify_ed25519(pk, &payload, &sig_arr) => {}
            Some(_) => push_failure(
                &mut failures,
                "checkpoint_signature_invalid",
                Some(cp_seq),
                Some(cp_id),
                format!("Ed25519 verification failed for kid {signing_kid}"),
            ),
            None => push_failure(
                &mut failures,
                "checkpoint_unknown_key",
                Some(cp_seq),
                Some(cp_id),
                format!("signing key {signing_kid} not found"),
            ),
        }

        match seq_hashes.get(&cp_seq) {
            Some(actual_hash) if *actual_hash == tip_arr => {}
            Some(actual_hash) => push_failure(
                &mut failures,
                "checkpoint_tip_mismatch",
                Some(cp_seq),
                Some(cp_id),
                format!(
                    "checkpoint tip_hash {} disagrees with audit_events entry_hash {}",
                    hex::encode(tip_arr),
                    hex::encode(actual_hash)
                ),
            ),
            None => push_failure(
                &mut failures,
                "checkpoint_entry_missing",
                Some(cp_seq),
                Some(cp_id),
                format!("checkpoint references missing chain_seq {cp_seq} (possible truncation)"),
            ),
        }

        prev_cp_id = Some(cp_id);
        prev_cp_digest = Some(checkpoint_digest(&payload));
        prev_cp_seq = cp_seq;
    }

    // Verify optional caller-supplied external anchor (e.g., from an external SIEM).
    let external_anchor_verified = if let Some(anchor) = external_anchor {
        if anchor.tenant_id != tenant_id {
            return Err(invalid("external checkpoint tenant_id mismatch"));
        }
        if anchor.chain_seq < 1 {
            return Err(invalid("external checkpoint chain_seq must be >= 1"));
        }
        if anchor.prev_checkpoint_id.is_some() != anchor.prev_checkpoint_hash.is_some() {
            return Err(invalid(
                "external checkpoint prev_checkpoint_id and prev_checkpoint_hash must be paired",
            ));
        }
        let anchor_tip = decode_fixed_hex::<32>(&anchor.tip_hash, "invalid external tip_hash")?;
        let anchor_prev_hash = match anchor.prev_checkpoint_hash.as_deref() {
            Some(h) => Some(decode_fixed_hex::<32>(
                h,
                "invalid external prev_checkpoint_hash",
            )?),
            None => None,
        };
        let anchor_sig =
            decode_fixed_b64url::<64>(&anchor.signature, "invalid external checkpoint signature")?;
        let pinned_pk: Option<[u8; 32]> = match anchor.public_key.as_deref() {
            Some(raw) => {
                let pk = decode_fixed_b64url::<32>(raw, "invalid external public_key")?;
                if checkpoint_kid(&pk) != anchor.signing_kid {
                    return Err(invalid(
                        "external public_key does not match external signing_kid",
                    ));
                }
                Some(pk)
            }
            None => None,
        };
        let verify_pk = pinned_pk.or_else(|| pub_keys.get(&anchor.signing_kid).copied());
        let anchor_payload = checkpoint_payload(
            anchor.id,
            anchor.tenant_id,
            anchor.chain_seq,
            &anchor_tip,
            anchor.prev_checkpoint_id,
            anchor_prev_hash.as_ref(),
            &anchor.signing_kid,
            &anchor.issued_at,
        );
        let mut anchor_ok = true;
        match verify_pk {
            Some(pk) if verify_ed25519(&pk, &anchor_payload, &anchor_sig) => {}
            Some(_) => {
                anchor_ok = false;
                push_failure(
                    &mut failures,
                    "external_checkpoint_signature_invalid",
                    Some(anchor.chain_seq),
                    Some(anchor.id),
                    "external checkpoint Ed25519 signature verification failed",
                );
            }
            None => {
                anchor_ok = false;
                push_failure(
                    &mut failures,
                    "external_checkpoint_unknown_key",
                    Some(anchor.chain_seq),
                    Some(anchor.id),
                    format!(
                        "external checkpoint signing key {} not found",
                        anchor.signing_kid
                    ),
                );
            }
        }
        match seq_hashes.get(&anchor.chain_seq) {
            Some(actual_hash) if *actual_hash == anchor_tip => {}
            Some(actual_hash) => {
                anchor_ok = false;
                push_failure(
                    &mut failures,
                    "external_checkpoint_tip_mismatch",
                    Some(anchor.chain_seq),
                    Some(anchor.id),
                    format!(
                        "external anchor tip_hash {} disagrees with DB entry_hash {} (possible full-chain rewrite)",
                        hex::encode(anchor_tip),
                        hex::encode(actual_hash)
                    ),
                );
            }
            None => {
                anchor_ok = false;
                push_failure(
                    &mut failures,
                    "external_checkpoint_entry_missing",
                    Some(anchor.chain_seq),
                    Some(anchor.id),
                    format!(
                        "external anchor references missing chain_seq {} (possible truncation)",
                        anchor.chain_seq
                    ),
                );
            }
        }
        Some(anchor_ok)
    } else {
        None
    };

    Ok(VerificationReport {
        valid: failures.is_empty(),
        tenant_id,
        entries_verified: entries.len(),
        first_seq,
        last_seq,
        tip_hash: last_hash.map(hex::encode),
        checkpoints_verified: cp_rows.len(),
        external_anchor_verified,
        failures,
    })
}

pub(crate) async fn export_tenant(
    pool: &crate::db::DbPool,
    tenant_id: Uuid,
    query: ExportQuery,
) -> Result<AuditExportBundle, ApiError> {
    ensure_tenant_exists(pool, tenant_id).await?;
    let from_seq = query.from_seq.unwrap_or(1);
    let limit = query.limit.unwrap_or(DEFAULT_EXPORT_LIMIT);
    if from_seq < 1 || !(1..=MAX_EXPORT_LIMIT).contains(&limit) {
        return Err(invalid("invalid export range"));
    }

    let rows = crate::db::raw(
        "SELECT id, tenant_id, chain_seq, prev_hash, entry_hash, actor_kind, actor_id, action,
                resource_id,
                to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS recorded_at_utc,
                details,
                details::text AS details_canonical
         FROM audit_events
         WHERE tenant_id = $1 AND chain_seq >= $2
         ORDER BY chain_seq ASC
         LIMIT $3",
    )
    .bind(tenant_id)
    .bind(from_seq)
    .bind(limit + 1)
    .fetch_all(pool)
    .await
    .map_err(db_error)?;

    let has_more = rows.len() > limit as usize;
    let slice = if has_more {
        &rows[..limit as usize]
    } else {
        &rows[..]
    };
    let mut entries = Vec::with_capacity(slice.len());
    for row in slice {
        let prev_vec: Vec<u8> = row.col("prev_hash").map_err(db_error)?;
        let entry_vec: Vec<u8> = row.col("entry_hash").map_err(db_error)?;
        entries.push(ExportedAuditEntry {
            id: row.col("id").map_err(db_error)?,
            tenant_id: row.col("tenant_id").map_err(db_error)?,
            chain_seq: row.col("chain_seq").map_err(db_error)?,
            prev_hash: hex::encode(prev_vec),
            entry_hash: hex::encode(entry_vec),
            actor_kind: row.col("actor_kind").map_err(db_error)?,
            actor_id: row.col("actor_id").map_err(db_error)?,
            action: row.col("action").map_err(db_error)?,
            resource_id: row.col("resource_id").map_err(db_error)?,
            recorded_at: row.col("recorded_at_utc").map_err(db_error)?,
            details: row.col("details").map_err(db_error)?,
            details_canonical: row.col("details_canonical").map_err(db_error)?,
        });
    }
    let next_seq = if has_more {
        entries.last().map(|e| e.chain_seq + 1)
    } else {
        None
    };

    let checkpoints = list_checkpoints(pool, tenant_id).await?;
    let keys = list_public_keys(pool).await?.keys;
    Ok(AuditExportBundle {
        format: "identity-audit-export:v1",
        tenant_id,
        from_seq,
        next_seq,
        entries,
        checkpoints,
        keys,
    })
}

/// CLI entrypoint for `identity-api --verify-audit`: verifies every tenant's chain and stored
/// Ed25519 checkpoints and exits 0 when intact, 2 on any integrity failure or DB error.
pub(crate) async fn cli_verify_all(url: &str) -> i32 {
    let pool = match crate::db::connect(url).await {
        Ok(p) => p,
        Err(e) => {
            println!(
                "{}",
                json!({
                    "valid": false,
                    "error": format!("database connection failed: {e}"),
                })
            );
            return 2;
        }
    };
    let tenant_ids: Vec<Uuid> = match crate::db::raw("SELECT id FROM tenants ORDER BY id")
        .fetch_scalar_all(&pool)
        .await
    {
        Ok(ids) => ids,
        Err(e) => {
            println!(
                "{}",
                json!({
                    "valid": false,
                    "error": format!("failed to query tenants: {e}"),
                })
            );
            return 2;
        }
    };
    let mut reports = Vec::with_capacity(tenant_ids.len());
    let mut all_valid = true;
    for tenant_id in tenant_ids {
        match verify_tenant(&pool, tenant_id, None).await {
            Ok(report) => {
                if !report.valid {
                    all_valid = false;
                }
                reports.push(report);
            }
            Err((_, msg)) => {
                println!(
                    "{}",
                    json!({
                        "valid": false,
                        "tenant_id": tenant_id,
                        "error": msg,
                    })
                );
                return 2;
            }
        }
    }
    println!(
        "{}",
        json!({
            "valid": all_valid,
            "tenants_checked": reports.len(),
            "results": reports,
        })
    );
    if all_valid { 0 } else { 2 }
}

// --- Operator API handlers (/v1/ops/audit/*) ---

pub(crate) async fn operator_keys(State(s): State<Shared>) -> Result<Response, ApiError> {
    let keys = list_public_keys(&s.pool).await?;
    Ok(no_store_json(StatusCode::OK, keys))
}

pub(crate) async fn operator_rotate_key(State(s): State<Shared>) -> Result<Response, ApiError> {
    let key = rotate_signing_key(&s.pool, &s.oidc).await?;
    Ok(no_store_json(StatusCode::CREATED, key))
}

pub(crate) async fn operator_list_checkpoints(
    State(s): State<Shared>,
    Path(tenant_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let cps = list_checkpoints(&s.pool, tenant_id).await?;
    Ok(no_store_json(StatusCode::OK, json!({ "checkpoints": cps })))
}

pub(crate) async fn operator_create_checkpoint(
    State(s): State<Shared>,
    Path(tenant_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let cp = create_checkpoint(&s.pool, &s.oidc, tenant_id).await?;
    Ok(no_store_json(StatusCode::CREATED, cp))
}

pub(crate) async fn operator_verify_get(
    State(s): State<Shared>,
    Path(tenant_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let report = verify_tenant(&s.pool, tenant_id, None).await?;
    Ok(no_store_json(StatusCode::OK, report))
}

pub(crate) async fn operator_verify_post(
    State(s): State<Shared>,
    Path(tenant_id): Path<Uuid>,
    Json(req): Json<VerifyRequest>,
) -> Result<Response, ApiError> {
    let report = verify_tenant(&s.pool, tenant_id, req.external_checkpoint.as_ref()).await?;
    Ok(no_store_json(StatusCode::OK, report))
}

pub(crate) async fn operator_export(
    State(s): State<Shared>,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let bundle = export_tenant(&s.pool, tenant_id, query).await?;
    Ok(no_store_json(StatusCode::OK, bundle))
}

// --- Buyer API handlers (/realms/{realm_id}/buyer-api/audit/*) ---

async fn require_buyer_audit_access(
    s: &AppState,
    headers: &HeaderMap,
    method: &Method,
    realm: Uuid,
) -> Result<Uuid, ApiError> {
    let c = buyer::owner(s, headers, method, realm, BUYER_AUDIT_PERMISSION).await?;
    Ok(c.tenant)
}

pub(crate) async fn buyer_keys(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Response, ApiError> {
    let _tenant = require_buyer_audit_access(&s, &headers, &method, realm).await?;
    let keys = list_public_keys(&s.pool).await?;
    Ok(no_store_json(StatusCode::OK, keys))
}

pub(crate) async fn buyer_list_checkpoints(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Response, ApiError> {
    let tenant = require_buyer_audit_access(&s, &headers, &method, realm).await?;
    let cps = list_checkpoints(&s.pool, tenant).await?;
    Ok(no_store_json(StatusCode::OK, json!({ "checkpoints": cps })))
}

pub(crate) async fn buyer_create_checkpoint(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Response, ApiError> {
    let tenant = require_buyer_audit_access(&s, &headers, &method, realm).await?;
    let cp = create_checkpoint(&s.pool, &s.oidc, tenant).await?;
    Ok(no_store_json(StatusCode::CREATED, cp))
}

pub(crate) async fn buyer_verify_get(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
) -> Result<Response, ApiError> {
    let tenant = require_buyer_audit_access(&s, &headers, &method, realm).await?;
    let report = verify_tenant(&s.pool, tenant, None).await?;
    Ok(no_store_json(StatusCode::OK, report))
}

pub(crate) async fn buyer_verify_post(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Json(req): Json<VerifyRequest>,
) -> Result<Response, ApiError> {
    let tenant = require_buyer_audit_access(&s, &headers, &method, realm).await?;
    let report = verify_tenant(&s.pool, tenant, req.external_checkpoint.as_ref()).await?;
    Ok(no_store_json(StatusCode::OK, report))
}

pub(crate) async fn buyer_export(
    State(s): State<Shared>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<Uuid>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let tenant = require_buyer_audit_access(&s, &headers, &method, realm).await?;
    let bundle = export_tenant(&s.pool, tenant, query).await?;
    Ok(no_store_json(StatusCode::OK, bundle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_hash_is_deterministic_and_length_delimited() {
        let id = Uuid::nil();
        let tenant = Uuid::from_u128(1);
        let prev = [0u8; 32];
        let ts = "2026-12-12T17:39:06.123456Z";
        let h1 = compute_entry_hash(
            id,
            tenant,
            1,
            &prev,
            "operator",
            None,
            "tenant.created",
            Some(tenant),
            ts,
            "{}",
        );
        let h2 = compute_entry_hash(
            id,
            tenant,
            1,
            &prev,
            "operator",
            None,
            "tenant.created",
            Some(tenant),
            ts,
            "{}",
        );
        assert_eq!(h1, h2);

        // Changing any single field must change the hash.
        assert_ne!(
            h1,
            compute_entry_hash(
                id,
                tenant,
                2,
                &prev,
                "operator",
                None,
                "tenant.created",
                Some(tenant),
                ts,
                "{}",
            )
        );
        assert_ne!(
            h1,
            compute_entry_hash(
                id,
                tenant,
                1,
                &[1u8; 32],
                "operator",
                None,
                "tenant.created",
                Some(tenant),
                ts,
                "{}",
            )
        );
        assert_ne!(
            h1,
            compute_entry_hash(
                id,
                tenant,
                1,
                &prev,
                "system",
                None,
                "tenant.created",
                Some(tenant),
                ts,
                "{}",
            )
        );
        assert_ne!(
            h1,
            compute_entry_hash(
                id,
                tenant,
                1,
                &prev,
                "operator",
                None,
                "tenant.created",
                Some(tenant),
                ts,
                "{\"a\": 1}",
            )
        );

        // Newline-injection boundary test: length-prefixing prevents action/details collision.
        let a = compute_entry_hash(id, tenant, 1, &prev, "system", None, "a\nb", None, ts, "c");
        let b = compute_entry_hash(id, tenant, 1, &prev, "system", None, "a", None, ts, "b\nc");
        assert_ne!(a, b);
    }

    #[test]
    fn checkpoint_ed25519_sign_verify_and_tamper_rejection() {
        let seed = [0x42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pk = sk.verifying_key().to_bytes();
        let kid = checkpoint_kid(&pk);
        assert!(kid.starts_with("aud-") && kid.len() == 20);

        let cp_id = Uuid::from_u128(10);
        let tenant_id = Uuid::from_u128(20);
        let tip = [0xabu8; 32];
        let issued = "2026-12-12T17:45:00.000000Z";
        let payload = checkpoint_payload(cp_id, tenant_id, 5, &tip, None, None, &kid, issued);
        let sig = sk.sign(&payload).to_bytes();
        assert!(verify_ed25519(&pk, &payload, &sig));

        // Tampering with seq, tip, tenant, or signature must fail verification.
        let tampered_seq = checkpoint_payload(cp_id, tenant_id, 6, &tip, None, None, &kid, issued);
        assert!(!verify_ed25519(&pk, &tampered_seq, &sig));

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(!verify_ed25519(&pk, &payload, &bad_sig));

        let other_pk = SigningKey::from_bytes(&[0x99u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(!verify_ed25519(&other_pk, &payload, &sig));
    }

    #[test]
    fn format_utc_micros_pads_zero_microseconds() {
        let ts = DateTime::<Utc>::from_timestamp_micros(1_700_000_000_000_000).unwrap();
        assert_eq!(format_utc_micros(ts), "2023-11-14T22:13:20.000000Z");
        let ts2 = DateTime::<Utc>::from_timestamp_micros(1_700_000_000_004_200).unwrap();
        assert_eq!(format_utc_micros(ts2), "2023-11-14T22:13:20.004200Z");
    }
}
