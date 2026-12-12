# Tamper-Evident Audit Integrity

**Status:** Implemented and verified locally (`backend/migrations/0114_audit_integrity.sql`, `backend/crates/identity-api/src/audit_integrity.rs`, `scripts/audit_tamper_regression.py`).

## Overview

Every row inserted into `audit_events` participates in a per-tenant, gap-free cryptographic SHA-256 hash chain, and operators or tenant auditors can issue Ed25519-signed checkpoints that anchor the chain tip both inside the database and externally through configured HTTPS SIEM event streams (`docs/EVENT-STREAMS.md`).

Ordinary `UPDATE`, `DELETE`, and `TRUNCATE` statements remain blocked by database triggers (`0035_audit_actor.sql` and `0114_audit_integrity.sql`). Unlike triggers alone, hash chaining plus externally pinned Ed25519 checkpoints detect tampering, deletion, reordering, tail truncation, or full-chain rewrites even if a privileged database owner disables triggers directly.

## Cryptographic Construction

### Per-Tenant Entry Hash Chain
A `BEFORE INSERT` trigger (`audit_events_zz_hash_chain`) serializes each tenant's chain inside PostgreSQL using a per-tenant transaction advisory lock and `audit_chain_heads ... FOR UPDATE`:

- `chain_seq` advances monotonically `1, 2, 3, ...` per tenant with zero gaps on rolled-back transactions.
- `prev_hash` is 32 zero bytes for `chain_seq = 1`, and the predecessor's 32-byte `entry_hash` thereafter.
- `entry_hash` is `SHA-256` over a domain-separated, UTF-8 byte-length-delimited canonical preimage (`identity-audit-entry:v1`) covering `id`, `tenant_id`, `chain_seq`, `prev_hash`, `actor_kind`, `actor_id`, `action`, `resource_id`, `recorded_at` (UTC with 6-digit microseconds), and `details::text`.
- Because the trigger runs inside PostgreSQL, older replicas during a rolling update automatically produce valid hash-chained rows without code changes.

### Ed25519 Signed Checkpoints & Key Lifecycle
- On startup, `identity-api` ensures an active Ed25519 key exists in `audit_signing_keys` and verifies its sealed seed can be opened under the configured root key-encryption key (`OIDC_KEY_ENCRYPTION_KEY_HEX` or OpenBao Transit unwrap), failing closed if mismatched.
- Private seeds are sealed at rest with AES-256-GCM bound to `identity-audit-signing-key:v1:{kid}`. Public keys (`OKP` / `Ed25519` / `EdDSA`) remain permanently readable and immutable so historical checkpoints stay verifiable across rotations.
- Creating a checkpoint verifies the tenant's tip row against `audit_chain_heads` before signing `identity-audit-checkpoint:v1`, chains to the preceding checkpoint (`prev_checkpoint_id`, `prev_checkpoint_hash`), writes an append-only row to `audit_checkpoints`, and emits a system `audit.checkpoint` event carrying the signed checkpoint fields so `security` event streams anchor it off-box.

## Protocol Audit Coverage

Sanitized, secret-free audit events are recorded across authentication, OAuth/OIDC, session, MFA, and key lifecycle paths:

- **Login & lockout:** `login.failed` (with 8-byte SHA-256 `account_fingerprint`, never raw usernames or passwords), `lockout.triggered`, `session.started`.
- **OAuth & tokens:** `oauth.consent_granted`, `oauth.consent_denied`, `oauth.code_issued`, `token.issued`, `token.client_credentials_issued`, `token.refresh_replay`, `token.revoked`.
- **Sessions & logout:** `session.revoked` (API logout, browser logout, individual session revoke, RP-initiated logout), `session.revoked_all`.
- **MFA & passkeys:** `mfa.totp_confirmed`, `mfa.challenge_failed`, `mfa.challenge_verified`, `passkey.enrolled`.
- **Signing keys & checkpoints:** `signing_key.rotated`, `audit.checkpoint`.

## API & CLI Surface

All endpoints return `Cache-Control: no-store`.

### Operator Plane (`/v1/ops/audit/*`, operator bearer)
- `GET /v1/ops/audit/keys` — list Ed25519 public keys (JWKS metadata; never returns private material).
- `POST /v1/ops/audit/keys/rotate` — retire the active key to `retiring` and activate a new Ed25519 key.
- `GET /v1/ops/audit/tenants/{tenant_id}/checkpoints` — list signed checkpoints for a tenant.
- `POST /v1/ops/audit/tenants/{tenant_id}/checkpoints` — sign and persist a new checkpoint at the current chain tip (also emits `audit.checkpoint` for SIEM streams).
- `GET /v1/ops/audit/tenants/{tenant_id}/verify` — verify full hash chain, `audit_chain_heads`, and all stored checkpoints.
- `POST /v1/ops/audit/tenants/{tenant_id}/verify` — verify the chain and also check an externally pinned `external_checkpoint` (with optional pinned `public_key`) to detect full-chain rewrites or truncation.
- `GET /v1/ops/audit/tenants/{tenant_id}/export?from_seq=1&limit=200` — export paginated entries (including `details_canonical`), checkpoints, and public keys for offline verification.

### Buyer Plane (`/realms/{realm_id}/buyer-api/audit/*`, browser session + `admin:audit:read`)
- `GET /realms/{realm_id}/buyer-api/audit/keys`
- `GET`/`POST /realms/{realm_id}/buyer-api/audit/checkpoints`
- `GET`/`POST /realms/{realm_id}/buyer-api/audit/verify`
- `GET /realms/{realm_id}/buyer-api/audit/export`

### CLI Verification
- `identity-api --verify-audit` verifies every tenant's chain and stored checkpoints against `DATABASE_URL`, prints a JSON summary, and exits `0` when intact or `2` on any integrity failure.

## Verification

- Unit tests: `cargo test -p identity-api audit_integrity`
- Live PostgreSQL 17 tamper & protocol-audit suite: `.venv/bin/python3 scripts/audit_tamper_regression.py`
- Evidence: `evidence/AUDIT-INTEGRITY/results.json`

## Limitations

- External tamper-evidence requires actually shipping checkpoints (via `realm_event_streams` or periodic `POST .../checkpoints` export) to an independent, write-once external sink outside the PostgreSQL trust domain.
- Signing keys are envelope-encrypted under the configured key-encryption key (or local OpenBao Transit); production HSM custody and an independent audit remain open (`docs/OPERATIONS-RUNBOOK.md`, `docs/RELEASE-CHECKLIST.md`).
