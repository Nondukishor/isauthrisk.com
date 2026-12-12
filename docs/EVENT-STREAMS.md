# Event Streams & Log Sinks (GAP-LOGSTREAM)

**Status:** Implemented (`migrations/0074_event_streams.sql`, `backend/crates/identity-api/src/streams.rs`, `apps/dashboard/app/components/event-streams-console.tsx`).

## Overview

Each workspace environment (`realm`) can configure one or more named HTTPS webhook streams (`realm_event_streams`) that export redacted authentication logs, security events, workspace management actions, and user lifecycle events (`user.created`, `user.updated`, `user.deleted`) to external SIEM or event destinations.

## Event Categories & Triggers

Each stream subscribes to between one and four categories:

- `authentication`: `session.*`, `mfa.*`, `oauth.*`, `token.*` (except `token.refresh_replay`), `passwordless.*`, `kerberos.*`, `broker.*`, `saml.*`, `saml_idp.*`, `login.*`, `first_broker_login.*`, `required_action.*`, `recovery.*`, `passkey.*`
- `user_lifecycle`:
  - Database trigger `users_event_stream_trigger` (`AFTER INSERT OR UPDATE OR DELETE ON users`) emits `user.created`, `user.updated` (profile/email/status/external_id changes), and `user.deleted` (both SCIM soft-deletes via `scim_deleted_at` and hard deletes).
  - Audit trigger `audit_events_stream_trigger` emits `user.*` (excluding `user.created`, `user.updated`, `user.deleted` to prevent duplicate events), `credential.*`, and `invitation.*`.
- `security`: `security*`, `password.*`, `lockout.*`, `signing_key.*`, `audit.*` (including Ed25519-signed `audit.checkpoint` anchors), `token.refresh_replay`, `hook.paused`
- `management`: all other workspace, organization, role, group, client, connection, branding, form, and action audit events (excluding `stream.*`, `hook.delivered`, and `action.executed` to prevent self-amplification loops).

Every streamed `audit_events` payload carries `chain_seq` and `chain_digest` (hex SHA-256 `entry_hash`) so external SIEM sinks can anchor and verify log integrity (`docs/AUDIT-INTEGRITY.md`).

## Defense-in-Depth Redaction

Payloads are scrubbed twice—first inside PostgreSQL (`redact_stream_jsonb`) before storing in `stream_deliveries`, and again in Rust (`streams::redact`) before signing and sending:

1. **Key-based scrubbing:** Any JSON key matching exact sensitive names (`code`, `recovery_code`, `recovery_codes`, `user_code`, `device_code`, `authorization_code`, `otp_code`, `mfa_code`, `verification_code`) or containing sensitive substrings (`password`, `passwd`, `secret`, `token`, `authorization`, `cookie`, `otp`, `totp`, `passkey`, `private_key`, `key_material`, `credential`, `hash`, `verifier`, `challenge`, `assertion`, `saml_response`, `seed`) is replaced with `"[REDACTED]"`.
2. **Value-pattern scrubbing:** Any string value matching webhook/stream secrets (`whsec_*`, `stsec_*`), compact JWTs (`eyJ...`), `Bearer`/`Basic`/`DPoP` authorization headers, password hashes (`$argon2*`, `$2a$*`, `$2b$*`, `$scrypt*`), or PEM blocks (`-----BEGIN ...`) is replaced with `"[REDACTED]"`.

## Delivery, Signing, Retry & Dead-Letter Queue

- **SSRF protection:** Stream URLs are validated at configuration time and again immediately before each delivery using `federation_net::remote_url` and `federation_net::client()` (HTTPS only, no embedded credentials or fragments, no loopback/private/link-local/metadata IP targets, no redirects).
- **Signing:** Each stream has a 256-bit secret (`stsec_<base64url>`) returned once on creation or rotation and stored encrypted at rest with AES-256-GCM bound to `identity-stream-signing-secret:v1:{realm_id}:{stream_id}`. Every HTTP `POST` includes:
  - `Identity-Signature: t=<unix-seconds>,v1=<hex-hmac-sha256>` over `"{timestamp}.{raw_body}"`
  - `Identity-Stream-Id: <stream-uuid>`
  - `Identity-Delivery-Id: <delivery-uuid>` (stable across retries for receiver deduplication)
  - `Identity-Delivery-Attempt: <1..6>`
- **Retry & Dead Letters:** A background worker claims due `pending` rows in batches using `FOR UPDATE SKIP LOCKED` with a 60-second lease. Failed attempts retry up to 6 times with `[10s, 60s, 300s, 1800s, 7200s]` backoff. On the 6th failure, the delivery transitions to `dead` (retaining its redacted payload for manual retry) and the stream is automatically paused (`paused_reason = 'failures'`, audited as `stream.paused`). Once delivered (`2xx`), `payload` is cleared (`NULL`) and `stream.delivered` is recorded.

## Management Endpoints

All routes under `/realms/{realm_id}/buyer-api/streams` require a same-origin browser session (`identity_session`), realm/environment access, and `admin:audit:read` permission:

- `GET /realms/{realm_id}/buyer-api/streams` — list streams in the environment
- `POST /realms/{realm_id}/buyer-api/streams` — create stream (`name`, `url`, `categories`, `timeout_ms`) and return one-time `secret`
- `PATCH /realms/{realm_id}/buyer-api/streams/{stream_id}` — update settings, enable/disable, or pause/resume
- `DELETE /realms/{realm_id}/buyer-api/streams/{stream_id}` — delete stream and queued deliveries
- `POST /realms/{realm_id}/buyer-api/streams/{stream_id}/rotate-secret` — rotate signing secret and return new `secret` once
- `POST /realms/{realm_id}/buyer-api/streams/{stream_id}/test` — enqueue synthetic `stream.test` verification event
- `GET /realms/{realm_id}/buyer-api/streams/{stream_id}/deliveries` — list recent delivery outcomes from `audit_events`
- `GET /realms/{realm_id}/buyer-api/streams/{stream_id}/queue` — list pending, delivered, and dead-lettered rows
- `POST /realms/{realm_id}/buyer-api/streams/{stream_id}/queue/{delivery_id}/retry` — requeue a `dead` delivery
