# Local operations evidence and production recovery requirements

OPER-01 has local telemetry, a disposable backup/restore and two-node failover
exercise, a disposable OpenBao Transit unwrap, and tested retention of expired
protocol rows. It is not complete. No production HSM, database failover, multi-site
deployment, off-site backup policy, or independent operations/security review has
been verified. No cloud credentials are requested or stored by this runbook.

## Telemetry and audit

`GET /v1/ops/metrics` exposes bounded, process-local Prometheus text counters for
HTTP result classes and cumulative request duration, plus observation uptime. It
requires the existing operator bearer; neither anonymous nor user-session access
works. Scrape only over a private operator network with TLS. A process restart
resets counters. This is not a user-event metrics or distributed tracing system.

Every completed HTTP request emits a JSON `http.request` event with a generated
request UUID, method, route template, status and elapsed microseconds. The response
carries that UUID as `X-Request-ID`. Client-supplied IDs are not trusted. Headers,
query values, bodies, tokens and user identities are not included; unmatched routes
use the literal `unmatched`. These events may be correlated locally. There is no
OpenTelemetry exporter or cross-service context propagation.

New `audit_events` rows record `actor_kind` `operator`, `user`, or `system`. Operator and system rows
have no user id. User rows require one. Rows written before migration 0035 stay
`historical`. Ordinary `UPDATE`, `DELETE`, and `TRUNCATE` are rejected by append-only triggers.
Migration `0114_audit_integrity.sql` adds a gap-free per-tenant SHA-256 hash chain (`chain_seq`,
`prev_hash`, `entry_hash`), immutable Ed25519 checkpoint signing keys (`audit_signing_keys`, private
seeds AES-256-GCM sealed under the root key-encryption key), and append-only signed checkpoints
(`audit_checkpoints`). Operators and tenant auditors can issue checkpoints, verify chains against
stored or externally pinned SIEM checkpoints (`/v1/ops/audit/*`, `/realms/{realm}/buyer-api/audit/*`,
and `identity-api --verify-audit`), and export bundles for offline verification (see
`docs/AUDIT-INTEGRITY.md`, verified locally by `scripts/audit_tamper_regression.py`). Provisioning
and critical protocol events (login failures, account lockouts, OAuth consent/code/token/refresh-replay/revocation,
MFA enrollment and verification, passkey enrollment, session revocation/logout, and realm signing-key
rotation) are recorded without secrets or raw credentials. Deploying a write-once external sink for
checkpoints, an audit retention policy, and an independent operations review remain open. HTTP logs
do not replace that review.

## Root keys

`IDENTITY_KEY_BACKEND=env` is the development default: the OIDC and MFA roots come
from their existing environment values. `IDENTITY_KEY_BACKEND=openbao` refuses to
start when either of those values is set. It reads a mode-`0600` token file and a
mode-`0600` wrapped-key file, then asks OpenBao Transit to decrypt the two
ciphertext values. The address must be HTTPS, unless it is loopback HTTP and
`ALLOW_INSECURE_OPENBAO_LOOPBACK=true`. That flag is only for the disposable
exercise. A non-loopback HTTP address, a group-readable token file, and a tampered
ciphertext all fail startup. The decrypted roots are not logged.

This is a software KMS on the local machine. It is not an HSM, and it does not
provide production key custody, rotation policy, or recovery of a lost Transit key.

## Retention

Startup and `POST /v1/ops/retention` delete expired device forms and requests,
pushed-authorization requests, logout forms, DPoP/client-assertion/JAR replay rows,
DCR initial access tokens (`oauth_dcr_initial_tokens`), SAML IdP pending requests
(`saml_idp_pending_requests`), SAML IdP logout replay proofs (`saml_idp_logout_replays`),
passwordless logins, and HTTP rate-limit buckets
(`http_rate_limits`). A row is removed
only when `expires_at` is more than 60 seconds in the past, so a replay proof is
kept through the acceptance window and a short margin after it. The route requires
the operator bearer. It does not delete sessions, tokens, or audit rows.

## Verified disposable exercise

```sh
# Same MIT Kerberos build environment as docs/KERBEROS.md on macOS.
export PATH="/opt/homebrew/opt/pkgconf/bin:/opt/homebrew/opt/krb5/bin:$PATH"
export PKG_CONFIG_PATH="/opt/homebrew/opt/krb5/lib/pkgconfig"
docker compose up -d postgres
cargo build --locked --bins
.venv/bin/python scripts/operations_regression.py
.venv/bin/python scripts/kms_regression.py --tls
```

The script loads development configuration privately, creates two unique disposable
PostgreSQL databases and starts API nodes on loopback 8082/8083. It creates only a
synthetic tenant/user/realm/client, checks a session on both nodes, stops node A,
and verifies that node B still serves and revokes that session. It checks metrics
access and trace correlation, including refusal of an injected request ID.

It writes a mode-0600 PostgreSQL custom-format archive under ignored `target/operations`,
validates the catalog, and proves a truncated archive rejects. `pg_restore --no-owner
--single-transaction` restores into the empty disposable recovery database. An API
on 8084 verifies the restored live session, the prior session's revocation and an
existing OAuth token, then issues and independently verifies a new RS256 ID token
using the restored sealed private signing key. Fixture counts agree. All processes,
databases and the archive are removed even on failure. Evidence contains checks,
logs, archive hash and elapsed measurements, never the archive or private secrets.

This demonstrates shared-database API-node failover and snapshot recovery. It does
not demonstrate PostgreSQL failover, quorum, network partitions, PITR, multi-site
consistency, backup encryption/retention, Kubernetes upgrades or production RTO/RPO.
The measured duration is a tiny local fixture, not a production service objective.

The OpenBao exercise is `scripts/kms_regression.py`. It starts OpenBao 2.7.2 in
disposable TLS development mode on loopback, wraps two random 32-byte roots, and starts the API
without the environment roots. The stored signing seed and TOTP seed decrypt with
the same roots that were wrapped. The API refuses an untrusted certificate. Its decrypt-only credential receives HTTP 403 on rotation. The fixture operator rotates the wrapping key, rewraps both roots, and retires the old version. The API rejects the retired ciphertext. After restart with the rewrapped roots, it accepts the existing TOTP enrollment and issues a verified ID token with the original signing key. The
suite then checks the retention margin. Token files, wrapped keys, the database,
and the container are removed afterwards. Evidence records check names only.

## PostgreSQL point-in-time recovery drill

Run the isolated WAL recovery exercise with Docker.

```sh
docker run --rm -i --network none --user postgres --entrypoint sh   postgres:17-alpine -s < scripts/pitr_regression.sh
```

The exercise creates a physical base backup, archives WAL, and stops the source.
Recovery without the archive fails at the required checkpoint. Recovery with the
archive reaches a named restore point after a synthetic revocation and before a
later deletion. The recovered instance retains the revoked row and accepts writes
after promotion. Evidence is under `evidence/OPER-01/pitr-verification.json`.

The drill uses a single disposable container and manual fencing. Production
database failover, off-site WAL retention, and deployment RTO/RPO remain open.

## PostgreSQL streaming standby drill

```sh
docker run --rm -i --network none --user postgres --entrypoint sh   postgres:17-alpine -s < scripts/pg_failover_regression.sh
```

The drill starts two PostgreSQL processes with separate data directories and
Unix socket ports. The standby rejects a write and the promotion guard rejects
promotion while the primary is running. A synthetic revocation commits with
`synchronous_commit=remote_apply`. After manually stopping the primary, the
drill promotes the standby and verifies that the revocation survives and new
writes succeed. The command and output are in
`evidence/OPER-01/pg-failover.json`. PostgreSQL documents the replay guarantee
in its [synchronous replication guide](https://www.postgresql.org/docs/17/warm-standby.html#SYNCHRONOUS-REPLICATION).

The two processes share a container and host. The deployment still needs
independent fault domains, reliable fencing, routing to the promoted primary,
and recovery tests using the deployment's RTO and RPO targets.

## Two-container local staging exercise

Run `sh scripts/staging_pg_failover.sh` with Docker and a cached
`postgres:17-alpine` image. It creates a private internal network, uses SCRAM
with a disposable credential, and publishes no ports. The same libpq
multi-host writer connection string selects the writable primary before and
after manual promotion. The exercise checks that the standby rejects writer
connections before promotion and that an acknowledged revocation survives it.

Evidence is in `evidence/OPER-01/staging-pg-failover.json`. This exercise uses
fresh client connections on one Docker host. For deployment verification,
identify the staging cluster and writer endpoint, arrange operator access and
an approved failover window, and validate reconnection using the deployed
API connection pool. Record measured RTO/RPO and fencing evidence for that
environment.

## Live API pool reconnect check

The disposable operations regression terminates PostgreSQL client backends in
its own fixture database after stopping the first API node. It then verifies
that the surviving API process serves the same authenticated session on a
replacement connection. The suite also revokes that session and verifies
that subsequent access is denied. See `evidence/OPER-01/pool-reconnect.json`.

This measures recovery from stale connections against the same primary.

To exercise the API pool across promotion, run `sh scripts/staging_pg_failover.sh --api`
from the repository root. This mode also requires the built debug API binary,
the local development `.env`, and the project's Python virtual environment.
It publishes disposable database ports on loopback and starts one API process
behind a stable loopback writer relay. The script stops the primary, promotes
the standby, then switches the relay. It verifies that the same API process
accepts an active session, denies a previously revoked session, and issues and
validates a new session after promotion.

See `evidence/OPER-01/staging-api-failover.json`. The exercise uses one Docker
host and manual fencing and promotion. Deployment validation requires the
actual writer endpoint, independent fault domains, and measured RTO/RPO.

## Production recovery procedure — pending deployment validation

1. Keep user/admin traffic disabled while identifying the incident scope. Preserve
   audit material and determine which key/session state may be compromised.
2. Select a tested, encrypted backup/PITR position. Verify integrity, provenance,
   restore permissions and the approved RPO. Do not restore over a live database.
3. Restore into an isolated target. Restore access to the *matching* key versions in
   the approved KMS/HSM; old ciphertext requires its original wrapping keys. SAML
   signing/decryption keys, SMTP/provider secrets and Kerberos keytabs also require
   a separately tested secure recovery path. Do not store key material beside dumps.
4. Run migrations and health, synthetic login, authorization/PKCE, signed token,
   revocation, tenant-isolation and federation checks. Confirm that the old primary
   is fenced. Reconcile revocations after the snapshot; stale restores may resurrect
   sessions that were revoked later. Decide session invalidation explicitly.
5. Obtain operations/security approval before routing traffic. Watch metrics/audit,
   measure actual RTO/RPO and perform a documented rollback exercise.

The selected production backend, key ownership/rotation/recovery policy, database
topology, fencing, target RTO/RPO, backup destination/retention and reviewer
sign-off are not specified in this repository. Local OpenBao dev mode and the
shared-database API exercise do not close those gates.

## Audit retention still required

Expired device, PAR, logout, DPoP/client-assertion/JAR replay, DCR initial access
token, SAML IdP pending/logout-replay, passwordless, and HTTP rate-limit (`http_rate_limits`)
rows are deleted at startup and by `POST /v1/ops/retention`, and only after 60
seconds past `expires_at`. Sessions,
tokens, audit rows, and the other expiry tables are not part of that job. Audit
retention and privacy requirements still need a coordinated policy.
