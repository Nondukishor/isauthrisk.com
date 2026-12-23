# Kubernetes Deployment Guide (Helm Chart)

This guide documents deploying `isauthrisk` on Kubernetes using the Helm chart in [`deploy/helm/isauthrisk/`](../deploy/helm/isauthrisk/).

> **Production readiness notice:** This chart encodes hardened container defaults, rolling-update migration safety, and integration hooks for OpenBao and Prometheus Operator. It does **not** by itself provision HA PostgreSQL, an HSM/KMS cluster, off-site WAL/backup retention, or an independent security review. See [`docs/OPERATIONS-RUNBOOK.md`](./OPERATIONS-RUNBOOK.md) for remaining operational gates.

## Architecture and Ports

| Component | Default Service Port | Probe Path | Container UID | Notes |
| --- | --- | --- | --- | --- |
| `api` (`identity-api`) | `8080` | `/health` | `10001` (`identity`) | `identity-api` enforces a loopback `LISTEN_ADDR` (`127.0.0.1:8081`); `/usr/local/bin/docker-entrypoint` forwards `0.0.0.0:8080 -> 127.0.0.1:8081`. |
| `dashboard` (Next.js) | `3000` | `/` | `1000` (`node`) | Connects to `api` over cluster DNS via `IDENTITY_API_ORIGIN`. |
| `landing` (Next.js) | `3001` | `/` | `1000` (`node`) | Optional marketing/docs frontend (`landing.enabled: false` to omit). |

All workloads default to:
- `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true` (with a bounded `emptyDir` mounted at `/tmp`)
- `capabilities.drop: ["ALL"]` and `seccompProfile.type: RuntimeDefault`
- `automountServiceAccountToken: false`
- `ALLOW_INSECURE_BROWSER_COOKIES: "false"`

## Prerequisites

1. Kubernetes `>= 1.26` and Helm `>= 3.12`.
2. External HA PostgreSQL 17 (e.g., CloudNativePG or managed Postgres) reachable over TLS (`sslmode=require` or `verify-full`).
3. An Ingress controller (such as `ingress-nginx`) with TLS termination (e.g., cert-manager).
4. Optional: Prometheus Operator CRDs (`monitoring.coreos.com/v1`) if enabling `serviceMonitor.enabled=true`.
5. Optional (recommended for production): OpenBao with Transit secrets engine for root key unwrapping.

## Installing with an External Secret

Do not commit plaintext secrets into `values.yaml` or Helm release history. Create or sync a Kubernetes `Secret` via External Secrets Operator, Sealed Secrets, or your secrets manager first:

```sh
kubectl create namespace isauthrisk

kubectl -n isauthrisk create secret generic isauthrisk-prod-secrets \
  --from-literal=DATABASE_URL='postgres://identity:REPLACE_ME@pg-rw.db.svc:5432/identity_app?sslmode=require' \
  --from-literal=ADMIN_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=OIDC_KEY_ENCRYPTION_KEY_HEX="$(openssl rand -hex 32)" \
  --from-literal=MFA_ENCRYPTION_KEY_HEX="$(openssl rand -hex 32)"
```

> If using OpenBao (`config.identityKeyBackend=openbao`), **omit** `OIDC_KEY_ENCRYPTION_KEY_HEX` and `MFA_ENCRYPTION_KEY_HEX` from the Secret — `identity-api` intentionally refuses to start when both OpenBao and env root keys are present.

Install the chart referencing `secrets.existingSecret`:

```sh
helm upgrade --install isauthrisk deploy/helm/isauthrisk \
  --namespace isauthrisk \
  --set secrets.create=false \
  --set secrets.existingSecret=isauthrisk-prod-secrets \
  --set config.oidcIssuerBase=https://auth.example.com \
  --set config.browserOrigin=https://app.example.com \
  --set config.webauthnOrigin=https://app.example.com \
  --set config.webauthnRpId=example.com \
  --set ingress.enabled=true \
  --set ingress.apiHost=auth.example.com \
  --set ingress.dashboardHost=app.example.com \
  --set ingress.landingHost=www.example.com
```

### Reverse-Proxy Header Trust

Consistent with [`deploy/nginx-2node.conf`](../deploy/nginx-2node.conf) and [`docs/HOSTNAME.md`](./HOSTNAME.md), only set `config.proxyHeaders`, `config.proxyTrustedAddresses`, and `config.trustedClientIpHeader` when your Ingress controller overwrites forwarded headers from untrusted clients. Restrict `proxyTrustedAddresses` to the Ingress controller pod/service CIDR (or loopback when using `docker-entrypoint` behind a trusted ingress).

## Zero-Downtime Upgrades and Pre-Upgrade Hook

The chart includes `templates/pre-upgrade-hook.yaml`, a Helm `pre-upgrade` Job that runs:

```sh
/usr/local/bin/identity-api --check-rolling-update
```

Before Helm replaces any API pod:
- The hook connects to `DATABASE_URL` (mounting only `DATABASE_URL`, not `ADMIN_API_TOKEN` or root keys).
- It inspects `_sqlx_migrations` against the new image's embedded migrations to detect failed migrations, incompatible downgrades, or destructive DDL lacking `-- rolling-safe`.
- Exit code `0` allows the upgrade to proceed with `RollingUpdate` (`maxSurge: 1`, `maxUnavailable: 0`), protected by the `PodDisruptionBudget` (`minAvailable: 1`) and `HorizontalPodAutoscaler` (`minReplicas: 2`).
- Exit code `2` fails the hook (`backoffLimit: 0`) and aborts the Helm upgrade before traffic-serving pods are touched.

## OpenBao Transit Secret Injection

In production, prefer `config.identityKeyBackend: "openbao"` over static Kubernetes Secrets for the OIDC and MFA root keys (`docs/OPERATIONS-RUNBOOK.md`).

Requirements enforced by `identity-api`:
- `OPENBAO_ADDR` must use `https://` (loopback HTTP is rejected unless `ALLOW_INSECURE_OPENBAO_LOOPBACK=true`, which must never be enabled in Kubernetes).
- `OPENBAO_TOKEN_FILE` and `OPENBAO_WRAPPED_KEYS_FILE` must be mode `0600`, readable only by UID `10001`.
- Neither `OIDC_KEY_ENCRYPTION_KEY_HEX` nor `MFA_ENCRYPTION_KEY_HEX` may be present in the container environment.

### Option A: OpenBao / Vault Agent Injector

Mount the decrypt-only OpenBao token and wrapped-keys JSON into a memory-backed volume via pod annotations:

```yaml
config:
  identityKeyBackend: "openbao"
  openbao:
    addr: "https://openbao.security.svc.cluster.local:8200"
    transitKey: "identity-roots"
    tokenFile: "/vault/secrets/token"
    wrappedKeysFile: "/vault/secrets/wrapped-keys.json"
    caFile: "/var/run/secrets/openbao-ca/ca.crt"

api:
  podAnnotations:
    vault.hashicorp.com/agent-inject: "true"
    vault.hashicorp.com/role: "identity-api-decrypt"
    vault.hashicorp.com/agent-inject-token: "true"
    vault.hashicorp.com/agent-inject-file-token: "token"
    vault.hashicorp.com/agent-inject-secret-wrapped-keys.json: "secret/data/isauthrisk/wrapped-keys"
    vault.hashicorp.com/agent-inject-file-wrapped-keys.json: "wrapped-keys.json"
  extraVolumes:
    - name: openbao-ca
      configMap:
        name: openbao-ca-bundle
  extraVolumeMounts:
    - name: openbao-ca
      mountPath: /var/run/secrets/openbao-ca
      readOnly: true
```

### Option B: Kubernetes Secrets Store CSI Driver

Attach a `SecretProviderClass` volume under `api.extraVolumes` / `api.extraVolumeMounts` with `defaultMode: 0600` (or `fsGroup: 10001` with owner-only permissions) and point `config.openbao.tokenFile` and `config.openbao.wrappedKeysFile` to the mounted paths.

Grant the OpenBao policy **only** `transit/decrypt/<transitKey>` (deny `rotate` and `encrypt` for the runtime API identity).

## External WORM Audit Checkpoint Sink

`identity-api` maintains a per-tenant SHA-256 hash chain over `audit_events` and signs checkpoints with Ed25519 keys (`docs/AUDIT-INTEGRITY.md`). Because a compromised database administrator could still truncate or rewrite an unpinned chain if checkpoints live only inside PostgreSQL, production deployments should pin checkpoints to an external Write-Once-Read-Many (WORM) sink:

1. **Schedule checkpoint issuance and export:** Run a dedicated Kubernetes `CronJob` (separate namespace/ServiceAccount with a scoped operator or tenant-auditor token) every 5–15 minutes that:
   - Calls `POST /v1/ops/audit/checkpoints` (or `/realms/{realm}/buyer-api/audit/checkpoints` per tenant) over cluster-internal TLS.
   - Fetches the signed checkpoint bundle and uploads it to immutable storage (e.g., AWS S3 with Object Lock in Compliance mode, GCS Bucket Lock, Azure Immutable Blob Storage, or an append-only SIEM index).
2. **Independent verification:** Periodically run `identity-api --verify-audit` (or the offline verifier against exported bundles and the externally pinned checkpoint hash) and alert if verification fails or checkpoint lag exceeds your SLO.
3. **Retention alignment:** `POST /v1/ops/retention` purges only expired ephemeral protocol rows (replay proofs, PAR, device codes, rate-limit buckets); `audit_events` and `audit_checkpoints` are append-only and must follow your organization's compliance retention policy.

## Observability and Metrics

- **Prometheus `ServiceMonitor`:** Enable `serviceMonitor.enabled=true` to scrape `GET /v1/ops/metrics` using `Bearer` authentication from `ADMIN_API_TOKEN` in `isauthrisk.secretName`. In production, scrape only over a private network with TLS (mTLS service mesh or TLS-terminating sidecar) and configure `serviceMonitor.scheme: https` and `serviceMonitor.tlsConfig`.
- **OpenTelemetry:** Set `config.otelExporterOtlpEndpoint` (e.g., `http://otel-collector.monitoring.svc:4318`) and adjust `config.otelSamplingRatio`.
- **Structured JSON request logs:** Every request emits an `http.request` JSON event with a server-generated `X-Request-ID` UUID; ship stdout logs via Fluent Bit / Vector / OpenTelemetry Collector to Loki or your SIEM.

## Validation

When `helm` is available, lint and render the chart with:

```sh
helm lint deploy/helm/isauthrisk \
  --set secrets.databaseUrl='postgres://identity:test@pg:5432/identity_app' \
  --set secrets.adminApiToken='0123456789abcdef0123456789abcdef' \
  --set secrets.oidcKeyEncryptionKeyHex='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' \
  --set secrets.mfaEncryptionKeyHex='fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210'

helm template isauthrisk deploy/helm/isauthrisk \
  --set secrets.create=false \
  --set secrets.existingSecret=example-secret
```
