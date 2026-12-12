# HTTP Per-IP & Global Rate Limiting

`identity-api` enforces PostgreSQL-backed per-IP and global HTTP rate limits across all stateless API replicas (`rate_limit.rs`, migration `0109_http_rate_limits.sql`). It complements per-account login lockout (`login_security.rs`) and does not replace network-edge DDoS protection.

## Configuration

| Variable | Default | Bounds / Notes |
| --- | --- | --- |
| `RATE_LIMIT_ENABLED` | `true` | `true` or `false`. Invalid values fail startup. |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | `1..=3600`. Fixed window duration in seconds. |
| `RATE_LIMIT_AUTH_IP_MAX` | `120` | `0..=1000000`. Per-IP cap for authentication, MFA, signup, recovery, OAuth token/PAR/device/CIBA/introspect/revoke, OID4VCI, Docker v2, SAML, Kerberos, and broker endpoints. `0` disables this bucket. |
| `RATE_LIMIT_GENERAL_IP_MAX` | `600` | `0..=1000000`. Per-IP cap for all other non-exempt routes (including unmatched 404 probes). `0` disables this bucket. |
| `RATE_LIMIT_GLOBAL_AUTH_MAX` | `2000` | `0..=10000000`. Global auth-tier cap across all clients. `0` disables this bucket. |
| `RATE_LIMIT_GLOBAL_MAX` | `10000` | `0..=10000000`. Global total cap across all non-exempt traffic. `0` disables this bucket. |
| `RATE_LIMIT_BYPASS_CIDRS` | *(empty)* | Comma-separated IPs or CIDR ranges exempt from per-IP caps only. Global caps still apply. |
| `TRUSTED_CLIENT_IP_HEADER` | *(empty)* | Single-IP header overwritten by trusted ingress (e.g. `X-Real-IP`). Multi-hop `X-Forwarded-For` and `Forwarded` are rejected at startup. |

## Security Properties

- **Fail-closed:** Invalid startup configuration aborts startup. Database errors during evaluation return `503 Service Unavailable` instead of silently bypassing limits.
- **Anti-spoofing client IP resolution:** `TRUSTED_CLIENT_IP_HEADER` is accepted only when the TCP peer (`ConnectInfo<SocketAddr>`) is in `PROXY_TRUSTED_ADDRESSES` (or loopback when `PROXY_TRUSTED_ADDRESSES` is unset), appears exactly once, and parses as a single IP address. Otherwise the direct peer IP is used.
- **IPv6 & mapped-IPv4 normalization:** IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) normalize to IPv4 so they share buckets and CIDR rules. Non-loopback IPv6 addresses bucket by `/64` prefix to resist interface-ID rotation within one subnet allocation.
- **Noisy-neighbor isolation:** Per-IP checks execute before global checks so one abusive IP cannot burn global quota for other clients.
- **Privacy:** Bucket keys are 32-byte HMAC-SHA256 digests stored in `http_rate_limits.bucket_hash`. Raw client IPs are never stored in the rate-limit table or emitted to logs.
- **Exempt operational endpoints:** `/health` and `/v1/ops/metrics` bypass rate limiting so probes and Prometheus scrapes remain available under load.

## Response Format & Observability

- Allowed per-IP requests receive `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset`. Global traffic counts are never exposed in headers.
- Throttled requests return `429 Too Many Requests` with `Retry-After`, `X-RateLimit-Remaining: 0`, `X-RateLimit-Reset`, `Cache-Control: no-store`, and `Pragma: no-cache`:
  - `/protocol/openid-connect/*` returns `{"error":"temporarily_unavailable","error_description":"rate limit exceeded"}`.
  - Other routes return `{"error":"rate_limit_exceeded","message":"too many requests"}`.
- Violations increment Prometheus counter `identity_rate_limit_violations_total{endpoint=...}` with bounded labels `ip_auth`, `ip_general`, `global_auth`, and `global_general`.
- Expired `http_rate_limits` rows older than 60 seconds past `expires_at` are purged on startup and by `POST /v1/ops/retention`.

## Verification

- Unit tests: `cargo test -p identity-api rate_limit`
- Live PostgreSQL 17 two-node regression suite: `python3 scripts/rate_limit_regression.py`
