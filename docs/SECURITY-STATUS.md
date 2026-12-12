# Security and readiness status (2026-11-07)

The detailed threat model, critical-path mitigations and residual risks are in
[`THREAT-MODEL.md`](THREAT-MODEL.md). This page is a short summary.

## Verified locally (runnable evidence under `evidence/`)
- Build gate: fmt, check, Clippy (`-D warnings`) and unit tests pass on pinned Rust 1.99.1.
- Migrations 0001–0034 apply cleanly and upgrade safely; tenant constraints and hierarchy cycles enforced.
- OAuth 2.0 authorization code with S256 PKCE, exact redirects, consent/CSRF, client auth, refresh
  rotation/replay, revocation and introspection (OAUTH-01, TOKENS-01).
- OIDC discovery, RS256 JWKS with kid rollover and bounded overlap, ID token claims, UserInfo (OIDC-01).
- TOTP, passkeys (WebAuthn), browser login, step-up ACR/AMR and session revocation, including a real
  Google Chrome suite with a virtual authenticator (MFA-01).
- Tenant-wide password minimums, account-based failed-login lockout, and session lifetimes are
  configurable through an authorized buyer API, validated server-side, mutation-audited, and
  enforced for credential changes and interactive sessions. Evidence: `evidence/SAAS-01/security-policy-controls.json`.
- Read-only LDAP federation: verified LDAPS, critical paging, atomic incremental/full sync, explicit stable-ID mappings and lifecycle revocation against disposable OpenLDAP (LDAP-01).
- Cross-realm/tenant isolation and admin/user privilege separation at the protocol layer (SEC-01).
- Account and admin web consoles that accept only browser sessions. Admin rights come from organization-scoped `admin:*` permissions with subtree reach, outranking and containment guards. Verified with Playwright E2E in Google Chrome (ADMIN-01).
- Kerberos/SPNEGO sign-in against a disposable MIT KDC: one-leg GSS accept, NTLM downgrade refusal, explicit principal links, replay and clock-skew rejection (KERB-01). See `docs/KERBEROS.md`.
- Client scopes, protocol mappers and role mappings. Consent and scope policy are enforced in the signed ID token and again at UserInfo (CLIENTS-01). See `docs/CLIENT-SCOPES.md`.
- SCIM 2.0 user provisioning on the operator bearer: bound filters, no email auto-link, and session revocation on disable and delete (SCIM-01). See `docs/SCIM.md`.
- SAML 2.0 Identity Provider: HTTP-Redirect (with detached RSA-SHA256 signature validation) and HTTP-POST (with `xmlsec1` enveloped signature validation against pinned SP certificates), browser-bound single-use pending requests, opt-in signed `<saml:AttributeStatement>` claims, opt-in IdP-initiated SSO (`scripts/saml_idp_regression.py`), and SP-initiated Single Logout over HTTP-Redirect and HTTP-POST with mandatory SP signature verification, replay protection, targeted `SessionIndex` revocation, and signed `LogoutResponse` (`scripts/saml_idp_slo_regression.py`). See `docs/SAML-IDP.md`.

- PAR, RFC 9101 signed Request Objects (JAR, standalone and composed with PAR, optional per-client `require_signed_request_object` and realm `require_jar`), deny-by-default Dynamic Client Registration & Management (RFC 7591 / RFC 7592 with hashed IATs/RATs, host allowlists, and `max_clients` quotas), and opt-in device grants; ES256 DPoP with shared replay state and resource/refresh key continuity; opt-in CIBA poll with password+TOTP browser approval; allowlisted same-realm confidential token exchange; and signed exact-session RP logout with explicit consent (EXT-01). See `docs/OAUTH-EXTENSIONS.md`.
- Tamper-evident per-tenant SHA-256 hash chaining on `audit_events` (`0114_audit_integrity.sql`), AES-256-GCM-sealed Ed25519 checkpoint signing keys with rotation, chained signed checkpoints anchored into `security` SIEM event streams, offline-verifiable export, CLI `--verify-audit`, and expanded secret-free protocol audit coverage (login failures, lockouts, OAuth consent/code/token/refresh-replay/revocation, MFA, passkeys, session revocation, and signing-key rotation; verified locally by `scripts/audit_tamper_regression.py`). See `docs/AUDIT-INTEGRITY.md`.

## Not production-ready / unresolved
- The static bootstrap admin token still administers every tenant's provisioning plane (`/v1/*`:
  tenants, realms, clients, providers, policies, organizations). Tenant views no longer use it
  (ADMIN-01), but keep `/v1/*` on a private operator network until tenant self-service provisioning exists.
- Extension profiles are deliberately constrained: CIBA has no external push channel, exchange has no external tokens or impersonation, DPoP supports ES256 without server nonces, and OIDC logout has no front/back-channel fanout. These are not upstream parity or certification claims. The CIBA/exchange restrictions were explicitly approved by the owner.
- Breached-password screening (HIBP range API, opt-in per tenant), password complexity and reuse history are available (GAP-BREACHED-PW). PostgreSQL-backed per-IP and global HTTP rate limiting with trusted-proxy anti-spoofing and IPv6 `/64` bucketing is enabled by default (`docs/RATE-LIMITING.md`, verified locally by `scripts/rate_limit_regression.py`), complementing per-account lockout; network-edge DDoS protection, bot challenges, adaptive anomaly detection, and row-level security remain absent. `audit_events` rows are append-only, per-tenant SHA-256 hash-chained, and verifiable against Ed25519-signed checkpoints (`docs/AUDIT-INTEGRITY.md`), including external SIEM checkpoint anchoring; deploying an independent write-once external sink remains an operational requirement. Local OpenBao Transit unwrap, API-node failover, snapshot restore, and expired-row retention are exercised (OPER-01); production HSM, database HA/PITR, and an independent operations review are not.
- Live Windows AD, and a domain-joined browser presenting a Kerberos ticket, remain unverified. Kerberos evidence is a disposable MIT KDC and a local probe, not a Windows domain. LDAP evidence uses disposable OpenLDAP. External OIDC and SAML evidence uses the Rust reference IdP, not a customer identity provider.
- Verification is from disposable local runs, not an independent third-party audit or official OIDF/SAML conformance certification. See `docs/RELEASE-CHECKLIST.md`.
- Never expose this service publicly in its current form.

## Local verification
1. Install pinned Rust (see `rust-toolchain.toml`), Docker and Python 3.
2. `cp .env.example .env` and fill development-only secrets; never commit `.env`.
3. `docker compose up -d`, then create a venv and `pip install -r scripts/requirements-protocol-tests.txt`.
4. `cargo build --workspace --target-dir target` (the harness runs `target/debug/identity-api`).
5. `python3 scripts/database_regression.py` and
   `python3 scripts/runtime_regression.py --smoke|--oauth|--oidc|--tokens|--mfa|--security|--ldap`.
