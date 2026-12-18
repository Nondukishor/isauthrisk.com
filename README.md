# isauthrisk.com

An open-source, multi-tenant identity and access management (IAM) server written in Rust, with unlimited-depth organization hierarchies, Next.js admin & account consoles, and developer tooling (CLI & MCP server).

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **Security notice:** Before deploying publicly, review [docs/SECURITY-STATUS.md](docs/SECURITY-STATUS.md) and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md). This server has not yet undergone an independent third-party security audit or formal OIDF/SAML conformance certification.

---

## Features

- **Core Identity & Multi-Tenancy**
  - Strict tenant, workspace, environment (realm), and unlimited-depth organization hierarchies (PostgreSQL adjacency list + closure table with cycle prevention).
  - Local and subtree organization RBAC with composite roles, groups, and containment/outranking guards.
  - Argon2id password hashing, configurable password policies, breached-password screening (HIBP), and account lockout.
- **OAuth 2.0 & OpenID Connect**
  - Authorization Code + PKCE (`S256`), exact redirect URI matching, refresh token rotation & replay detection, token revocation, and RFC 7662 introspection.
  - RS256 JWKS key rotation with bounded overlap, OIDC discovery, UserInfo, and Back-Channel Logout 1.0.
  - Extensions: PAR, DPoP (ES256), Device Authorization Grant, CIBA (poll), Token Exchange, Dynamic Scopes, Client Policies & Client Types, `private_key_jwt`, `federated_jwt`, SPIFFE JWT-SVID, Kubernetes ServiceAccount auth, and OpenID4VCI (`vc+sd-jwt`).
- **Authentication & MFA**
  - WebAuthn / Passkeys (including Conditional UI), TOTP MFA, single-use recovery codes, passwordless email sign-in, step-up authentication (`acr_values` / `max_age`), and required actions.
- **Enterprise Federation & Provisioning**
  - SAML 2.0 Service Provider & Identity Provider (signed AuthnRequests, encrypted assertions, Single Logout, certificate rollover).
  - External OIDC identity brokering (including transient brokered sessions) and social connections.
  - Read-only LDAPS federation, Kerberos/SPNEGO sign-in, and SCIM 2.0 user provisioning.
- **Extensibility & Operations**
  - Sandboxed WebAssembly code actions (`identity-action-runner`), webhooks/hooks, event streams, and declarative lifecycle workflows.
  - Self-service Account Console & REST API, Realm Admin Console & REST API, installable login themes with WYSIWYG Quick Theme editor, and customizable email templates.
  - Full local observability stack: OpenTelemetry tracing, Prometheus metrics, Grafana Loki, Tempo, and pre-provisioned Grafana dashboards.

## Repository Layout

This is a `pnpm` + Turborepo monorepo with a Rust Cargo workspace under `backend/`:

| Path | Description |
| --- | --- |
| `backend/` | Rust workspace (`identity-api`, `identity-domain`, `identity-entity`, `identity-migration`, `identity-action-runner`) and PostgreSQL `migrations/` |
| `apps/dashboard` | Next.js management console, account console, and hosted authentication pages (port `3000`) |
| `apps/landing` | Public Next.js product & documentation site (port `3001`) |
| `packages/ui` | Shared Material UI theme, design tokens, and components |
| `packages/i18n` | Shared `next-intl` localization messages |
| `packages/cli` | Developer CLI (`pnpm isauthrisk`) |
| `packages/mcp` | Model Context Protocol server (`pnpm isauthrisk:mcp`) |
| `docs/` | Architecture, protocol, security, and operations documentation ([index](docs/README.md)) |
| `scripts/` & `e2e/` | Regression suites, smoke tests, and Playwright E2E tests |

## Quick Start (Docker Compose)

1. **Copy the environment template** and set local-only development secrets:
   ```sh
   cp .env.example .env
   ```
   Configure `POSTGRES_PASSWORD`, `ADMIN_API_TOKEN` (at least 32 characters), `OIDC_ISSUER_BASE` (canonical HTTPS URL), and 32-byte hexadecimal values for `OIDC_KEY_ENCRYPTION_KEY_HEX` and `MFA_ENCRYPTION_KEY_HEX`. Never commit `.env`.

2. **Start the local stack** (PostgreSQL 17, Rust API, Dashboard, Landing, and Observability):
   ```sh
   ./scripts/run-identity-docker.sh
   ```

3. **Open the local services:**
   - **Dashboard & hosted sign-in:** `http://localhost:3000`
   - **Landing & docs site:** `http://localhost:3001`
   - **API health check:** `curl --fail http://127.0.0.1:8080/health`
   - **Grafana dashboards:** `http://localhost:3002` (user: `admin`)

4. **Stop the services** (preserving database and observability volumes):
   ```sh
   docker compose down
   ```

## Local Development (Without Docker for App Processes)

```sh
# 1. Install Node.js dependencies (Node >= 22, pnpm 11)
pnpm install

# 2. Start PostgreSQL
docker compose up -d postgres

# 3. Run the Rust API (loads .env)
pnpm dev:backend

# 4. Run Dashboard (:3000) and Landing (:3001)
pnpm dev
```

### Verification Commands

```sh
# Rust backend (from backend/)
cd backend
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings

# Frontend & packages (from repo root)
pnpm lint
pnpm typecheck
pnpm build
```

> **macOS note:** Cargo can pick Apple's GSS framework, which lacks symbols required by `libgssapi`. Build against Homebrew's MIT Kerberos instead:
> ```sh
> brew install krb5
> export LIBGSSAPI_IMPL=mit LIBGSSAPI_PREFIX=/opt/homebrew/opt/krb5
> cd backend && cargo build --workspace --locked
> ```

## Developer Tools (CLI & MCP)

```sh
pnpm isauthrisk --help     # Developer CLI (login, projects, apps, settings, init)
pnpm isauthrisk:mcp        # Stdio MCP server for AI coding agents
```

See [docs/DEVELOPER-TOOLS.md](docs/DEVELOPER-TOOLS.md) for full CLI and MCP usage.

## Documentation

Browse the full documentation index in **[docs/README.md](docs/README.md)**, including:

- [Architecture](docs/ARCHITECTURE.md) & [Architecture Decisions](docs/ARCHITECTURE-DECISIONS.md)
- [OAuth 2.0 Extensions](docs/OAUTH-EXTENSIONS.md), [Authentication Flows](docs/AUTHENTICATION-FLOWS.md), & [SAML](docs/SAML-IDP.md)
- [Admin API](docs/ADMIN-API.md), [Account API](docs/ACCOUNT-API.md), & [SCIM 2.0](docs/SCIM.md)
- [Observability](docs/OBSERVABILITY.md) & [Operations Runbook](docs/OPERATIONS-RUNBOOK.md)
- [Security Status](docs/SECURITY-STATUS.md) & [Threat Model](docs/THREAT-MODEL.md)

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

## Security

To report a security vulnerability, please follow the private disclosure process in [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
