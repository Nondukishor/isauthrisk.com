# Contributing to isauthrisk.com

Thank you for your interest in contributing! This project is an open-source, multi-tenant identity and access management (IAM) server built in Rust (Axum + SeaORM 2.0 + PostgreSQL) with Next.js web consoles and developer tools.

All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Prerequisites

- **Rust**: Pinned toolchain in `backend/rust-toolchain.toml` (with `rustfmt` and `clippy`)
- **Node.js**: `>= 22` and **pnpm** `11.x` (`corepack enable`)
- **Docker** (with Compose v2) for PostgreSQL 17 and optional observability services
- **xmlsec1** and **OpenSSL** (for SAML XML signature verification tests)
- **Python 3.11+** (optional, for protocol regression suites in `scripts/`)

### macOS note (Kerberos / `libgssapi`)

On macOS, Cargo may link against Apple's GSS framework, which lacks symbols required by `libgssapi`. Build against Homebrew's MIT Kerberos instead:

```sh
brew install krb5
export LIBGSSAPI_IMPL=mit LIBGSSAPI_PREFIX=/opt/homebrew/opt/krb5
```

## Local Development Setup

1. **Clone and install JS dependencies:**
   ```sh
   pnpm install
   ```

2. **Create a local `.env` from `.env.example`:**
   ```sh
   cp .env.example .env
   ```
   Fill in local-only development secrets (`POSTGRES_PASSWORD`, `ADMIN_API_TOKEN` >= 32 chars, and 32-byte hex `OIDC_KEY_ENCRYPTION_KEY_HEX` and `MFA_ENCRYPTION_KEY_HEX`). Never commit `.env` or real secrets.

3. **Start PostgreSQL:**
   ```sh
   docker compose up -d postgres
   ```

4. **Run the Rust backend:**
   ```sh
   pnpm dev:backend
   # or directly:
   cd backend && cargo run -p identity-api
   ```

5. **Run the Next.js apps (dashboard on `:3000`, landing on `:3001`):**
   ```sh
   pnpm dev
   ```

## Repository Structure

| Path | Description |
| --- | --- |
| `backend/crates/identity-domain` | Core domain models, organization hierarchy, and RBAC logic |
| `backend/crates/identity-entity` | SeaORM 2.0 dense database entities for all 127 PostgreSQL tables |
| `backend/crates/identity-migration` | SeaORM 2.0 embedded schema migrator (`seaql_migrations`) |
| `backend/crates/identity-api` | Axum HTTP server, OAuth 2.0/OIDC, SAML 2.0, MFA, WebAuthn, SCIM, LDAP, Kerberos, Admin & Account APIs |
| `backend/crates/identity-action-runner` | Sandboxed WebAssembly runner for custom code actions |
| `backend/migrations/` | Versioned forward-only PostgreSQL SQL migrations |
| `apps/dashboard` | Next.js management console, account console, and hosted authentication pages |
| `apps/landing` | Public Next.js documentation and product site |
| `packages/ui` | Shared MUI theme, tokens, and components |
| `packages/i18n` | Internationalization bundles (`next-intl`) |
| `packages/cli` | Developer CLI (`isauthrisk`) |
| `packages/mcp` | Model Context Protocol server (`isauthrisk-mcp`) |
| `docs/` | Architecture, protocol, security, and operations documentation |
| `scripts/` | Integration smoke tests and protocol regression harnesses |

## Code Quality & Verification

Before opening a pull request, run the checks that match your changes:

### Backend (Rust)

```sh
cd backend
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Note the workspace lint policy in `backend/Cargo.toml`:
- `unsafe_code = "forbid"`
- `dbg_macro`, `todo`, and `unimplemented` are denied by Clippy.

### Frontend & Packages (TypeScript / Next.js)

```sh
pnpm lint
pnpm typecheck
pnpm build
```

### Database Migrations

- Add new migrations as forward-only, numbered SQL files under `backend/migrations/`.
- Never modify already-merged migrations.
- See [docs/MIGRATION-POLICY.md](docs/MIGRATION-POLICY.md) for rolling-update safety rules.

### Security & Protocol Invariants

Because this is an identity server, pull requests touching authentication, authorization, tokens, federation, or session handling must preserve these invariants:

- **Deny by default**: Never bypass signature, token, `state`, `nonce`, PKCE, `aud`, `iss`, ACS destination, replay, session, or tenant-isolation checks.
- **No auto-linking on email alone**: External IdP accounts must never automatically link to local accounts solely by email address.
- **Test both positive and negative cases**: Every security-sensitive change should include tests proving both valid flows and rejected attack/misconfiguration cases.
- **No secrets in code or tests**: Use disposable local secrets and test keys only.

## Pull Request Process

1. Fork the repository and create a topic branch from `main` (for example `feat/oidc-logout-hint` or `fix/org-cycle-check`).
2. Keep pull requests focused and small enough to review cleanly.
3. Update relevant documentation under `docs/` when adding or changing APIs, configuration, or security behavior.
4. Fill out the pull request template completely, including verification commands run.
5. Ensure all GitHub Actions checks (`verify-rust`, `verify-frontend`) pass.

## Reporting Security Vulnerabilities

Please **do not** open public issues for security vulnerabilities. Follow the private disclosure instructions in [SECURITY.md](SECURITY.md).

## License

By contributing to this project, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
