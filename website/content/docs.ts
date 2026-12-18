export type DocBlock =
  | { kind: "h"; text: string }
  | { kind: "p"; text: string }
  | { kind: "list"; items: string[] }
  | { kind: "code"; language: string; title?: string; code: string }
  | { kind: "note"; tone?: "info" | "warn"; text: string }
  | { kind: "table"; headers: string[]; rows: string[][] };

export type DocGuide = {
  slug: string;
  track: string;
  title: string;
  summary: string;
  readTime: string;
  sourceDoc: string;
  blocks: DocBlock[];
};

const REPO = "https://github.com/Nondukishor/isauthrisk.com";

export const DOC_TRACKS = [
  "Get started",
  "Protocols & Auth",
  "Federation & Consoles",
  "Extensibility & Operations",
] as const;

export const DOC_GUIDES: DocGuide[] = [
  {
    slug: "quickstart",
    track: "Get started",
    title: "Quickstart and local stack",
    summary:
      "Boot PostgreSQL 17, the Rust identity API, Next.js consoles, and Grafana locally, then complete your first OIDC PKCE sign-in.",
    readTime: "4 min",
    sourceDoc: `${REPO}/blob/main/README.md`,
    blocks: [
      { kind: "h", text: "1. Clone v1.0.0 and configure local secrets" },
      {
        kind: "p",
        text: "Copy the environment template and populate disposable local secrets. Never commit .env or reuse development keys in staging or production.",
      },
      {
        kind: "code",
        language: "bash",
        title: "Clone and initialize .env",
        code: `git clone https://github.com/Nondukishor/isauthrisk.com.git
cd isauthrisk.com
git checkout v1.0.0
cp .env.example .env`,
      },
      {
        kind: "p",
        text: "Set POSTGRES_PASSWORD, ADMIN_API_TOKEN (at least 32 characters), OIDC_ISSUER_BASE, and 32-byte hex values for OIDC_KEY_ENCRYPTION_KEY_HEX and MFA_ENCRYPTION_KEY_HEX.",
      },
      { kind: "h", text: "2. Start the full stack with Docker Compose" },
      {
        kind: "code",
        language: "bash",
        title: "Start API, PostgreSQL 17, consoles, and observability",
        code: `./scripts/run-identity-docker.sh

# Verify API health and automatic SeaORM 2.0 migrations
curl --fail http://127.0.0.1:8080/health`,
      },
      {
        kind: "table",
        headers: ["Service", "Local URL", "Purpose"],
        rows: [
          ["Rust Identity API", "http://127.0.0.1:8080", "OIDC, SAML 2.0, SCIM, Admin & Account APIs"],
          ["Dashboard & Hosted Login", "http://localhost:3000", "Realm admin console, account console, login UI"],
          ["Landing & Local Docs", "http://localhost:3001", "Public marketing app and local docs"],
          ["Grafana Observability", "http://localhost:3002", "Pre-provisioned Prometheus, Loki, Tempo dashboards"],
        ],
      },
      { kind: "h", text: "3. Run without Docker for app processes" },
      {
        kind: "code",
        language: "bash",
        title: "Local Rust and Next.js development",
        code: `pnpm install
docker compose up -d postgres
pnpm dev:backend
pnpm dev`,
      },
      {
        kind: "note",
        tone: "info",
        text: "On macOS, install Homebrew MIT Kerberos (brew install krb5) and export LIBGSSAPI_IMPL=mit LIBGSSAPI_PREFIX=/opt/homebrew/opt/krb5 so libgssapi links cleanly.",
      },
      { kind: "h", text: "4. Complete your first Authorization Code + PKCE S256 flow" },
      {
        kind: "code",
        language: "bash",
        title: "Discover OIDC metadata and exchange an authorization code",
        code: `curl http://127.0.0.1:8080/realms/{realm_id}/.well-known/openid-configuration

curl -X POST http://127.0.0.1:8080/realms/{realm_id}/protocol/openid-connect/token \\
  -d grant_type=authorization_code \\
  -d code={authorization_code} \\
  -d redirect_uri={exact_redirect_uri} \\
  -d client_id={client_id} \\
  -d code_verifier={pkce_s256_verifier}`,
      },
      {
        kind: "note",
        tone: "warn",
        text: "Verify ID token signatures against the realm JWKS plus iss, aud, exp, and nonce before trusting claims.",
      },
    ],
  },
  {
    slug: "concepts",
    track: "Get started",
    title: "Core concepts and N-level organizations",
    summary:
      "Understand tenants, workspaces, isolated environment realms, unlimited-depth organization trees, and scoped RBAC.",
    readTime: "5 min",
    sourceDoc: `${REPO}/blob/main/docs/ARCHITECTURE.md`,
    blocks: [
      { kind: "h", text: "Multi-tenant isolation hierarchy" },
      {
        kind: "list",
        items: [
          "Tenant: the top-level security boundary owning users, organization trees, roles, memberships, and chained audit events.",
          "Workspace: a logical project grouping isolated environments under one tenant.",
          "Environment (Realm): Development, Stage, UAT, or Production. Each realm has its own OIDC issuer URL, signing keys, clients, and auth policies.",
          "Organization: a node in an unlimited-depth tree stored via PostgreSQL adjacency list plus closure table with cycle prevention triggers.",
          "Application: an OAuth 2.0 / OIDC or SAML 2.0 client bound to exactly one realm.",
        ],
      },
      { kind: "h", text: "Unlimited-depth organization RBAC" },
      {
        kind: "p",
        text: "Role assignments target either a single organization node (local scope) or that node and every descendant below it (subtree scope). Composite roles expand transitively while rejecting cycles.",
      },
      {
        kind: "list",
        items: [
          "Containment and outranking guards prevent a delegated admin from granting privileges wider than their own reach.",
          "Nested groups inherit organization-scoped roles across arbitrary hierarchy depth.",
          "Every permission check is evaluated inside PostgreSQL and audited with actor, tenant, and target resource identifiers.",
        ],
      },
      { kind: "h", text: "SeaORM 2.0 data layer" },
      {
        kind: "p",
        text: "Version 1.0.0 standardizes database access on SeaORM 2.0 across five Rust crates: identity-api, identity-domain, identity-entity (127 dense #[sea_orm::model] entities), identity-migration (114 forward-only SQL migrations), and identity-action-runner.",
      },
    ],
  },
  {
    slug: "oidc-oauth",
    track: "Protocols & Auth",
    title: "OAuth 2.0 and OpenID Connect extensions",
    summary:
      "Standard OIDC discovery and token endpoints alongside PAR, DPoP, JAR, Dynamic Client Registration, Device Grant, CIBA, Token Exchange, SPIFFE, and OpenID4VCI.",
    readTime: "6 min",
    sourceDoc: `${REPO}/blob/main/docs/OAUTH-EXTENSIONS.md`,
    blocks: [
      { kind: "h", text: "Realm-scoped OpenID Connect endpoints" },
      {
        kind: "table",
        headers: ["Endpoint", "Path"],
        rows: [
          ["Discovery", "/realms/{realm_id}/.well-known/openid-configuration"],
          ["Authorize", "/realms/{realm_id}/protocol/openid-connect/auth"],
          ["Token", "/realms/{realm_id}/protocol/openid-connect/token"],
          ["JWKS", "/realms/{realm_id}/protocol/openid-connect/certs"],
          ["UserInfo", "/realms/{realm_id}/protocol/openid-connect/userinfo"],
          ["Introspection", "/realms/{realm_id}/protocol/openid-connect/token/introspect"],
          ["Revocation", "/realms/{realm_id}/protocol/openid-connect/revoke"],
          ["RP Logout", "/realms/{realm_id}/protocol/openid-connect/logout"],
        ],
      },
      { kind: "h", text: "Deny-by-default protocol controls" },
      {
        kind: "list",
        items: [
          "PKCE S256 is mandatory for authorization code exchanges; exact redirect URI matching rejects wildcards and open redirects.",
          "Refresh tokens rotate on every use; replaying a previously rotated token revokes the full token family.",
          "RS256 signing keys rotate with bounded JWKS overlap and AES-256-GCM encryption at rest.",
          "Client scopes, protocol mappers, and consent grants are enforced in both signed ID tokens and UserInfo responses.",
        ],
      },
      { kind: "h", text: "Supported OAuth 2.0 and workload extensions" },
      {
        kind: "list",
        items: [
          "PAR (RFC 9126) and JAR Signed Request Objects (RFC 9101), standalone or composed with per-client enforcement.",
          "DPoP (RFC 9449) with ES256 sender-constrained tokens and shared PostgreSQL replay detection.",
          "Dynamic Client Registration & Management (RFC 7591 / RFC 7592) with hashed registration tokens, host allowlists, and client quotas.",
          "Device Authorization Grant (RFC 8628), opt-in CIBA poll mode, and allowlisted same-realm Token Exchange (RFC 8693).",
          "Workload identity: private_key_jwt, federated_jwt, SPIFFE JWT-SVID, Kubernetes ServiceAccount auth, Docker Registry tokens, and OpenID4VCI (vc+sd-jwt).",
        ],
      },
      {
        kind: "code",
        language: "bash",
        title: "Pushed Authorization Request (PAR) example",
        code: `curl -X POST http://127.0.0.1:8080/realms/{realm_id}/protocol/openid-connect/ext/par/request \\
  -d client_id={client_id} \\
  -d response_type=code \\
  -d redirect_uri={exact_redirect_uri} \\
  -d scope="openid profile email" \\
  -d code_challenge={s256_challenge} \\
  -d code_challenge_method=S256`,
      },
    ],
  },
  {
    slug: "authentication-mfa",
    track: "Protocols & Auth",
    title: "Authentication flows, passkeys, and MFA",
    summary:
      "Configure WebAuthn passkeys with Conditional UI, TOTP authenticators, single-use recovery codes, passwordless email sign-in, step-up ACR, and password policy.",
    readTime: "5 min",
    sourceDoc: `${REPO}/blob/main/docs/AUTHENTICATION-FLOWS.md`,
    blocks: [
      { kind: "h", text: "Primary and second-factor methods" },
      {
        kind: "list",
        items: [
          "Argon2id password hashing with per-tenant minimum length (12 to 128 bytes), complexity rules, reuse history, and opt-in HIBP breached-password screening.",
          "WebAuthn / Passkeys for passwordless sign-in, Conditional UI autofill, or phishing-resistant second factor.",
          "TOTP authenticator apps (RFC 6238) paired with single-use hashed recovery codes.",
          "Passwordless one-time email codes bound to the browser session and throttled per recipient.",
        ],
      },
      { kind: "h", text: "Step-up authentication and required actions" },
      {
        kind: "p",
        text: "Applications request higher assurance via acr_values or max_age. Completing MFA upgrades the session ACR to urn:identity:loa:2 and updates the AMR claim without minting an unverified shortcut.",
      },
      {
        kind: "list",
        items: [
          "Policy-driven authentication flows enforce email verification, password updates, or MFA enrollment before issuing tokens.",
          "First-broker login forces explicit credential proof or opt-in account creation for unlinked external identities; accounts are never auto-linked on email alone.",
          "Per-account failed-login lockout and configurable session idle/absolute lifetimes protect interactive sessions.",
        ],
      },
    ],
  },
  {
    slug: "federation-scim",
    track: "Federation & Consoles",
    title: "SAML 2.0, OIDC brokering, LDAP, Kerberos, and SCIM 2.0",
    summary:
      "Bridge enterprise identity providers with xmlsec1-verified SAML 2.0 SP/IdP, read-only LDAPS sync, MIT Kerberos SPNEGO, social OAuth2, and SCIM 2.0.",
    readTime: "6 min",
    sourceDoc: `${REPO}/blob/main/docs/SAML-IDP.md`,
    blocks: [
      { kind: "h", text: "SAML 2.0 Service Provider and Identity Provider" },
      {
        kind: "list",
        items: [
          "SP endpoints: /realms/{realm_id}/broker/{alias}/saml/metadata, /acs (HTTP-POST), and /slo.",
          "IdP endpoints support HTTP-Redirect detached RSA-SHA256 signatures, HTTP-POST enveloped signatures verified with xmlsec1, encrypted assertions, certificate rollover, and SP-initiated Single Logout.",
          "XML signature wrapping, assertion replay, and unsigned assertions are rejected by default.",
        ],
      },
      { kind: "h", text: "External OIDC, social connections, LDAPS, and Kerberos" },
      {
        kind: "list",
        items: [
          "External OIDC brokering validates discovery against SSRF-guarded HTTPS clients and supports transient brokered sessions.",
          "Social presets pin provider endpoints in code and extract stable subject identifiers rather than mutable email claims.",
          "Read-only LDAPS synchronization runs paged atomic incremental or full syncs with explicit stable-ID links and lifecycle revocation.",
          "Kerberos/SPNEGO validates one-leg GSS HTTP Negotiate tokens, refuses NTLM downgrade attempts, and checks replay and clock skew.",
        ],
      },
      { kind: "h", text: "SCIM 2.0 user provisioning" },
      {
        kind: "code",
        language: "bash",
        title: "Query SCIM 2.0 users in a realm",
        code: `curl http://127.0.0.1:8080/realms/{realm_id}/scim/v2/Users \\
  -H "Authorization: Bearer {scim_provisioning_token}"`,
      },
      {
        kind: "p",
        text: "Disabling or deleting a user through SCIM immediately revokes active browser sessions and refresh tokens.",
      },
    ],
  },
  {
    slug: "apis-consoles",
    track: "Federation & Consoles",
    title: "Admin API, Account API, consoles, and themes",
    summary:
      "Manage realms via Keycloak-inspired REST routes, expose self-service account controls, audit admin impersonation, and customize hosted login themes.",
    readTime: "5 min",
    sourceDoc: `${REPO}/blob/main/docs/ADMIN-API.md`,
    blocks: [
      { kind: "h", text: "Realm-scoped Admin and Account REST APIs" },
      {
        kind: "table",
        headers: ["Surface", "Base Path", "Auth Model"],
        rows: [
          ["Admin REST API", "/admin/realms/{realm_id}/...", "Org-scoped admin:* permissions (OAuth bearer or CSRF-checked browser session)"],
          ["Account REST API", "/realms/{realm_id}/account/...", "End-user self-service sessions, passkeys, TOTP, profile metadata"],
          ["Hosted Consoles", "http://localhost:3000", "Next.js App Router admin console, account console, hosted login"],
        ],
      },
      { kind: "h", text: "Fine-grained admin policies and impersonation" },
      {
        kind: "list",
        items: [
          "Admin endpoints enforce strict tenant and realm isolation with zero global-admin shortcut for tenant users.",
          "Read-only administrator impersonation records explicit audit events, marks the session as impersonated, and blocks privileged delegation actions.",
          "Custom profile attributes split self-editable user_metadata from admin-only app_metadata with strict schema size bounds.",
        ],
      },
      { kind: "h", text: "Installable login themes and email templates" },
      {
        kind: "p",
        text: "Upload validated declarative login theme packages or configure per-realm, per-application, and per-organization branding (logo, favicon, palette, custom CSS) alongside per-tenant SMTP and escaped HTML email templates.",
      },
    ],
  },
  {
    slug: "extensibility-actions",
    track: "Extensibility & Operations",
    title: "WebAssembly actions, hooks, event streams, and workflows",
    summary:
      "Run sandboxed WASM code actions, deliver HMAC-signed webhooks and SIEM audit streams, and automate user lifecycle rules declaratively.",
    readTime: "5 min",
    sourceDoc: `${REPO}/blob/main/docs/ACTIONS.md`,
    blocks: [
      { kind: "h", text: "Sandboxed WebAssembly code actions" },
      {
        kind: "p",
        text: "The dedicated identity-action-runner crate executes reviewed WebAssembly modules inside Wasmtime with strict fuel limits, capped linear memory, zero host imports, and bounded JSON outputs.",
      },
      { kind: "h", text: "Hooks, event streams, and lifecycle workflows" },
      {
        kind: "list",
        items: [
          "Hooks & Event Streams: outbound HTTPS endpoints validated against private/loopback SSRF at save and send time, signed with HMAC-SHA256, with secret/token redaction.",
          "Declarative Workflows: trigger on user.inactive, user.unverified, or user.created with bounded ordered steps (require_action, revoke_sessions, disable_user, notify_webhook).",
          "Workspace-operator accounts and foreign-realm users are excluded from automated workflow mutations.",
        ],
      },
    ],
  },
  {
    slug: "cli-mcp-plugin",
    track: "Extensibility & Operations",
    title: "Developer CLI, 21-tool MCP server, and AI plugin",
    summary:
      "Manage workspaces, register OAuth clients, scaffold OIDC PKCE apps, and connect AI coding agents over JSON-RPC 2.0 stdio.",
    readTime: "5 min",
    sourceDoc: `${REPO}/blob/main/docs/DEVELOPER-TOOLS.md`,
    blocks: [
      { kind: "h", text: "Zero-dependency developer CLI" },
      {
        kind: "code",
        language: "bash",
        title: "Sign in, create a project, and scaffold OIDC PKCE S256",
        code: `pnpm isauthrisk login --url http://127.0.0.1:8080 --email you@company.com
pnpm isauthrisk projects create --name "Billing Portal"
pnpm isauthrisk apps create \\
  --name "Billing Web App" \\
  --type spa \\
  --redirect-uri http://localhost:3000/api/auth/callback

pnpm isauthrisk init \\
  --framework nextjs \\
  --realm <realm-id> \\
  --client-id <client-id> \\
  --redirect-uri http://localhost:3000/api/auth/callback \\
  --write`,
      },
      { kind: "h", text: "Model Context Protocol (MCP) stdio server" },
      {
        kind: "p",
        text: "The @isauthrisk/mcp package exposes 21 tools, documentation resources, and guided prompts for Antigravity, Claude Code, Cursor, and Windsurf with zero third-party runtime dependencies.",
      },
      {
        kind: "code",
        language: "json",
        title: "mcp_config.json",
        code: `{
  "mcpServers": {
    "isauthrisk-identity": {
      "command": "node",
      "args": ["/absolute/path/to/isauthrisk.com/packages/mcp/bin/isauthrisk-mcp.mjs"],
      "env": {
        "ISAUTHRISK_URL": "http://127.0.0.1:8080",
        "ISAUTHRISK_ORIGIN": "http://localhost:3000"
      }
    }
  }
}`,
      },
      {
        kind: "p",
        text: "The repository also ships a complete agent plugin bundle under plugins/isauthrisk packaging the MCP server, integration skill, specialist agent, and PKCE/redirect-URI guardrails.",
      },
    ],
  },
  {
    slug: "security-operations",
    track: "Extensibility & Operations",
    title: "Security status, audit integrity, and operations",
    summary:
      "Review v1.0.0 verification coverage, tamper-evident SHA-256 audit hash chaining, Ed25519 checkpoints, PostgreSQL rate limiting, rolling updates, and known pre-audit limits.",
    readTime: "6 min",
    sourceDoc: `${REPO}/blob/main/docs/SECURITY-STATUS.md`,
    blocks: [
      { kind: "h", text: "Verified local security controls in v1.0.0" },
      {
        kind: "list",
        items: [
          "199 Rust unit tests and cargo clippy --workspace --all-targets -- -D warnings passing with unsafe_code forbidden.",
          "114 forward-only PostgreSQL 17 SQL migrations managed by SeaORM 2.0 (seaql_migrations) with automatic legacy _sqlx_migrations adoption.",
          "Tamper-evident per-tenant SHA-256 audit hash chaining, AES-256-GCM-sealed Ed25519 checkpoint signing keys, and offline CLI verification (--verify-audit).",
          "PostgreSQL-backed per-IP and global HTTP rate limiting with trusted-proxy anti-spoofing and IPv6 /64 bucketing.",
          "Rolling-update compatibility gate (--check-rolling-update) verified across concurrent two-node deployments on shared PostgreSQL 17.",
        ],
      },
      { kind: "h", text: "CLI operational checks" },
      {
        kind: "code",
        language: "bash",
        title: "Rolling-update compatibility and offline audit verification",
        code: `identity-api --check-rolling-update
identity-api --verify-audit`,
      },
      { kind: "h", text: "Transparent pre-audit boundaries" },
      {
        kind: "note",
        tone: "warn",
        text: "v1.0.0 has not yet completed an independent third-party security audit or official OIDF/SAML conformance certification. Evaluate in disposable environments and keep /v1/* operator provisioning routes on a private network.",
      },
      {
        kind: "list",
        items: [
          "Network-edge DDoS protection, bot challenges, PostgreSQL row-level security, and an external write-once SIEM archive remain deployment-side responsibilities.",
          "Kerberos, LDAP, OIDC, and SAML regressions run against disposable local MIT KDC, OpenLDAP, and Rust reference IdP containers rather than live Windows Active Directory.",
          "Report vulnerabilities privately following SECURITY.md on GitHub.",
        ],
      },
    ],
  },
];

export function findDocGuide(slug: string): DocGuide | undefined {
  return DOC_GUIDES.find((g) => g.slug === slug);
}
