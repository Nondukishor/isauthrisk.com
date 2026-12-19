#!/usr/bin/env python3
"""Check the pinned Keycloak 26.4.2 inventory.

Every feature in Profile.java at that tag is listed once. An interoperated or
local row cites files that exist. Every row states how this server differs.
docs/KEYCLOAK-COMPATIBILITY.md is rendered from evidence/COMPAT-01/matrix.json.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "evidence" / "COMPAT-01" / "matrix.json"
DOC = ROOT / "docs" / "KEYCLOAK-COMPATIBILITY.md"

PIN = {
    "product": "Keycloak",
    "version": "26.4.2",
    "git_tag": "26.4.2",
    "git_commit": "60dc235ca35db219c25f4ae601d5b91a9a7d31ee",
    "image": "quay.io/keycloak/keycloak:26.4.2",
    "image_digest": "sha256:3617b09bb4b7510a8d8d9b9fc5707399e2d70688dbcc2f8fb013a144829be1b9",
    "image_created": "2025-10-23T07:02:18Z",
    "feature_source": "common/src/main/java/org/keycloak/common/Profile.java at tag 26.4.2",
    "observed": "2026-11-02",
    "claim": "Written behavior reference only. Not a runtime package, container, Keycloak replacement, admin-API clone, or protocol certification.",
}

# Enum order in the pinned Profile.java. The type is the feature's own type.
FEATURES = [
    ("AUTHORIZATION", "DEFAULT", "Authorization Service"),
    ("ACCOUNT_API", "DEFAULT", "Account Management REST API"),
    ("ACCOUNT_V3", "DEFAULT", "Account Console version 3"),
    ("ADMIN_FINE_GRAINED_AUTHZ", "PREVIEW", "Fine-Grained Admin Permissions"),
    ("ADMIN_FINE_GRAINED_AUTHZ_V2", "DEFAULT", "Fine-Grained Admin Permissions version 2"),
    ("ADMIN_API", "DEFAULT", "Admin API"),
    ("ADMIN_V2", "DEFAULT", "New Admin Console"),
    ("LOGIN_V2", "DEFAULT", "New Login Theme"),
    ("LOGIN_V1", "DEPRECATED", "Legacy Login Theme"),
    ("QUICK_THEME", "EXPERIMENTAL", "WYSIWYG theme configuration tool"),
    ("DOCKER", "DISABLED_BY_DEFAULT", "Docker Registry protocol"),
    ("IMPERSONATION", "DEFAULT", "Ability for admins to impersonate users"),
    ("SCRIPTS", "PREVIEW", "Write custom authenticators using JavaScript"),
    ("TOKEN_EXCHANGE", "PREVIEW", "Token Exchange Service"),
    ("TOKEN_EXCHANGE_STANDARD_V2", "DEFAULT", "Standard Token Exchange version 2"),
    ("TOKEN_EXCHANGE_EXTERNAL_INTERNAL_V2", "EXPERIMENTAL", "External to Internal Token Exchange version 2"),
    ("WEB_AUTHN", "DEFAULT", "W3C Web Authentication (WebAuthn)"),
    ("CLIENT_POLICIES", "DEFAULT", "Client configuration policies"),
    ("CIBA", "DEFAULT", "OpenID Connect Client Initiated Backchannel Authentication (CIBA)"),
    ("PAR", "DEFAULT", "OAuth 2.0 Pushed Authorization Requests (PAR)"),
    ("DYNAMIC_SCOPES", "EXPERIMENTAL", "Dynamic OAuth 2.0 scopes"),
    ("CLIENT_SECRET_ROTATION", "PREVIEW", "Client Secret Rotation"),
    ("STEP_UP_AUTHENTICATION", "DEFAULT", "Step-up Authentication"),
    ("CLIENT_AUTH_FEDERATED", "PREVIEW", "Authenticates client based on assertions issued by identity provider"),
    ("SPIFFE", "PREVIEW", "SPIFFE trust relationship provider"),
    ("KUBERNETES_SERVICE_ACCOUNTS", "EXPERIMENTAL", "Kubernetes service accounts trust relationship provider"),
    ("KERBEROS", "DEFAULT", "Kerberos"),
    ("RECOVERY_CODES", "DEFAULT", "Recovery codes"),
    ("UPDATE_EMAIL", "DEFAULT", "Update Email Action"),
    ("FIPS", "DISABLED_BY_DEFAULT", "FIPS 140-2 mode"),
    ("DPOP", "DEFAULT", "OAuth 2.0 Demonstrating Proof-of-Possession at the Application Layer"),
    ("DEVICE_FLOW", "DEFAULT", "OAuth 2.0 Device Authorization Grant"),
    ("TRANSIENT_USERS", "EXPERIMENTAL", "Transient users for brokering"),
    ("MULTI_SITE", "DISABLED_BY_DEFAULT", "Multi-site support"),
    ("CLUSTERLESS", "EXPERIMENTAL", "Store all session data, work cache and login failure data in an external Infinispan cluster."),
    ("CLIENT_TYPES", "EXPERIMENTAL", "Client Types"),
    ("HOSTNAME_V2", "DEFAULT", "Hostname Options V2"),
    ("PERSISTENT_USER_SESSIONS", "DEFAULT", "Persistent online user sessions across restarts and upgrades"),
    ("OID4VC_VCI", "EXPERIMENTAL", "Support for the OID4VCI protocol as part of OID4VC."),
    ("OPENTELEMETRY", "DEFAULT", "OpenTelemetry Tracing"),
    ("DECLARATIVE_UI", "EXPERIMENTAL", "declarative ui spi"),
    ("ORGANIZATION", "DEFAULT", "Organization support within realms"),
    ("PASSKEYS", "DEFAULT", "Passkeys"),
    ("PASSKEYS_CONDITIONAL_UI_AUTHENTICATOR", "DEPRECATED", "Passkeys conditional UI authenticator"),
    ("USER_EVENT_METRICS", "DEFAULT", "Collect metrics based on user events"),
    ("IPA_TUURA_FEDERATION", "EXPERIMENTAL", "IPA-Tuura user federation provider"),
    ("LOGOUT_ALL_SESSIONS_V1", "DEPRECATED", "Logout all sessions logs out only regular sessions"),
    ("ROLLING_UPDATES_V1", "DEFAULT", "Rolling Updates"),
    ("ROLLING_UPDATES_V2", "PREVIEW", "Rolling Updates for patch releases"),
    ("WORKFLOWS", "EXPERIMENTAL", "Workflows"),
    ("LOG_MDC", "PREVIEW", "Mapped Diagnostic Context (MDC) information in logs"),
    ("DB_TIDB", "EXPERIMENTAL", "TiDB database type"),
    ("INSTAGRAM_BROKER", "DEPRECATED", "Instagram Identity Broker"),
]


def row(feature, status, difference, evidence=()):
    name, kc_type, label = feature
    return {
        "id": f"feature.{name}",
        "area": "server-feature",
        "keycloak": label,
        "kc_key": name,
        "kc_type": kc_type,
        "status": status,
        "evidence": list(evidence),
        "difference": difference,
    }


def core(name, label, status, difference, evidence=()):
    return {
        "id": f"core.{name}",
        "area": "product",
        "keycloak": label,
        "kc_key": "core",
        "kc_type": "core",
        "status": status,
        "evidence": list(evidence),
        "difference": difference,
    }


ABSENT = (
    "Not implemented. No local substitute is claimed for this Keycloak feature."
)

ROWS = [
    row(FEATURES[0], "local", "Realm administrators define resources, scopes, role or attribute policies, and permissions, and evaluate a decision for a user through the buyer API. Unknown resources and scopes deny. There are no UMA tickets, RPTs, resource-server token endpoint decisions, aggregated policies, or Keycloak policy JSON.", ("evidence/KC-GAPS/checks.json",)),
    row(FEATURES[1], "local", "`/realms/{realm}/account` profile, sessions, devices, credentials, linked accounts, applications and consent with Keycloak paths, JSON shapes and status codes, checked against recorded Keycloak 26.4.2 responses (track 10 of the checks). Bearer token with the `account` scope in place of the `account` audience. No groups, UMA resources or link initiation. See `docs/ACCOUNT-API.md`.", ("evidence/KC-GAPS/checks.json", "scripts/fixtures/keycloak-26.4.2-account.json")),
    row(FEATURES[2], "local", "`/realms/{realm}/account/` pages (personal info, signing in, device activity, linked accounts, applications) use only the Account REST API with a PKCE token for the built-in `account-console` client. No credential set-up actions, groups or resources pages; MUI look, not PatternFly. See `docs/ACCOUNT-CONSOLE.md`.", ("evidence/KC-ACCOUNT-V3/results.json",)),
    row(FEATURES[3], "local", "Per-resource fine-grained admin permission policies (`realm_admin_resource_policies`, `/admin/realms/{realm_id}/admin-permissions` and `/admin-permissions/evaluate`) grant or explicitly deny `view`/`manage` scopes on individual users, groups, roles, clients, and identity providers for realm users or roles. Explicit deny overrides broad realm-admin roles; deny by default; grantees cannot manage policies themselves. Not Keycloak's authorization-services resource-server schema.", ("evidence/KC-ADMIN-FINE-GRAINED-AUTHZ/summary.json", "evidence/KC-ADMIN-FINE-GRAINED-AUTHZ/runtime-results.json")),
    row(FEATURES[4], "local", "Admin calls need an organization-scoped admin permission, subtree reach, containment, and outranking. That is not the Keycloak FGAP v2 schema or admin UI.", ("evidence/ADMIN-01/regressions.json",)),
    row(FEATURES[5], "local", "Keycloak-shaped `/admin/realms/{realm_id}/...` REST endpoints cover realms, users (CRUD, reset-password, sessions, logout), groups, roles, clients, identity-provider instances, and redacted events (`docs/KC-ADMIN-API.md`). Accepts realm-bound OAuth user bearer tokens or browser sessions with organization-scoped `admin:*` permissions (zero global-admin bypass) plus operator automation bearer. Full Keycloak Admin REST parity is not claimed.", ("evidence/KC-ADMIN-API/summary.json", "evidence/KC-ADMIN-API/runtime-results.json")),
    row(FEATURES[6], "local", "Realm Admin Console v2 (`/realms/{realm}/admin-v2`) manages realm settings, users, groups, roles, clients, fine-grained admin permissions, declarative provider UI schemas, and audit events exclusively through `/admin/realms/{realm}/...` REST endpoints with zero private `/v1` or `/buyer` calls, verified with Playwright and axe-core. MUI layout, not PatternFly.", ("evidence/KC-ADMIN-V2/playwright-results.json",)),
    row(FEATURES[7], "local", "Interactive login pages (login, register, reset, OTP, WebAuthn, consent, error, info, update-profile, terms) render with a PatternFly 5 Login v2 centered card look (`keycloak.v2`) or optional two-column split layout, and apply the realm's installed theme package (CSS, colors, logo, favicon, per-locale text overrides) through `/browser/login-config`, `/browser/theme-context`, and server screen payloads. FreeMarker templates, scripts, and Keycloak theme JARs are not used. See `docs/THEMES.md`.", ("evidence/KC-LOGIN-V2/results.json", "evidence/KC-GAPS/checks.json")),
    row(FEATURES[8], "local", "Legacy login layout option `keycloak.v1` is selectable on installed login themes (`0107_login_v1_layout.sql`, `themes.rs`, `AuthShell`) alongside `keycloak.v2` and `split`, and returned via `/browser/theme-context`. Deprecated; uses this server's React shell rather than Keycloak FreeMarker templates.", ("evidence/KC-LOGIN-V1/summary.json", "evidence/KC-LOGIN-V1/runtime-results.json")),
    row(FEATURES[9], "local", "The dashboard Branding page provides a Quick Theme visual editor (and Customize on installed themes) that edits colors, layout (`keycloak.v2` or `split`), PNG logo, PNG/ICO favicon, sanitized CSS, and per-locale text overrides with a live preview across all 10 login page types in a scriptless CSP-locked iframe, and downloads or installs/applies a standard login theme package. FreeMarker templates, scripts, and Keycloak theme JARs are not offered. See `docs/THEMES.md`.", ("evidence/KC-QUICK-THEME/results.json", "evidence/KC-QUICK-THEME/runtime-results.json")),
    row(FEATURES[10], "local", "Docker Registry v2 token authentication endpoint (`/realms/{realm_id}/protocol/docker-v2/auth`) disabled by default until an operator enables a service via `/v1/realms/{realm_id}/docker-registries` (migration `0105_docker_registry_v2.sql`). Authenticates via Basic or Bearer, validates `account`, parses `repository:<name>:<actions>` scopes against per-registry repository allowlists and `docker:push` RBAC, and issues RS256 JWTs signed by the realm JWKS with `access` claims. Tested locally against realm JWKS; live `registry:2` container test is not included.", ("evidence/KC-DOCKER/summary.json", "evidence/KC-DOCKER/runtime-results.json")),
    row(FEATURES[11], "local", "An administrator with admin:users:impersonate and a loa:2 session can start a 30-minute session as a user they outrank. Their own session ends. The impersonated session carries amr impersonation, is read-only in the console APIs, and cannot change factors. There is no impersonator token claim and no operator API path. Token exchange still refuses impersonation.", ("evidence/KC-GAPS/checks.json",)),
    row(FEATURES[12], "local", "Custom blocking authenticators and claim mappers run as reviewed WebAssembly modules (`draft -> in_review -> approved -> published` two-person approval in `actions.rs`) inside the isolated `identity-action-runner` binary with zero host/WASI imports, fixed 16 MiB memory cap, 20M instruction fuel cap, 8 KiB JSON output cap, reserved-claim refusal, and fail-closed confinement on non-Linux hosts. Arbitrary JavaScript scripts are intentionally rejected.", ("evidence/KC-SCRIPTS/summary.json", "evidence/KC-SCRIPTS/runtime-results.json")),
    row(FEATURES[13], "local", "Legacy Token Exchange v1 profiles extend `/realms/{realm}/protocol/openid-connect/token` behind explicit per-client permissions (`oauth_exchange_permissions`, migration `0106_token_exchange_v1.sql`): internal-to-internal exchange with explicit `audience`, opt-in impersonation (`requested_subject`) requiring both `allow_impersonation = true` and `admin:users:impersonate` (mints an impersonated session with `amr: [\"impersonation\"]`, injects `act` claim, audits `token.exchange_impersonated`, and blocks targeting `workspace_operator`), plus external-to-internal OIDC JWT exchange. Every variant is deny-by-default.", ("evidence/KC-TOKEN-EXCHANGE/summary.json", "evidence/KC-TOKEN-EXCHANGE/runtime-results.json")),
    row(FEATURES[14], "local", "Exchange is one hop between allowlisted confidential clients in the same realm and tenant. It cannot expand scope, impersonate, accept an external token, or chain.", ("evidence/EXT-01/regressions.json",)),
    row(FEATURES[15], "local", "A confidential client exchanges a JWT or ID token signed by an OIDC provider of its realm (`subject_issuer` = provider alias) for its own access token. It needs an explicit permission for that provider. The token is verified against the provider JWKS (RS256, issuer, audience = broker client id, expiry, azp), is accepted once, and maps only to an explicitly linked enabled user; email is never used. No refresh or ID token is issued. Opaque external tokens, SAML and OAuth 2.0 social presets are not accepted, and permissions are a /v1 operator API, not Keycloak fine-grained permissions.", ("evidence/KC-TOKEN-EXCHANGE-EXTERNAL-INTERNAL-V2/summary.json",)),
    row(FEATURES[16], "local", "WebAuthn registration and assertion were tested locally with a software authenticator. A Keycloak WebAuthn ceremony was not part of the suite.", ("evidence/MFA-01/regressions.json",)),
    row(FEATURES[17], "local", "A realm policy can require confidential clients, restrict client authentication methods, require PAR, and require DPoP. It applies to every client at registration and on each request, and lists clients that no longer comply. There are no conditions, profiles, PKCE or redirect executors, or FAPI profiles.", ("evidence/KC-GAPS/checks.json",)),
    row(FEATURES[18], "local", "CIBA is poll-only. The user approves in this server's browser with password and TOTP. There is no ping or push backchannel.", ("evidence/EXT-01/regressions.json",)),
    row(FEATURES[19], "local", "PAR stores the authorize request for a confidential client. Request-object JWTs and remote request URIs are rejected.", ("evidence/EXT-01/regressions.json",)),
    row(FEATURES[20], "local", "A client scope with a parameter pattern is dynamic: it is requested as `name:parameter`, only as an optional assignment, and the parameter must fully match the pattern (anchored, size-limited regex) within `[A-Za-z0-9_.-]{1,64}`. The parameterized scope is consented per value and reaches the token response and introspection. Dynamic scopes carry no protocol mappers, are not listed in discovery, and are dropped by token exchange. Keycloak's `is.dynamic.scope` attributes and `*` regexp syntax are not used; this is the /v1 operator API.", ("evidence/KC-DYNAMIC-SCOPES/summary.json",)),
    row(FEATURES[21], "local", "An owner rotates a client secret from the buyer API and may keep the previous secret valid for up to 7 days, or end that window early. Only one previous secret is kept. There are no Keycloak client policies, executors, or scheduled automatic rotation.", ("evidence/GAP-SECRET-ROTATION/secret-rotation.json",)),
    row(FEATURES[22], "local", "Step-up raises ACR to loa:2 with an enrolled factor and, in the browser, retires that browser's lower-assurance session. Keycloak's step-up condition API is not implemented.", ("evidence/MFA-01/regressions.json",)),
    row(FEATURES[23], "local", "Confidential clients registered with `token_endpoint_auth_method` = `federated_jwt` (`federated_idp_alias` and `federated_subject`) authenticate across token, PAR, device, CIBA, introspection, revocation and exchange endpoints using JWT assertions (`RS256`, `PS256`, `ES256`) signed by an enabled external OIDC identity provider of the same realm. Discovery and JWKS are resolved over the SSRF-guarded client; `iss` (provider issuer), `sub` (`federated_subject`), `aud`, `iat`, `exp` (<= 300 s), `nbf`, and single-use `jti` are enforced. Configured on `/v1/clients`, not the Keycloak Admin REST API. See `docs/OAUTH-EXTENSIONS.md`.", ("evidence/KC-CLIENT-AUTH-FEDERATED/summary.json", "evidence/KC-CLIENT-AUTH-FEDERATED/runtime-results.json")),
    row(FEATURES[24], "local", "Operators register SPIFFE trust domains per realm (`/v1/realms/{realm}/spiffe-trust-domains`) with an inline SPIFFE bundle (`spire-server bundle show -format spiffe`) or an SSRF-guarded HTTPS `bundle_endpoint` cached in PostgreSQL, and bind confidential `spiffe_jwt` clients to an exact `spiffe://<trust-domain>/<path>` ID. Clients authenticate with `urn:ietf:params:oauth:client-assertion-type:jwt-spiffe` (or `jwt-bearer`) JWT-SVIDs verified against `jwt-svid`/`sig` keys (`x509-svid` CA entries skipped), enforcing `sub`, `aud`, `exp` (<= 300 s), and single-use `jti` when present; verified against a disposable official `spire-server` 1.11.2 container. See `docs/OAUTH-EXTENSIONS.md`.", ("evidence/KC-SPIFFE/summary.json", "evidence/KC-SPIFFE/runtime-results.json")),
    row(FEATURES[25], "local", "Operators register Kubernetes clusters per realm (`/v1/realms/{realm}/kubernetes-clusters`) with a canonical HTTPS `issuer` and either an inline JWKS (`kubectl get --raw /openid/v1/jwks`) or an SSRF-guarded HTTPS `jwks_uri`, and bind confidential `kubernetes_jwt` clients to `(cluster, namespace, service_account)`. Clients authenticate with short-lived projected ServiceAccount tokens (`system:serviceaccount:<ns>:<sa>`, <= 900 s) verified against the cluster JWKS, `iss`, `sub`, structured `kubernetes.io` namespace/account claims, `aud`, `iat`, `nbf`, and single-use `jti`; verified against a disposable `kind` Kubernetes cluster. See `docs/OAUTH-EXTENSIONS.md`.", ("evidence/KC-KUBERNETES-SERVICE-ACCOUNTS/summary.json", "evidence/KC-KUBERNETES-SERVICE-ACCOUNTS/runtime-results.json")),
    row(FEATURES[26], "local", "SPNEGO is accepted with MIT GSSAPI against a disposable MIT KDC. It is not Keycloak's Kerberos user federation, and a domain-joined browser was not tested.", ("evidence/KERB-01/regressions.json",)),
    row(FEATURES[27], "local", "Users generate a set of single-use recovery codes stored as hashes and may use one in place of a second factor. It is this server's MFA step, not Keycloak's recovery-codes authenticator or required action.", ("evidence/MFA-01/recovery-codes.json",)),
    row(FEATURES[28], "local", "Changing a verified email stores it as pending and mails a one-hour, single-use link bound to that pending address. The address changes only when the link is confirmed from an allowed origin. It is the account console path, not Keycloak's UPDATE_EMAIL required action.", ("evidence/KC-GAPS/checks.json",)),
    row(FEATURES[29], "absent", ABSENT),
    row(FEATURES[30], "local", "DPoP is ES256 only, without server nonces. UserInfo checks the proof. Other resource servers are not included.", ("evidence/EXT-01/regressions.json",)),
    row(FEATURES[31], "local", "Device authorization is off unless the client opts in. Approval is a browser form on this server, not a Keycloak device page.", ("evidence/EXT-01/regressions.json",)),
    row(FEATURES[32], "local", "An OIDC or SAML identity provider with `configuration.transient_users = true` signs in unlinked upstream users into a session-only identity (`user_sessions.transient_subject` and `transient_claims`, `amr = [\"federated\", \"transient\"]`) without creating a `users`, `external_identity_links`, `oauth_consents`, or MAU row. Upstream email/username hints never auto-link and `email_verified` is always `false`. Account linking, the Account REST API, consoles, workspace buyer APIs, passkey enrollment, and realms demanding persistent required actions reject transient sessions; sign-in and logout audit `broker.transient_login` and `broker.transient_logout` and purge all transient session/code/token/consent state. See `docs/AUTHENTICATION-FLOWS.md`.", ("evidence/KC-TRANSIENT-USERS/summary.json", "evidence/KC-TRANSIENT-USERS/runtime-results.json")),
    row(FEATURES[33], "absent", "A disposable two-process failover shares one PostgreSQL database. Multi-site replication is not implemented."),
    row(FEATURES[34], "absent", "Sessions, tokens, and login-throttle state already persist in PostgreSQL across stateless API replicas; owner decided an external Infinispan/Redis cache is not needed (`docs/ARCHITECTURE-DECISIONS.md`)."),
    row(FEATURES[35], "local", "Named client types include built-in `spa` and `service-account` types plus per-realm custom types (`/v1/realms/{realm}/client-types`), defining defaults and locked settings enforced at operator registration, client PATCH, workspace buyer application CRUD, and realm import (`docs/CLIENT-POLICIES.md`). Tightening a custom type that existing bound clients violate is rejected with 409. This is not Keycloak's Client Types SPI or JSON format.", ("evidence/KC-CLIENT-TYPES/summary.json", "evidence/KC-CLIENT-TYPES/runtime-results.json")),
    row(FEATURES[36], "local", "Frontend URL (`OIDC_ISSUER_BASE`), dynamic backchannel URLs from trusted proxy headers (`forwarded` or `xforwarded`, trusted addresses only), and admin console origin (track 9 of the checks). Always hostname-strict; the bare `Host` header is never used. See `docs/HOSTNAME.md`.", ("evidence/KC-GAPS/checks.json",)),
    row(FEATURES[37], "local", "Sessions are PostgreSQL rows. A disposable exercise served one session from a second API process and again after a snapshot restore. That is not Keycloak's Infinispan persistent-session feature, and production database failover is not evidenced.", ("evidence/OPER-01/regressions.json",)),
    row(FEATURES[38], "local", "OpenID4VCI issuer metadata (`/.well-known/openid-credential-issuer`), operator credential configurations (`/v1/realms/{realm}/oid4vci/credential-configurations`), single-use credential offers with hashed `pre-authorized_code` and optional out-of-band `tx_code` PIN, `urn:ietf:params:oauth:grant-type:pre-authorized_code` token exchange, `/protocol/oid4vc/nonce`, and `/protocol/oid4vc/credential` issuing RS256 IETF `vc+sd-jwt` credentials with salted SHA-256 selective disclosures and ES256/RS256 `openid4vci-proof+jwt` `cnf.jwk` key binding (`docs/OID4VCI.md`). ISO mdoc, W3C JSON-LD/JWT-VC, batch/deferred issuance, status lists, and OIDF certification are not included.", ("evidence/KC-OID4VC-VCI/summary.json", "evidence/KC-OID4VC-VCI/runtime-results.json")),
    row(FEATURES[39], "local", "Request spans are exported as OTLP/HTTP JSON when OTEL_EXPORTER_OTLP_ENDPOINT is set, continue a valid W3C traceparent, honor its sampled flag, and carry route templates only. There is no OTLP gRPC, no database or outbound-call child spans, and no OpenTelemetry SDK.", ("evidence/OBS-OTEL/checks.json",)),
    row(FEATURES[40], "local", "Data-declared provider UI schemas (`/admin/realms/{realm}/ui-schemas` and `.../values`, migration `0104_declarative_ui_schemas.sql`) validate field definitions (`text`, `password`, `url`, `number`, `boolean`, `select`, `multiline`), reject unsafe markup/duplicate fields/invalid values, mask passwords on read, and render dynamically inside Admin Console v2 without custom provider code. Not Keycloak's Java ProviderConfigProperty SPI.", ("evidence/KC-DECLARATIVE-UI/summary.json", "evidence/KC-DECLARATIVE-UI/runtime-results.json", "evidence/KC-ADMIN-V2/playwright-results.json")),
    row(FEATURES[41], "local", "Organizations are an unlimited-depth tree inside a tenant, with local or subtree role scope. That is an intentional extension, not Keycloak realm organizations, domains, or organization identity providers.", ("evidence/AUTHZ-01/regressions.json",)),
    row(FEATURES[42], "local", "Passkey registration and sign-in were tested in Chrome with a software authenticator. Conditional UI and a Keycloak passkey ceremony were not tested.", ("evidence/MFA-01/regressions.json",)),
    row(FEATURES[43], "local", "Login form exposes `autocomplete=\"username webauthn\"` and `passkey-browser.js` invokes `PublicKeyCredential.isConditionalMediationAvailable()` + `navigator.credentials.get({ mediation: \"conditional\" })` with graceful fallback to explicit passkey sign-in when unavailable, verified in Playwright.", ("evidence/KC-PASSKEYS-CONDITIONAL-UI-AUTHENTICATOR/playwright-results.json",)),
    row(FEATURES[44], "local", "Operator-only Prometheus counters count password and passkey sign-in success and failure, MFA attempts, token issue, refresh and validation, and session creation, refresh, expiry and logout. Counters are per process and have no realm or client labels.", ("evidence/OBS-OTEL/checks.json",)),
    row(FEATURES[45], "absent", ABSENT),
    row(FEATURES[46], "local", "`POST /v1/sessions/revoke-all?keep_offline=true` implements the legacy opt-in behavior of revoking regular user sessions and non-offline tokens while preserving active `offline_access` refresh tokens; default `keep_offline=false` revokes all sessions and offline tokens.", ("evidence/KC-LOGOUT-ALL-SESSIONS-V1/summary.json", "evidence/KC-LOGOUT-ALL-SESSIONS-V1/runtime-results.json")),
    row(FEATURES[47], "local", "`identity-api --check-rolling-update` inspects `_sqlx_migrations` against embedded migrations, detects failed migrations, incompatible downgrades, and destructive pending DDL without `-- rolling-safe`, and exits 0 (compatible) or 2 (incompatible); verified alongside concurrent two-node rolling drain on shared PostgreSQL 17 with zero dropped requests.", ("evidence/KC-ROLLING-UPDATES-V1/summary.json", "evidence/KC-ROLLING-UPDATES-V1/runtime-results.json")),
    row(FEATURES[48], "local", "Patch-release rolling update compatibility verified with `identity-api --check-rolling-update` and two concurrent API nodes sharing PostgreSQL 17 across node drain and restart with zero dropped session requests.", ("evidence/KC-ROLLING-UPDATES-V2/summary.json", "evidence/KC-ROLLING-UPDATES-V2/runtime-results.json")),
    row(FEATURES[49], "local", "Data-defined per-realm user lifecycle workflows (`/v1/realms/{realm}/workflows`) trigger on `user.inactive`, `user.unverified`, and `user.created` with declarative conditions (`inactive_days`, `unverified_hours`, `after_seconds`, `email_verified`, `has_role_id`, `in_organization_id`) and ordered steps (`require_action`, `revoke_sessions`, `disable_user`, SSRF-guarded HMAC-SHA256 `notify_webhook`). A `SKIP LOCKED` background scheduler evaluates due workflows with per-user stop-on-failure isolation (`workflow.step_failed`) and never targets workspace operators or runs scripts (`docs/WORKFLOWS.md`). It is not Keycloak's Workflows SPI or an authentication flow graph.", ("evidence/KC-WORKFLOWS/summary.json", "evidence/KC-WORKFLOWS/runtime-results.json")),
    row(FEATURES[50], "local", "`LOG_MDC_ENABLED` and `LOG_MDC_KEYS` add an `mdc` object to request log lines with tenantId, realmId, clientId, userId and sessionId where known; ids only, never tokens or personal data. Keycloak's realmName, org and authentication-session keys are not offered. See `docs/OBSERVABILITY.md`.", ("evidence/KC-LOG-MDC/summary.json",)),
    row(FEATURES[51], "absent", "Owner decided PostgreSQL-only support (`docs/ARCHITECTURE-DECISIONS.md`); TiDB is intentionally not supported."),
    row(FEATURES[52], "local", "Deprecated legacy `instagram` OAuth 2.0 social preset (`social.rs`, migration `0108_instagram_social_preset.sql`) pins Instagram OAuth endpoints (`https://api.instagram.com/oauth/authorize`, `https://api.instagram.com/oauth/access_token`, `https://graph.instagram.com/me?fields=id,username`), uses numeric user ID only, never auto-links by email, and requires explicit per-application enablement.", ("evidence/KC-INSTAGRAM-BROKER/summary.json", "evidence/KC-INSTAGRAM-BROKER/runtime-results.json")),
    core("realms", "Realms", "local", "A realm is an environment inside a workspace and tenant (`0069_environment_identity_scope.sql`). Installable login themes and a versioned bundle import/export exist (`realm_export.rs`, `themes.rs`), not Keycloak's realm JSON format or theme JARs.", ("evidence/BASE-04/regressions.json",)),
    core("users", "Users and credentials", "local", "Username and email are unique inside a realm/environment. Password policy (min bytes, complexity, reuse history, optional HIBP check) is configurable per tenant (`security_policy.rs`), and custom `user_metadata`/`app_metadata` exist; there is no Keycloak User Profile schema.", ("evidence/BASE-04/regressions.json",)),
    core("groups-roles", "Groups, roles, and composites", "local", "Groups form a tree, and roles can be composite or inherited from an ancestor group. This is not the Keycloak group-path or realm/client role admin model.", ("evidence/AUTHZ-01/regressions.json",)),
    core("oauth-code", "OAuth authorization code", "local", "Authorization code with S256, exact redirects, consent, confidential clients, refresh rotation, and opt-in `client_credentials` are implemented (`oauth.rs`). The implicit grant, the resource-owner password grant, and a Keycloak client adapter are not.", ("evidence/OAUTH-01/regressions.json",)),
    core("client-auth", "Client authentication", "local", "Clients authenticate with a secret (Basic or post), client_secret_jwt (HS256, secret kept encrypted), private_key_jwt with an inline JWK set or a guarded HTTPS jwks_uri (RS256, PS256, ES256), federated_jwt assertions signed by an enabled OIDC identity provider in the same realm, spiffe_jwt SPIFFE JWT-SVIDs verified against a realm SPIFFE trust domain bundle, or kubernetes_jwt projected Kubernetes service-account tokens verified against a realm Kubernetes cluster JWKS. X.509 mTLS is not implemented.", ("evidence/GAP-PKJWT/private-key-jwt.json", "evidence/KC-CLIENT-AUTH-FEDERATED/summary.json", "evidence/KC-SPIFFE/summary.json", "evidence/KC-KUBERNETES-SERVICE-ACCOUNTS/summary.json")),
    core("oidc-provider", "OIDC provider", "local", "Discovery, RS256 JWKS overlap, ID-token claims, and UserInfo are checked with an independent library. This is not an OIDF certification, and Keycloak was not the relying party.", ("evidence/OIDC-01/regressions.json", "evidence/TOKENS-01/regressions.json")),
    core("saml-sp", "SAML service provider", "local", "The Rust reference IdP signs HTTP-POST assertions and AES-256-GCM assertions. Parameterized canonicalization is rejected. Keycloak 26.4.2 is the written behavior reference.", ("evidence/SAML-01/regressions.json", "evidence/SAML-01/saml-runtime.json")),
    core("saml-idp", "SAML identity provider", "local", "Registered service providers receive an RSA-SHA256 signed assertion by HTTP-Redirect or HTTP-POST AuthnRequest (signature verified against pinned SP certs), opt-in IdP-initiated SSO, opt-in signed `<AttributeStatement>`, and HTTP-Redirect/POST Single Logout (`0111_saml_idp_hardening.sql`, `0113_saml_idp_slo.sql`). `xmlsec1` verifies signatures; ACS must match registration. Encrypted assertions on the IdP path and SOAP SLO are not implemented.", ("evidence/KC-GAPS/checks.json",)),
    core("saml-slo", "SAML single logout", "local", "The Rust reference IdP completes a front-channel logout chain for one SessionIndex. SOAP back-channel logout is not implemented.", ("evidence/SAML-02/regressions.json", "evidence/SAML-02/saml-runtime.json")),
    core("saml-keys", "SAML SP key rollover", "local", "The Rust reference IdP keeps the last signing certificate, matching the Keycloak 26.4.2 importer. Keys are deployment-wide files, metadata is unsigned, and a single-certificate IdP must re-import when the signing key is promoted.", ("evidence/SAML-03/regressions.json", "evidence/SAML-03/saml-runtime.json")),
    core("oidc-broker", "External OIDC broker", "local", "The Rust reference IdP is the upstream issuer for authorization code, PKCE, a refused unlinked user, and RP-initiated logout. Back-channel logout and email linking are not implemented.", ("evidence/FED-OIDC/regressions.json", "evidence/FED-OIDC/environment.json")),
    core("first-broker-login", "First broker login", "local", "An unlinked upstream user gets a browser link step and no session. The link step is password plus TOTP. There are no identity-provider mappers and email is not trusted.", ("evidence/FED-OIDC/environment.json", "evidence/FLOWS-01/regressions.json")),
    core("ldap", "LDAP federation", "local", "Read-only LDAPS sync was tested with disposable OpenLDAP. It is not Keycloak's LDAP provider, and a live Active Directory was not used.", ("evidence/LDAP-01/regressions.json",)),
    core("sessions", "Sessions and logout", "local", "Sessions last one hour and can be listed, revoked one by one, or revoked together. Browser logout revokes bound tokens. This is not Keycloak's SSO session admin model.", ("evidence/MFA-01/regressions.json",)),
    core("client-scopes", "Client scopes and protocol mappers", "local", "Mappers are user_property and realm_roles. Consent and a role policy are enforced in the signed ID token and again at UserInfo. Script mappers are not available.", ("evidence/CLIENTS-01/regressions.json",)),
    core("auth-flows", "Authentication flows", "local", "OTP, verify-email, terms, and recovery are realm policy flags. They are enforced at the OAuth authorize and token endpoints, not through a Keycloak flow editor.", ("evidence/FLOWS-01/regressions.json",)),
    core("required-actions", "Required actions", "local", "The actions are UPDATE_PASSWORD, CONFIGURE_TOTP, UPDATE_PROFILE, VERIFY_EMAIL, and TERMS_AND_CONDITIONS. There is no required-action SPI.", ("evidence/FLOWS-01/regressions.json",)),
    core("admin-console", "Admin console", "local", "The admin console accepts only a browser session and organization-scoped admin permissions. Provisioning stays on the operator API. The Keycloak admin console is not reproduced.", ("evidence/ADMIN-01/regressions.json",)),
    core("account-console", "Account console", "local", "The account console edits the signed-in user's profile, password, sessions, passkeys, and links. It is not the Keycloak account console.", ("evidence/ADMIN-01/regressions.json",)),
    core("events", "Events and auditing", "local", "New audit rows record actor_kind operator or user. Ordinary update, delete, and truncate are rejected. Coverage is still incomplete, this is not an external tamper-evident sink, and there is no Keycloak admin event browser.", ("evidence/SEC-01/regressions.json", "evidence/OPER-01/audit-checks.json")),
    core("login-throttle", "Brute-force protection", "local", "Login and recovery are throttled per account, complemented by PostgreSQL-backed per-IP and global HTTP rate limiting (`0109_http_rate_limits.sql`, `docs/RATE-LIMITING.md`). There is no Keycloak brute-force mode.", ("evidence/BASE-04/regressions.json",)),
    core("themes", "Themes", "local", "Owners install versioned login theme packages (CSS, colors, logo, favicon, per-locale text) and select one per realm. Templates, scripts, inheritance, and account, admin or email theme types are not supported, and Keycloak theme JARs cannot be imported.", ("evidence/KC-GAPS/checks.json",)),
    core("import-export", "Realm import and export", "local", "A versioned JSON bundle carries roles, client scopes with mappers, and clients without secrets. Import only creates missing objects and generates new client secrets. Workspace-operator roles are operator-only. Users, credentials, and the Keycloak realm JSON format are not supported.", ("evidence/KC-GAPS/checks.json",)),
    core("scim", "SCIM", "local", "Keycloak 26.4.2 has no SCIM server feature. This server exposes a user-only SCIM API on the operator bearer. It is not an RFC 7644 certification.", ("evidence/SCIM-01/regressions.json",)),
]


def inventory():
    return {"pin": PIN, "rows": ROWS}


def render(document):
    pin = document["pin"]
    lines = [
        "# Keycloak compatibility",
        "",
        "This is the comparison inventory for one pinned Keycloak release. It is not a claim that this server replaces that release, speaks its admin API, or holds an OIDC or SAML certification.",
        "",
        "## Pin",
        "",
        "| | |",
        "|---|---|",
        f"| Version | `{pin['version']}` |",
        f"| Git tag | `{pin['git_tag']}` |",
        f"| Git commit | `{pin['git_commit']}` |",
        f"| Image | `{pin['image']}` |",
        f"| Image digest | `{pin['image_digest']}` |",
        f"| Image created | {pin['image_created']} |",
        f"| Feature list | `{pin['feature_source']}` |",
        f"| Digest observed | {pin['observed']} |",
        "",
        "The image pin is a written reference. The SAML and external-OIDC suites start `target/debug/reference_idp` and do not pull or run that image.",
        "",
        "## How to read a row",
        "",
        "- **interoperated** means a disposable suite talked to the pinned image. No current row uses it.",
        "- **local** means the behavior is implemented and tested on this server, including the Rust reference IdP.",
        "- **absent** means it is not implemented.",
        "",
        "Every row states the difference. An interoperated or local row also cites evidence that is in this repository.",
        "",
        "Unlimited-depth organizations are an intentional product extension. They are not Keycloak's realm organizations.",
        "",
        "## Server features",
        "",
        "These are the features declared in the pinned `Profile.java`, in that file's order.",
        "",
        "| Feature | Keycloak type | Here | Evidence | Difference |",
        "|---|---|---|---|---|",
    ]
    for item in document["rows"]:
        if item["area"] != "server-feature":
            continue
        lines.append(_table_row(item))
    lines += [
        "",
        "## Always-on product areas",
        "",
        "These are product areas that Keycloak provides without a feature flag in that file.",
        "",
        "| Area | Here | Evidence | Difference |",
        "|---|---|---|---|",
    ]
    for item in document["rows"]:
        if item["area"] != "product":
            continue
        evidence = _evidence(item)
        lines.append(
            f"| {item['keycloak']} | {item['status']} | {evidence} | {_cell(item['difference'])} |"
        )
    lines += [
        "",
        "## Re-check",
        "",
        "`python3 scripts/check_keycloak_matrix.py` fails if a pinned feature is missing, a cited file is missing, a row has no difference, or this page drifts from `evidence/COMPAT-01/matrix.json`.",
        "",
    ]
    return "\n".join(lines)


def _evidence(item):
    if not item["evidence"]:
        return ""
    return "<br>".join(f"`{path}`" for path in item["evidence"])


def _cell(text):
    return text.replace("|", "\\|")


def _table_row(item):
    return (
        f"| {item['keycloak']} | {item['kc_type']} | {item['status']} | "
        f"{_evidence(item)} | {_cell(item['difference'])} |"
    )


def problems(document):
    found = []
    pin = document.get("pin")
    if pin != PIN:
        found.append("pin does not match the recorded Keycloak 26.4.2 target")
    if "replacement" not in pin["claim"] or "certification" not in pin["claim"]:
        found.append("pin claim must keep the non-parity statement")
    rows = document.get("rows")
    if not isinstance(rows, list):
        return ["rows must be a list"]
    seen = []
    for item in rows:
        seen.append(item.get("kc_key"))
        status = item.get("status")
        if status not in {"interoperated", "local", "absent"}:
            found.append(f"{item.get('id')} has status {status}")
        if not str(item.get("difference") or "").strip():
            found.append(f"{item.get('id')} has no difference")
        evidence = item.get("evidence") or []
        if status == "absent" and evidence:
            found.append(f"{item.get('id')} is absent but cites evidence")
        if status in {"interoperated", "local"} and not evidence:
            found.append(f"{item.get('id')} cites no evidence")
        for path in evidence:
            if not (ROOT / path).is_file():
                found.append(f"{item.get('id')} missing file {path}")
    feature_keys = [name for name, _, _ in FEATURES]
    listed = [item["kc_key"] for item in rows if item["area"] == "server-feature"]
    if listed != feature_keys:
        found.append("server features are not the pinned Profile.java list in order")
    for name in ("fed_oidc_regression.py", "saml_regression.py"):
        text = (ROOT / "scripts" / name).read_text()
        if "quay.io/keycloak" in text or "keycloak/keycloak" in text:
            found.append(f"{name} still names a Keycloak image")
        if "docker" in text and "keycloak" in text.lower():
            found.append(f"{name} still launches Keycloak")
    rendered = render(document)
    if DOC.read_text() != rendered:
        found.append("docs/KEYCLOAK-COMPATIBILITY.md does not match the inventory")
    return found


def main():
    document = inventory()
    if "--write" in sys.argv:
        MATRIX.parent.mkdir(parents=True, exist_ok=True)
        MATRIX.write_text(json.dumps(document, indent=2) + "\n")
        DOC.write_text(render(document))
    stored = json.loads(MATRIX.read_text())
    if stored != document:
        print("evidence/COMPAT-01/matrix.json does not match the checker inventory", file=sys.stderr)
        return 1
    found = problems(stored)
    if found:
        print("\n".join(found), file=sys.stderr)
        return 1
    counts = {}
    for item in stored["rows"]:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    print(
        f"PASS: Keycloak {PIN['version']} inventory "
        f"interoperated={counts.get('interoperated', 0)} "
        f"local={counts.get('local', 0)} "
        f"absent={counts.get('absent', 0)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
