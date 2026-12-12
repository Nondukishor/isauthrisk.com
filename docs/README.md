# Documentation Index

Welcome to the documentation for **isauthrisk.com**.

## Architecture & Design

- [Architecture Overview](ARCHITECTURE.md) — Core services, bounded contexts, and organization RBAC model
- [Architecture Decisions](ARCHITECTURE-DECISIONS.md) — Key ADRs (PostgreSQL-only backend, stateless session design)
- [Environment Identity Isolation](ENVIRONMENT-IDENTITY-ISOLATION-DESIGN.md) — Multi-environment workspace isolation design
- [Database Migration Policy](MIGRATION-POLICY.md) — Forward-only migration and rolling-update safety rules
- [Hostname & Proxy Configuration](HOSTNAME.md) — Frontend URLs, dynamic backchannel URLs, and trusted proxies

## Protocols & Authentication

- [Authentication Flows & Required Actions](AUTHENTICATION-FLOWS.md) — Policy-driven flows, required actions, first-broker login, and transient users
- [OAuth 2.0 Extensions](OAUTH-EXTENSIONS.md) — PAR, DPoP, Device Grant, CIBA, Token Exchange, `private_key_jwt`, `federated_jwt`, SPIFFE, and Kubernetes SA auth
- [OIDC Back-Channel Logout](BACKCHANNEL-LOGOUT.md) — Back-Channel Logout 1.0 implementation
- [OpenID4VCI](OID4VCI.md) — Verifiable Credential Issuance (`vc+sd-jwt`)
- [Client Scopes & Protocol Mappers](CLIENT-SCOPES.md) — Scopes, mappers, and consent enforcement
- [Client Policies & Named Client Types](CLIENT-POLICIES.md) — Realm-wide client restrictions and reusable client templates
- [Password Policy](PASSWORD-POLICY.md) — Complexity rules, reuse history, and breached-password screening
- [Passwordless Email Sign-In](PASSWORDLESS.md) — One-time email code authentication

## Federation & Provisioning

- [SAML Identity Provider](SAML-IDP.md) — SAML 2.0 IdP configuration and flows
- [SAML XML Signature Runtime](SAML-RUNTIME.md) — `xmlsec1` verification requirements and reference IdP testing
- [LDAP Federation](LDAP-FEDERATION.md) — Read-only LDAPS synchronization
- [Kerberos / SPNEGO](KERBEROS.md) — HTTP Negotiate authentication
- [Social Connections](SOCIAL-CONNECTIONS.md) — External social OAuth 2.0 identity providers
- [SCIM 2.0 Provisioning](SCIM.md) — User provisioning API

## APIs, Consoles & Customization

- [Admin REST API](ADMIN-API.md) — Realm-scoped `/admin/realms/{realm_id}/...` management endpoints
- [Account Management REST API](ACCOUNT-API.md) — Self-service `/realms/{realm}/account` API
- [Account Console](ACCOUNT-CONSOLE.md) — Browser self-service account console
- [Admin & Account Web Consoles](ADMIN-CONSOLES.md) — Console architecture and organization-scoped permissions
- [Administrator Impersonation](IMPERSONATION.md) — Audited read-only user impersonation
- [Next.js Browser Frontend](FRONTEND.md) — Dashboard and landing app architecture and security boundaries
- [Shared UI Theme](SHARED-UI-THEME.md) — Design tokens and shared component library
- [Installable Login Themes](THEMES.md) — Declarative login theme packages and Quick Theme visual editor
- [Email Templates & Providers](EMAIL-TEMPLATES.md) — Per-tenant email templates and SMTP configuration
- [Custom Profile Attributes](USER-METADATA.md) — `user_metadata` and `app_metadata`

## Extensibility & Automation

- [Code Actions (WebAssembly)](ACTIONS.md) — Reviewed, sandboxed WASM authenticators and claim mappers
- [Extensibility Hooks](HOOKS.md) — Event webhooks and signing
- [Event Streams & Log Sinks](EVENT-STREAMS.md) — Audit event streaming and redaction
- [Lifecycle Workflows](WORKFLOWS.md) — Declarative user lifecycle automation
- [Developer Tools (CLI, MCP & Plugin)](DEVELOPER-TOOLS.md) — CLI commands, MCP server, and AI agent integration
- [Billing Integration](PADDLE-BILLING.md) — Paddle subscription billing integration

## Security & Operations

- [Security Status](SECURITY-STATUS.md) — Current verification scope and known limitations
- [Threat Model](THREAT-MODEL.md) — Trust boundaries, mitigations, and residual risks
- [HTTP Rate Limiting](RATE-LIMITING.md) — PostgreSQL-backed per-IP and global HTTP rate limits
- [Tamper-Evident Audit Integrity](AUDIT-INTEGRITY.md) — Per-tenant SHA-256 audit hash chaining, Ed25519 signed checkpoints, and protocol audit coverage
- [Observability & Monitoring](OBSERVABILITY.md) — Grafana, Prometheus, Loki, Tempo, OpenTelemetry, and MDC logging
- [Operations Runbook](OPERATIONS-RUNBOOK.md) — Key management, backup/restore, and HA recovery
- [Release Checklist](RELEASE-CHECKLIST.md) — Release readiness verification gates
