# Architecture and current boundaries

- Rust: Axum HTTP, Tokio runtime, SeaORM 2.0 + PostgreSQL, tracing, Redis for bounded caches.
- Bounded contexts: tenants, project workspaces and environments, users/credentials, clients/consents, authentication sessions, protocols/OIDC, federation, authorization, org-hierarchy, audit/events, admin, application themes.
- `tenant` = SaaS billing/isolation boundary; `workspace` = buyer-owned project grouping; `environment` = a realm / issuer and authentication configuration boundary within a workspace; `organization` = arbitrary-depth membership/resource node inside a tenant.
- Each workspace can contain Development, Stage, UAT, and Production environments. Application registrations and sign-in configuration are environment-bound. Environment identity isolation is under implementation in migration 0069, with the approved legacy mapping placing existing directory data in Development only. Until that migration and its API/runtime regressions pass, do not assume the deployed system isolates directory data by environment.
- PostgreSQL adjacency list authoritative; closure table for ancestry queries. Reparent must be atomic and reject cycles and cross-tenant moves; invalidate permission caches by tenant policy version.
- Permission evaluation: deny by default; verify active principal/session, tenant and realm, valid membership, assignment scope, inheritance barriers, resource relationship and policy, with explainable audit-safe decision IDs.
- OAuth 2.0/OIDC: authorization-code+PKCE, exact redirect URI matching, secure refresh token rotation, issuer separation, JWKS rotation, discovery endpoints, safe logout/revocation, conformance tests. Use audited cryptographic libraries; do not invent cryptographic primitives.
- Safety: authenticated admin API, CSRF protection, device/session management, secret encryption at rest, parameterized SQL, WebAuthn, adaptive rate limiting, audit logging, dependency reviews, tenant isolation tests.
- Deliverable strategy: protocol-compliant identity provider first, with clean multi-tenant and N-level organization primitives.

## Organization RBAC semantics

`Local`: role on one org node. `Subtree`: role applies on node and descendants. Membership/inheritance-boundary policies must be explicit. Arbitrary parent membership must never silently grant descendant admin access.

## Planned data entities

`tenants`, `buyer_workspaces`, `realms` (environment records), `organizations`, `org_closure`, `users`, `identities`, `credentials`, `memberships`, `roles`, `permissions`, `role_permissions`, `role_assignments`, `clients`, `authorization_codes`, `sessions`, `refresh_tokens`, `keys`, `audit_events`, `outbox_events`.

Indexes: tenant+parent on organizations, ancestor+descendant on closure, tenant+principal on role assignments, unique realm issuer, hash-indexed one-time code secrets. Avoid plaintext password storage; use vetted password hashing.
