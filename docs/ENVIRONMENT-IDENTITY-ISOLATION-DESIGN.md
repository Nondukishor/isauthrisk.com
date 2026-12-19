# Environment-level identity isolation design

**Status:** approved mapping (owner confirmation 2026-11-08); implemented and verified across database, upgrade, browser, and protocol runtime suites as of 2026-11-25 (`evidence/ENV-ISO-01/final-verification.json`).  
**Goal:** each workspace environment has its own customer identity directory and authorization graph. The workspace owner must still be able to select and administer each environment.

## Current model traced

- `realms` carry `tenant_id`, `workspace_id`, and `environment` (`backend/migrations/0058_buyer_workspaces_environments.sql`). A workspace can therefore contain multiple realm environments.
- `users`, `organizations`, `memberships`, `roles`, role assignments, groups, and group memberships are keyed by tenant, not realm (`backend/migrations/0001_core.sql`, `0019_groups_composite_roles.sql`). Authorization functions such as `effective_permissions(tenant,user,org)` have no environment parameter.
- Credentials, browser sessions, TOTP/WebAuthn, external identity links, and other user state reference tenant/user. OAuth records carry a realm for the client/flow but reference a tenant/user identity.
- Buyer sign-in chooses an enabled realm for the tenant. Buyer permission checks use tenant-wide organization grants (`backend/crates/identity-api/src/browser.rs`, `buyer.rs`, `console.rs`). This lets the owner operate the workspace, but also means customer directory changes can be seen from every environment.
- The application contains roughly 94 direct SQL references to the shared user/organization/role/membership model across authentication, SCIM, federation, console, and administration handlers. A UI-only filter would not enforce isolation.

## Recommended ownership model

1. **Workspace operator account:** remains workspace-scoped and can list/select environments and manage permitted workspace settings across them. Keep this account/authorization surface distinct from an environment's end-user directory. Do not grant these permissions by trusting a realm ID supplied by the browser.
2. **Environment directory:** users, credentials, sessions, organizations, groups, roles, assignments, memberships, MFA state, external links, and identity-provider user bindings are scoped to exactly one realm/environment. OAuth/protocol data must reference an identity from the same realm as its client/request.
3. **Cross-environment movement:** no implicit sharing or copying. Any future import/sync is an explicit audited operation with its own authorization, preview, and conflict policy.
4. **Tenant/operator infrastructure:** tenant billing, plan state, operator provisioning, and workspace membership remain at their existing scopes unless separately specified; they must not become end-user directory data.

This design preserves the user's workspace chooser and keeps the owner able to administer Dev, Stage, UAT, and Production, while isolating the users and authorization graph configured inside each environment.

## Confirmed legacy-data mapping

Before cutover, choose where existing tenant-wide end-user data belongs. The safest default is:

- Assign existing users, organizations, groups, roles, memberships, and their directory-linked state to the workspace's **Development** environment only.
- Do not clone users or credentials into Stage/UAT/Production. Those environments begin empty and the owner can provision or import data explicitly later.
- Preserve workspace-owner access through a workspace-scoped operator account/permission path, rather than cloning the owner as an end user into each environment.
- Revoke/expire legacy end-user sessions and OAuth grants at cutover, and audit the migration per tenant/workspace. Retain identifiers where possible for historical references; do not silently destroy audit history.

The owner confirmed this mapping on 2026-11-08. It does not delete user rows, but changes which environments can authenticate them. Preserve all rows and audit history; no cloning of identities or credentials.

## Implementation slices after confirmation

1. Inventory all user-linked tables and authorization SQL. Add realm keys and same-realm composite foreign keys for the identity graph and child records; use deferred constraints only where hierarchy creation requires them.
2. Add explicit workspace-operator membership and permission evaluation. Migrate buyer authentication/session claims without accepting untrusted environment selectors.
3. Backfill the chosen legacy mapping transactionally with counts, collision checks, and immutable audit records. Make migration retry-safe and document rollback limits before cutover.
4. Update authorization functions and every Rust query/transaction in browser login, OAuth/OIDC, MFA, SCIM, federation, organizations, users, groups, roles, and buyer APIs.
5. Update Next.js user/organization/role screens and all API calls to use the active environment context. A selected environment label is display context only; server authorization derives tenant and realm ownership from the session and route resource.
6. Add positive and negative disposable-database regressions: same-environment login/admin succeeds; foreign-environment users, roles, memberships, credentials, sessions, tokens, groups, org inheritance, and federation links cannot be read, mutated, or used.

## Cutover and completion gates

- Fresh install and existing-database upgrade preserve row counts and references for the selected mapping.
- Every relevant foreign key prevents cross-environment identity relationships at the database boundary.
- Browser login, session lookup, authorization, and token mint/refresh validate user realm against client/request realm.
- Workspace operators can still switch environments according to workspace permissions; ordinary environment admins cannot cross into another environment.
- Audit history stays queryable and records migration/cutover actions without credentials or tokens.
- Rollback is documented and tested on a disposable database before production data is touched.

## Current implementation slice (2026-11-08)

Migration `0069_environment_identity_scope.sql` scopes users, organizations, roles, memberships, direct/group assignments, groups, role permissions, composites, OAuth grants and consents, CIBA targets, broker links and sessions, recovery actions, and pending owner signups by realm. It adds same-realm constraints, per-environment username/email uniqueness, Development roots for existing realms, a Development-only legacy mapping, a non-secret audit summary per tenant, realm-bound credentials, and expiration/revocation of existing browser sessions and OAuth grants. Workspace operator authority is stored as an explicit role property so an ordinary role with a subscription permission cannot inherit workspace-wide access. Compatibility triggers place legacy inserts in the selected Development realm or derive their realm from the referenced user/parent; the same-realm constraints reject cross-environment references.

Browser authentication passes its requested realm into password verification. Browser authorization and token validation require the user, session, client, and requested realm to agree. A management session may enter another environment in its workspace only with the explicit workspace-operator role; this exception cannot mint end-user OAuth grants in another environment. Browser signup, first broker login, SCIM, LDAP, console invitations, and environment creation now write explicit realm IDs.

## Completion slice (2026-11-10)

Migration `0070_identity_realm_compat_fixes.sql` corrects defects that the first disposable-database runs exposed in 0069 (0069 itself is unchanged, so databases that already applied it upgrade cleanly):

- Realm-deriving insert triggers sorted after the hierarchy guards, so a child organization or group without an explicit realm was rejected. They now run first, and a child group inherits its parent's environment.
- `provision_workspace_team_roles` still used the dropped tenant-wide role-name constraint, which made owner onboarding fail.
- Missing-environment and missing-reference cases raised `not_null_violation` (HTTP 500). They now raise `check_violation` / `foreign_key_violation`, which the API reports as 400 / 404.
- Writes that omit an environment use the tenant's first-created Development realm instead of an arbitrary one.

**Operator scope decision.** 0069 limited the flagged operator role to the project workspace that holds the grant. Role assignments cannot cross environments, so an owner who created a second project workspace was locked out of it permanently. The operator path now covers every project workspace of the same tenant (the buyer account that owns the subscription). It still requires the explicit `workspace_operator` role flag, a root-organization grant and an active membership, and never crosses tenants. Narrowing this to per-workspace operators would need an explicit workspace-membership table and is an owner decision.

Server enforcement added in this slice:

- **Admin console** (`/realms/{realm}/admin-api/*`): every organization named by a request must belong to the route realm, including for the workspace operator. Scopes, user and role listings, organization lifecycle, role grants and revocations are bound to that environment. The dashboard takes its organization scope from this API, so it follows the active environment without client-side filtering.
- **Buyer API**: root-permission checks, user totals, signups, retention and daily-active counts, authentication roles, branding organization targets and organization branding are evaluated in the route realm.
- **Sign-in lookups**: password recovery, passwordless email, LDAP authentication and sync, passkey login start and buyer login resolve accounts inside the request environment. A login name shared by two environments is never resolved arbitrarily.
- **OAuth authorize**: a browser session from another environment of the same tenant is not a login; the browser is redirected to that environment's sign-in. Another tenant's session still receives `invalid_client`.
- **Operator API** (`/v1`): user, role, group and root-organization creation accept an optional `realm_id`. A tenant must have an environment before it can hold directory data.

## Verification and known limits

Passing on disposable PostgreSQL databases, Docker-hosted protocol peers, and real Chromium browser suites (see `evidence/ENV-ISO-01/verification.json` and `evidence/ENV-ISO-01/final-verification.json`):

- `scripts/environment_regression.py --web` (23 API/DB isolation groups, including same-environment and negative cross-environment unaffiliated user checks, plus 60 dashboard Playwright tests, live owner dashboard, and live HTTPS application consent + PKCE + UserInfo).
- `scripts/environment_upgrade_regression.py` (rollback retry safety, row-count preservation, Development-only backfill, cutover session/grant revocation, and workspace-operator vs ordinary-role isolation).
- `scripts/runtime_regression.py` across `--smoke`, `--authz`, `--scim`, `--tokens`, `--oauth`, `--security`, `--clients`, `--session`, `--recovery-codes`, `--fed`, `--console`, `--mfa` (`mfa_browser.py`), `--ext`, `--saml`, `--flows`, `--email-mfa`, `--ldap`, and `--kerberos`.

Known limits:

- Pre-0116 `audit_events` rows without `realm_id` fall back to the actor user's realm or `details->>'realm_id'` in buyer Activity queries, while new inserts populate `audit_events.realm_id` (directly or via `audit_events_a_infer_realm_id`) and `realm_daily_login_failures` (`0116_environment_audit_and_login_metrics.sql`). Legacy `tenant_daily_login_failures` rows before `0116` remain tenant-level only.
- Operator `/v1` writes that omit `realm_id` target the tenant's first-created Development realm; realm-less tenants reject directory writes with HTTP 400.
