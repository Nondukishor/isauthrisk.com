# Admin REST API

This server exposes a realm-scoped `/admin/realms/{realm_id}/...` REST surface alongside the native `/v1` operator API and `/realms/{realm_id}/admin-api` console API.

Every endpoint enforces strict tenant and realm isolation with zero global-admin bypass for user callers.

## Authentication & Authorization

Every `/admin/realms/{realm_id}/...` request authenticates via one of:
1. **Realm-bound OAuth user access token** (`Authorization: Bearer <token>` issued in `realm_id`, non-transient) that carries the `realm-management` scope and is not DPoP-bound. A client gets the scope only when an administrator assigns a client scope named `realm-management` to it, as Keycloak requires `realm-management` roles in the token. Tokens without it, and sender-constrained tokens (this API does not verify DPoP proofs), get `401`. A token from an impersonation session may read but not write (`403`).
2. **Browser session cookie + CSRF `Origin`** (for Admin Console v2), with the same impersonation rule.
3. **Operator bearer token** (`ADMIN_API_TOKEN`) for infrastructure automation (audited as `actor_kind = 'operator'`).

A user caller needs the endpoint's `admin:*` permission with **realm-wide reach**: held with subtree reach at every root organization of `realm_id` (or `workspace_operator` in the owning tenant). This API names no organization, so an organization-scoped (delegated) administrator is refused here and uses the admin console, which confines them to their reach. Changes to a user (update, delete, reset-password) are also refused (`403`) when the target holds any permission the caller lacks, including through a fine-grained `allow` policy, the same outranking rule the console applies.

Cross-realm tokens, transient brokered sessions, revoked tokens, and unprivileged users are denied (`401`/`403`).

## Supported Endpoints

- `GET/PUT /admin/realms/{realm_id}` (`admin:authentication:manage`)
- `GET/POST /admin/realms/{realm_id}/users` (`admin:users:read` / `admin:users:manage`)
- `GET/PUT/DELETE /admin/realms/{realm_id}/users/{user_id}` (`admin:users:read` / `admin:users:manage`)
- `PUT /admin/realms/{realm_id}/users/{user_id}/reset-password` (`admin:users:manage`, enforced via `security_policy::check_password`)
- `GET /admin/realms/{realm_id}/users/{user_id}/sessions` & `POST /admin/realms/{realm_id}/users/{user_id}/logout` (`admin:sessions:manage`)
- `GET/POST /admin/realms/{realm_id}/groups` & `DELETE /admin/realms/{realm_id}/groups/{group_id}` (`admin:users:read` / `admin:organizations:manage`)
- `GET/POST /admin/realms/{realm_id}/roles` & `DELETE /admin/realms/{realm_id}/roles/{role_name}` (`admin:users:read` / `admin:roles:manage`; `workspace_operator` roles cannot be deleted)
- `GET/POST /admin/realms/{realm_id}/clients` & `PUT/DELETE /admin/realms/{realm_id}/clients/{client_id}` (`admin:authentication:manage`)
- `GET /admin/realms/{realm_id}/identity-provider/instances` & `DELETE .../instances/{alias}` (`admin:authentication:manage`; secrets redacted)
- `GET /admin/realms/{realm_id}/events` (`admin:audit:read`; details redacted via `streams::redact`)
