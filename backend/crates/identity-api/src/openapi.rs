//! OpenAPI document for the JSON, protocol, and provisioning APIs.
use serde_json::{Value, json};

pub(super) fn document() -> Value {
    let mut paths = serde_json::Map::new();
    paths.insert("/health".into(), json!({"get": op("health", "Liveness", "Returns the text ok.", 200, "ok", Some(json!({"type":"string","example":"ok"})))}));
    paths.insert("/v1/public/onboarding".into(), json!({"post": body_op("onboarding", "Create a workspace", "Public signup creates a tenant, realm, root organization, and owner with organization-scoped administration. Email verification is required before workspace APIs are available. SMTP must be configured. Five signup attempts per email fingerprint are allowed per hour. The selected package is stored as a request only; it does not create billing or entitlements.", "", obj(&[("plan", json!({"type":"string","enum":["free","essentials","professional","enterprise"]})), ("workspace_name", json!({"type":"string","maxLength":100})), ("owner_name", json!({"type":"string","maxLength":100})), ("email", json!({"type":"string","format":"email","maxLength":254})), ("password", json!({"type":"string","format":"password","minLength":12,"maxLength":1024})), ("password_confirm", json!({"type":"string","format":"password","minLength":12,"maxLength":1024}))], &["plan","workspace_name","owner_name","email","password","password_confirm"]), 202, "Verification email sent", obj(&[("realm_id", uuid())], &["realm_id"]))}));
    paths.insert("/buyer-api/workspaces".into(), json!({"get": secured_get("buyer workspaces", "List the signed-in buyer's project workspaces", "Requires a valid browser session and tenant-scoped subscription read permission. Returns enabled workspaces and their environments only from the tenant bound to that session. No client credentials are returned.", "browserSession", 200, obj(&[("tenant", json!({"type":"string"})), ("workspaces", json!({"type":"array","items":obj(&[("id",uuid()),("name",json!({"type":"string"})),("environments",json!({"type":"array","items":obj(&[("id",uuid()),("name",json!({"type":"string"})),("environment",json!({"type":"string","enum":["development","staging","uat","production"]})),("applications",json!({"type":"integer"}))], &["id","name","environment","applications"])}))], &["id","name","environments"])}))], &["tenant","workspaces"]))}));
    paths.insert("/realms/{realm_id}/buyer-api/workspaces".into(), json!({"post": body_op("buyer workspaces", "Create a project workspace", "Creates a workspace with an isolated Development environment. Requires same-origin browser session, tenant-root subscription read, and workspace management permission.", "browserSession", obj(&[("name",json!({"type":"string","minLength":2,"maxLength":100}))], &["name"]), 201, "Workspace created", obj(&[("id",uuid()),("name",json!({"type":"string"})),("environments",json!({"type":"array"}))], &["id","name","environments"]))}));
    paths.insert("/realms/{realm_id}/buyer-api/workspaces/{workspace_id}/environments".into(), json!({"post": body_op("buyer workspaces", "Add an environment", "Creates an isolated OIDC realm under the current workspace. Supported environments are Development, Stage, UAT, and Production. Production requires admin:environments:promote. Requires the current realm to belong to the target workspace and tenant.", "browserSession", obj(&[("environment",json!({"type":"string","enum":["development","staging","uat","production"]}))], &["environment"]), 201, "Environment created", obj(&[("id",uuid()),("name",json!({"type":"string"})),("environment",json!({"type":"string"})),("applications",json!({"type":"integer"}))], &["id","name","environment","applications"]))}));
    paths.insert("/realms/{realm_id}/buyer-api/checkout".into(), json!({"post": body_op("buyer billing", "Start Paddle checkout", "Browser-session owner only. Server creates a tenant-bound transaction for Essentials or Professional using configured Paddle catalog IDs. Checkout stays disabled unless PADDLE_CHECKOUT_ENABLED=true. This does not unlock entitlements; sandbox and paid-feature policy must be verified before enabling.", "browserSession", obj(&[("plan", json!({"type":"string","enum":["essentials","professional"]}))], &["plan"]), 200, "Checkout created", obj(&[("checkout_url", json!({"type":"string","format":"uri"})), ("plan", json!({"type":"string"}))], &["checkout_url","plan"]))}));
    paths.insert("/realms/{realm_id}/buyer-api/activity-summary".into(), json!({"get": secured_get("buyer activity", "Get workspace activity totals", "Requires a browser session with tenant-root audit read permission. Returns tenant-scoped account, application, enabled API-client, and buyer-managed connection counts. This model does not have a separate API resource-server registry; api_clients counts enabled OAuth applications.", "browserSession", 200, obj(&[("users", json!({"type":"integer"})), ("applications", json!({"type":"integer"})), ("api_clients", json!({"type":"integer"})), ("connections", json!({"type":"integer"}))], &["users","applications","api_clients","connections"]))}));
    paths.insert("/realms/{realm_id}/buyer-api/activity-analytics".into(), json!({"get": secured_get("buyer activity", "Get workspace activity charts", "Requires a browser session with tenant-root audit read permission. Returns UTC daily active users, signups, failed password logins, and D1/D7 cohort retention for the last 30 days. Signup and failed-login history starts at migration 0056; existing user creation times are not fabricated.", "browserSession", 200, obj(&[("daily", json!({"type":"array","items":obj(&[("day", json!({"type":"string","format":"date"})),("daily_active_users",json!({"type":"integer"})),("signups",json!({"type":"integer"})),("failed_logins",json!({"type":"integer"}))], &["day","daily_active_users","signups","failed_logins"])})),("retention",json!({"type":"array","items":obj(&[("cohort",json!({"type":"string","format":"date"})),("signups",json!({"type":"integer"})),("day_1_percent",json!({"type":["number","null"]})),("day_7_percent",json!({"type":["number","null"]}))], &["cohort","signups","day_1_percent","day_7_percent"])}))], &["daily","retention"]))}));
    paths.insert("/v1/webhooks/paddle".into(), json!({"post": op("buyer billing", "Receive Paddle webhook", "Verifies Paddle-Signature against the raw body and timestamp before processing. Configured notification events are transaction.completed, subscription.updated, and subscription.canceled. Duplicate event IDs are idempotent. Only a matching completed transaction can update a subscription plan.", 204, "Accepted", None)}));
    paths.insert("/v1/public/onboarding/resend".into(), json!({"post": body_op("resend onboarding verification", "Resend owner verification", "Reissues a verification link for a pending owner signup. The response does not disclose whether the address has a pending signup. A resend invalidates previous verification links and shares the five-per-hour abuse limit.", "", obj(&[("email", json!({"type":"string","format":"email","maxLength":254}))], &["email"]), 202, "Request accepted", obj(&[("accepted", json!({"type":"boolean"}))], &["accepted"]))}));
    paths.insert("/v1/tenants".into(), json!({"post": body_op("fixture", "Create tenant", "Slug is 2-100 characters: lowercase letters, digits and hyphen.", "operatorBearer", obj(&[("slug", json!({"type":"string"}))], &["slug"]), 201, "Created", obj(&[("id", uuid()), ("slug", json!({"type":"string"}))], &["id","slug"]))}));
    paths.insert("/v1/tenants/{tenant_id}/provisioning-tokens".into(), json!({
        "get": secured_get("provisioning", "List tenant provisioning tokens", "Lists non-secret metadata for tenant-scoped provisioning tokens.", "operatorBearer", 200, json!({"type":"array","items":{"type":"object"}})),
        "post": body_op("provisioning", "Create tenant provisioning token", "Mints a scoped, expiring tenant provisioning token (`ist_prov_*`). Secret returned once.", "operatorBearer", obj(&[("name", json!({"type":"string","maxLength":128})), ("scopes", json!({"type":"array","items":{"type":"string"}})), ("expires_in_seconds", json!({"type":"integer","minimum":60,"maximum":31536000}))], &["name","scopes"]), 201, "Created", obj(&[("id", uuid()), ("tenant_id", uuid()), ("token", json!({"type":"string"})), ("token_prefix", json!({"type":"string"}))], &["id","tenant_id","token","token_prefix"]))
    }));
    paths.insert("/realms/{realm_id}/buyer-api/provisioning-tokens".into(), json!({
        "get": secured_get("buyer provisioning", "List tenant provisioning tokens (self-service)", "Browser-session workspace owner endpoint for listing tenant provisioning tokens.", "browserSession", 200, json!({"type":"array","items":{"type":"object"}})),
        "post": body_op("buyer provisioning", "Create tenant provisioning token (self-service)", "Mints a scoped provisioning token for the signed-in owner's tenant.", "browserSession", obj(&[("name", json!({"type":"string","maxLength":128})), ("scopes", json!({"type":"array","items":{"type":"string"}}))], &["name","scopes"]), 201, "Created", obj(&[("id", uuid()), ("token", json!({"type":"string"}))], &["id","token"]))
    }));
    paths.insert("/realms/{realm_id}/scim/v2/Groups".into(), json!({
        "get": secured_get("scim", "List SCIM 2.0 Groups", "Lists realm groups with optional displayName eq/sw/co filter.", "operatorBearer", 200, json!({"type":"object"})),
        "post": body_op("scim", "Create SCIM 2.0 Group", "Creates a group and optional initial members in the realm.", "operatorBearer", obj(&[("schemas", json!({"type":"array","items":{"type":"string"}})), ("displayName", json!({"type":"string"}))], &["schemas","displayName"]), 201, "Created", json!({"type":"object"}))
    }));
    paths.insert("/realms/{realm_id}/broker/{alias}/backchannel-logout".into(), json!({
        "post": op("federation", "Upstream OIDC Back-Channel Logout 1.0", "Verifies upstream logout_token JWT against provider JWKS, enforces absence of nonce and presence of backchannel-logout event, and revokes matching local sessions.", 200, "Logged out", None)
    }));
    paths.insert("/v1/realms".into(), json!({"post": body_op("fixture", "Create realm", "Name is 2-100 characters: ASCII letters, digits, hyphen and underscore.", "operatorBearer", obj(&[("tenant_id", uuid()), ("name", json!({"type":"string"}))], &["tenant_id","name"]), 201, "Created", obj(&[("id", uuid()), ("tenant_id", uuid()), ("name", json!({"type":"string"})), ("enabled", json!({"type":"boolean"}))], &["id","tenant_id","name","enabled"]))}));
    paths.insert("/v1/users".into(), json!({"post": body_op("fixture", "Create user", "Username is 1-200 characters. The account is enabled.", "operatorBearer", obj(&[("tenant_id", uuid()), ("username", json!({"type":"string"}))], &["tenant_id","username"]), 201, "Created", obj(&[("id", uuid()), ("tenant_id", uuid()), ("username", json!({"type":"string"})), ("enabled", json!({"type":"boolean"}))], &["id","tenant_id","username","enabled"]))}));
    paths.insert("/v1/credentials/password".into(), json!({"post": body_op("fixture", "Set password", "Password is 12-1024 bytes. The previous sessions for that user are deleted. The password is not returned.", "operatorBearer", obj(&[("tenant_id", uuid()), ("user_id", uuid()), ("password", json!({"type":"string","format":"password","minLength":12,"maxLength":1024}))], &["tenant_id","user_id","password"]), 204, "Stored", Value::Null)}));
    paths.insert("/v1/clients".into(), json!({"post": body_op("fixture", "Register client", "Redirect URIs are exact https URLs. A confidential client is returned with client_secret once. CIBA requires a confidential client.", "operatorBearer", client_request(), 201, "Created", client_response())}));
    paths.insert("/v1/organizations".into(), json!({"post": body_op("fixture", "Create organization", "parent_id is omitted for a root organization.", "operatorBearer", obj(&[("tenant_id", uuid()), ("parent_id", uuid()), ("name", json!({"type":"string"}))], &["tenant_id","name"]), 201, "Created", obj(&[("id", uuid()), ("tenant_id", uuid()), ("parent_id", uuid()), ("name", json!({"type":"string"}))], &["id","tenant_id","name"]))}));
    paths.insert("/v1/organizations/{id}/move".into(), json!({"post": path_body("fixture", "Move organization", "The database rejects a cycle or a cross-tenant parent.", "operatorBearer", &[("id","Organization id")], obj(&[("tenant_id", uuid()), ("parent_id", uuid())], &["tenant_id"]), 204, "Moved")}));
    paths.insert("/v1/memberships".into(), json!({"post": body_op("fixture", "Add membership", "The user must belong to the same tenant as the organization.", "operatorBearer", obj(&[("tenant_id", uuid()), ("user_id", uuid()), ("organization_id", uuid())], &["tenant_id","user_id","organization_id"]), 201, "Created", Value::Null)}));
    paths.insert("/v1/roles".into(), json!({"post": body_op("access", "Create role", "permissions is the set of permission names carried by the role.", "operatorBearer", obj(&[("tenant_id", uuid()), ("name", json!({"type":"string"})), ("permissions", json!({"type":"array","items":{"type":"string"}}))], &["tenant_id","name","permissions"]), 201, "Created", obj(&[("id", uuid()), ("tenant_id", uuid()), ("name", json!({"type":"string"})), ("permissions", json!({"type":"array","items":{"type":"string"}}))], &["id","tenant_id","name","permissions"]))}));
    paths.insert("/v1/role-assignments".into(), json!({"post": body_op("access", "Assign role", "scope is local or subtree. The user must already be a member of the organization.", "operatorBearer", assignment(), 201, "Created", Value::Null)}));
    paths.insert("/v1/authorization/check".into(), json!({"post": body_op("access", "Check permission", "Resolves direct, group and composite grants.", "operatorBearer", obj(&[("tenant_id", uuid()), ("user_id", uuid()), ("organization_id", uuid()), ("permission", json!({"type":"string"}))], &["tenant_id","user_id","organization_id","permission"]), 200, "Decision", obj(&[("allowed", json!({"type":"boolean"}))], &["allowed"]))}));
    paths.insert("/v1/groups".into(), json!({"post": body_op("access", "Create group", "parent_id is omitted for a root group.", "operatorBearer", obj(&[("tenant_id", uuid()), ("parent_id", uuid()), ("name", json!({"type":"string"}))], &["tenant_id","name"]), 201, "Created", obj(&[("id", uuid()), ("tenant_id", uuid()), ("parent_id", uuid()), ("name", json!({"type":"string"}))], &["id","tenant_id","name"]))}));
    paths.insert("/v1/groups/{id}/move".into(), json!({"post": path_body("access", "Move group", "The database rejects a cycle or a cross-tenant parent.", "operatorBearer", &[("id","Group id")], obj(&[("tenant_id", uuid()), ("parent_id", uuid())], &["tenant_id"]), 204, "Moved")}));
    paths.insert("/v1/group-members".into(), json!({
        "post": body_op("access", "Add group member", "The user and the group must belong to the same tenant.", "operatorBearer", group_member(), 201, "Created", Value::Null),
        "delete": body_op("access", "Remove group member", "Removes one membership. A missing row still returns 204.", "operatorBearer", group_member(), 204, "Removed", Value::Null)
    }));
    paths.insert("/v1/group-role-assignments".into(), json!({"post": body_op("access", "Assign role to group", "scope is local or subtree.", "operatorBearer", obj(&[("tenant_id", uuid()), ("group_id", uuid()), ("role_id", uuid()), ("organization_id", uuid()), ("scope", scope())], &["tenant_id","group_id","role_id","organization_id","scope"]), 201, "Created", Value::Null)}));
    paths.insert("/v1/role-composites".into(), json!({"post": body_op("access", "Add composite role", "The database rejects a self-reference or a cycle.", "operatorBearer", obj(&[("tenant_id", uuid()), ("role_id", uuid()), ("child_role_id", uuid())], &["tenant_id","role_id","child_role_id"]), 201, "Created", Value::Null)}));
    paths.insert("/v1/tenants/{tenant_id}/users/{user_id}/effective-permissions".into(), json!({
        "get": {
            "tags": ["access"],
            "summary": "List effective permissions",
            "description": "Includes permissions held through groups and composite roles.",
            "security": [{"operatorBearer": []}],
            "parameters": [
                param("tenant_id", "path", "Tenant id", true),
                param("user_id", "path", "User id", true),
                param("organization_id", "query", "Organization whose grants are evaluated", true)
            ],
            "responses": responses(200, "Permissions", Some(effective_response()))
        }
    }));
    paths.insert("/v1/login".into(), json!({"post": body_op("session", "Password login", "On success token_type is Bearer and access_token is a session. If TOTP is already enabled, token_type is MFAChallenge and access_token is a one-time challenge for POST /v1/mfa/totp/verify-login. A wrong password is 401 with the same body as an unknown user.", "", obj(&[("tenant_id", uuid()), ("username", json!({"type":"string"})), ("password", json!({"type":"string","format":"password"}))], &["tenant_id","username","password"]), 200, "Session or MFA challenge", session_token())}));
    paths.insert("/v1/me".into(), json!({"get": secured_get("session", "Current session", "Returns the tenant and user for a live session bearer.", "sessionBearer", 200, obj(&[("tenant_id", uuid()), ("user_id", uuid())], &["tenant_id","user_id"]))}));
    paths.insert("/v1/logout".into(), json!({"post": secured_get("session", "Log out this session", "Deletes the session that presented the bearer.", "sessionBearer", 204, Value::Null)}));
    paths.insert("/v1/sessions".into(), json!({"get": secured_get("session", "List sessions", "At most 100 live sessions for the caller. current marks the bearer that was presented.", "sessionBearer", 200, session_list())}));
    paths.insert(
        "/v1/sessions/{id}".into(),
        json!({"delete": {
            "tags": ["session"],
            "summary": "Revoke one session",
            "description": "Revoke the identified session belonging to the caller. A session can only be revoked by its owner.",
            "security": [{"sessionBearer": []}],
            "parameters": [param("id", "path", "Session id", true)],
            "responses": responses(204, "Revoked", None)
        }}),
    );
    paths.insert("/v1/sessions/revoke-all".into(), json!({"post": secured_get("session", "Revoke every session", "Deletes all live sessions for the caller, including the one making the call.", "sessionBearer", 204, Value::Null)}));
    paths.insert("/v1/mfa/totp/setup".into(), json!({"post": secured_get("session", "Start TOTP enrollment", "Returns a new base32 secret. Confirm it before treating MFA as enabled. Do not store the secret in logs.", "sessionBearer", 200, obj(&[("secret_base32", json!({"type":"string"})), ("message", json!({"type":"string"}))], &["secret_base32","message"]))}));
    paths.insert("/v1/mfa/totp/confirm".into(), json!({"post": body_op("session", "Confirm TOTP", "Requires the session bearer from login. A valid code enables TOTP and deletes existing sessions.", "sessionBearer", obj(&[("code", json!({"type":"string","minLength":6,"maxLength":6}))], &["code"]), 204, "Enabled", Value::Null)}));
    paths.insert("/v1/mfa/totp/verify-login".into(), json!({"post": body_op("session", "Finish MFA login", "challenge is the access_token from a login response whose token_type is MFAChallenge.", "", obj(&[("challenge", json!({"type":"string"})), ("code", json!({"type":"string"}))], &["challenge","code"]), 200, "Session", session_token())}));
    paths.insert("/v1/ops/metrics".into(), json!({"get": secured_get("operations", "Process metrics", "Prometheus text. A user session is rejected. Counters reset when the process restarts.", "operatorBearer", 200, json!({"type":"string"}))}));
    paths.insert("/v1/ops/retention".into(), json!({"post": secured_get("operations", "Delete expired protocol rows", "Deletes device, PAR, logout and DPoP rows whose expiry is more than 60 seconds in the past. Sessions, tokens and audit rows are kept.", "operatorBearer", 200, obj(&[("removed", json!({"type":"integer"}))], &["removed"]))}));
    for (path, method, tag, summary, description, security, content_type) in [
        (
            "/v1/login/negotiate",
            "post",
            "federation",
            "Kerberos/SPNEGO login",
            "Send the SPNEGO Negotiate token in the Authorization header. Requires server-side Kerberos configuration; a successful response creates a user session.",
            None,
            None,
        ),
        (
            "/v1/identity-providers",
            "post",
            "federation",
            "Create identity provider",
            "Register a provider configuration. Provider-specific fields are validated by the provider type. This configures a provider; it does not itself authenticate a user.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/identity-links",
            "post",
            "federation",
            "Link external identity",
            "Operator-authenticated explicit link using realm_id, alias, tenant_id, user_id, issuer, and external_sub. Provider issuer and tenant are checked; the API does not auto-link by email.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/kerberos-links",
            "post",
            "federation",
            "Link Kerberos identity",
            "Associate a Kerberos principal with a local identity. Requires the operator bearer and configured Kerberos support.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/identity-providers",
            "get",
            "federation",
            "List identity providers",
            "List provider configurations registered for the realm.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/v1/realms/{realm_id}/identity-providers/{alias}",
            "patch",
            "federation",
            "Enable or disable identity provider",
            "Update the enabled state of the provider identified by alias.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/identity-providers/{alias}",
            "delete",
            "federation",
            "Delete identity provider",
            "Delete the provider configuration identified by alias.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/v1/realms/{realm_id}/identity-providers/{alias}/ldap/sync",
            "post",
            "federation",
            "Synchronize LDAP users",
            "Run a configured LDAP synchronization for this realm and provider. Requires a valid LDAP endpoint and TLS configuration.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/required-actions",
            "post",
            "flows",
            "Assign required action",
            "Assign an action such as email verification or password update to a user. The action is enforced before that user receives a grant.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/tenants/{tenant_id}/users/{user_id}/required-actions",
            "get",
            "flows",
            "List user required actions",
            "List pending required actions for the user.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/v1/tenants/{tenant_id}/users/{user_id}/profile",
            "put",
            "flows",
            "Update user profile",
            "Replace the managed user profile fields. Directory-managed fields cannot be changed through this endpoint.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/tenants/{tenant_id}/users/{user_id}/metadata",
            "get",
            "flows",
            "Get user metadata",
            "Read user_metadata and app_metadata for a user.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/v1/tenants/{tenant_id}/users/{user_id}/metadata",
            "put",
            "flows",
            "Update user metadata",
            "Replace user_metadata and/or app_metadata for a user.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/authentication-policy",
            "get",
            "flows",
            "Get authentication policy",
            "Read the realm authentication-flow policy.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/v1/realms/{realm_id}/authentication-policy",
            "put",
            "flows",
            "Replace authentication policy",
            "Replace the realm authentication-flow policy. Invalid or unsupported policy values are rejected.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/exchange-permissions",
            "post",
            "oauth",
            "Allow token exchange",
            "Allow the configured source and target clients to exchange tokens within this realm. This does not enable impersonation or arbitrary scope expansion.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/exchange-permissions/{source}/{target}",
            "delete",
            "oauth",
            "Revoke token-exchange permission",
            "Remove the exchange permission for the source and target client identifiers.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/v1/realms/{realm_id}/client-scopes",
            "get",
            "clients",
            "List client scopes",
            "List the realm's client scopes by id and name, including the built-in openid and account scopes.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/v1/realms/{realm_id}/client-scopes",
            "post",
            "clients",
            "Create client scope",
            "Create a realm client scope. The JSON body contains the scope name and configuration.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/client-scopes/{scope_id}/mappers",
            "post",
            "clients",
            "Add protocol mapper",
            "Add a protocol mapper to a client scope. Mapper configuration determines which validated user or client attributes become token claims.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/client-scopes/{scope_id}/policies",
            "post",
            "clients",
            "Add client-scope policy",
            "Add a policy controlling when the client scope is available to a client.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/clients/{client_id}/scopes",
            "post",
            "clients",
            "Assign client scope",
            "Assign a client scope to the client. Include the assignment mode and scope identifier in the JSON body.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/clients/{client_id}/role-mappings",
            "post",
            "clients",
            "Map client role",
            "Map a role to the client for protocol claim generation. The role and client must belong to this realm.",
            Some("operatorBearer"),
            Some("application/json"),
        ),
        (
            "/v1/realms/{realm_id}/signing-keys/rotate",
            "post",
            "oidc",
            "Rotate realm signing key",
            "Create a new active RS256 signing key and retain the prior key during its published overlap window.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/v1/delegated/role-assignments",
            "post",
            "access",
            "Delegate role assignment",
            "Create a role assignment within the signed-in user's delegated organization scope. The target user must satisfy tenant, membership, and delegation constraints.",
            Some("sessionBearer"),
            Some("application/json"),
        ),
        (
            "/v1/passkeys/register/start",
            "post",
            "session",
            "Start passkey registration",
            "Begin WebAuthn credential registration for the session user. Send no request body. Requires a session with loa:2 created within the last five minutes; the ceremony is bound to this session and the user's current authentication epoch.",
            Some("sessionBearer"),
            None,
        ),
        (
            "/v1/passkeys/register/finish",
            "post",
            "session",
            "Finish passkey registration",
            "Submit the browser credential-creation response for server-side origin, RP ID, challenge, and signature verification. The same recent loa:2 session that started registration must complete it.",
            Some("sessionBearer"),
            Some("application/json"),
        ),
        (
            "/v1/passkeys/login/start",
            "post",
            "session",
            "Start passkey login",
            "Begin WebAuthn authentication for the supplied tenant and username. The response contains browser credential-request options.",
            None,
            Some("application/json"),
        ),
        (
            "/v1/passkeys/login/finish",
            "post",
            "session",
            "Finish passkey login",
            "Submit the browser assertion for verification. A successful response creates a user session; the ceremony is single use.",
            None,
            Some("application/json"),
        ),
        (
            "/browser/passkeys/login/finish",
            "post",
            "session",
            "Finish browser passkey login",
            "Browser-only WebAuthn completion. Requires same-origin request and sets an HttpOnly identity_session cookie instead of returning the bearer token.",
            None,
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/account-api",
            "get",
            "account",
            "Read account",
            "Return the current user's account view. Authenticates with the HttpOnly identity_session cookie from browser login.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/account-api/profile",
            "put",
            "account",
            "Update account profile",
            "Update the signed-in user's editable profile. Requires the browser session cookie and a same-origin request.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/account-api/metadata",
            "put",
            "account",
            "Update account metadata",
            "Replace the signed-in user's user_metadata object. Refuses app_metadata.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/account-api/password",
            "post",
            "account",
            "Change account password",
            "Change the current user's password. Requires the browser session cookie, same-origin request, and the current password.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/account-api/totp",
            "post",
            "account",
            "Start account TOTP enrollment",
            "Start TOTP enrollment for the signed-in user. Confirm the returned secret through the TOTP confirmation endpoint before relying on MFA.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/account-api/sessions",
            "get",
            "account",
            "List account sessions",
            "List sessions belonging to the signed-in user.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/account-api/sessions/{id}",
            "delete",
            "account",
            "End account session",
            "Revoke one session belonging to the signed-in user.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/account-api/linked-accounts/{alias}",
            "delete",
            "account",
            "Unlink identity provider",
            "Unlink the specified external provider account from the signed-in user. Requires same-origin browser session.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/account-api/passkeys/{id}",
            "delete",
            "account",
            "Remove passkey",
            "Remove one passkey belonging to the signed-in user.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/admin-api/scopes",
            "get",
            "admin-console",
            "List administrative scopes",
            "List organization-scoped administration permissions available to this signed-in administrator.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/organizations",
            "get",
            "admin-console",
            "List organizations",
            "List organizations visible within the administrator's delegated scope.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users",
            "get",
            "admin-console",
            "List organization users",
            "List users visible in this organization. Supports the admin console's search query.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users",
            "post",
            "admin-console",
            "Invite organization user",
            "Create a tenant-local user in the selected organization. The user receives a verification link and cannot sign in until the address is verified. Requires same-origin browser session and delegated user-administration permission.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}",
            "get",
            "admin-console",
            "Read organization user",
            "Read user details when the administrator has permission for this organization.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/metadata",
            "put",
            "admin-console",
            "Update user and application metadata",
            "Replace user_metadata and/or app_metadata for a user within administrative reach.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/enabled",
            "put",
            "admin-console",
            "Set user enabled state",
            "Set whether the organization user can authenticate. Requires same-origin request and delegated user-administration permission.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/required-actions",
            "post",
            "admin-console",
            "Require user action",
            "Assign a required action to an organization user. The action is enforced before a grant is issued.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/users/{user_id}/sessions",
            "delete",
            "admin-console",
            "End user sessions",
            "Revoke all sessions for this organization user.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/admin-api/orgs/{org_id}/roles",
            "get",
            "admin-console",
            "List assignable roles",
            "List roles that this administrator may assign within the organization.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/admin-api/role-assignments",
            "post",
            "admin-console",
            "Grant organization role",
            "Create a role assignment within the administrator's delegated scope.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/admin-api/role-assignments/{id}",
            "delete",
            "admin-console",
            "Revoke organization role",
            "Remove the specified role assignment if it is within the administrator's delegated scope.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/.well-known/openid-configuration",
            "get",
            "oidc",
            "OpenID Connect discovery",
            "Return this realm's issuer, supported endpoints, signing algorithms, and protocol capabilities. No authentication required.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/certs",
            "get",
            "oidc",
            "JSON Web Key Set",
            "Return public signing keys for validating this realm's ID and access tokens. Never contains private keys.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/userinfo",
            "get",
            "oidc",
            "OpenID Connect UserInfo",
            "Return claims for the subject identified by a valid access token. Send the token as Authorization: Bearer or use the DPoP scheme for a DPoP-bound token.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/userinfo",
            "post",
            "oidc",
            "OpenID Connect UserInfo",
            "Same response and token validation as GET UserInfo; accepts the access token using the protocol form body.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/auth",
            "get",
            "oauth",
            "Authorize client",
            "Start the authorization-code flow. Use an exactly registered redirect_uri, state, nonce, and PKCE S256 challenge. Browser authentication and consent may redirect before returning a code.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/token",
            "post",
            "oauth",
            "Exchange token grant",
            "Submit an application/x-www-form-urlencoded OAuth grant. Supports the implemented authorization_code, refresh_token, device_code, token-exchange, and CIBA polling profiles; client authentication and exact redirect/PKCE checks apply.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/ext/par/request",
            "post",
            "oauth",
            "Push authorization request",
            "Submit authorization parameters as application/x-www-form-urlencoded. A confidential client receives a short-lived request_uri for the authorization endpoint.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/revoke",
            "post",
            "oauth",
            "Revoke token",
            "Submit a token and optional token_type_hint as an OAuth form. Authenticate the owning client; revocation is idempotent.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/token/introspect",
            "post",
            "oauth",
            "Introspect token",
            "Submit token and optional token_type_hint as an OAuth form. Requires authentication as the owning confidential client; tokens owned by another client are reported inactive.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/auth/device",
            "post",
            "oauth",
            "Start device authorization",
            "Start the device-authorization grant for an enabled client using application/x-www-form-urlencoded client authentication.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/ext/ciba/auth",
            "post",
            "oauth",
            "Start CIBA authentication",
            "Start a CIBA authentication request for an enabled confidential client. This local profile requires browser approval and password plus TOTP; it does not provide push or ping modes.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/logout",
            "get",
            "oauth",
            "RP-initiated logout",
            "Start consent-aware logout for the exact active session identified by the logout token hint. May redirect to the registered post-logout URI.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/protocol/openid-connect/logout",
            "post",
            "oauth",
            "Submit logout decision",
            "Submit the browser logout confirmation. Cookie and CSRF/origin checks apply.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/scim/v2/ServiceProviderConfig",
            "get",
            "scim",
            "SCIM service provider configuration",
            "Return supported SCIM capabilities and authentication requirements.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/realms/{realm_id}/scim/v2/ResourceTypes",
            "get",
            "scim",
            "List SCIM resource types",
            "Return supported SCIM resource types.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/realms/{realm_id}/scim/v2/Schemas",
            "get",
            "scim",
            "List SCIM schemas",
            "Return the User and supported SCIM schema definitions.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/realms/{realm_id}/scim/v2/Users",
            "get",
            "scim",
            "List SCIM users",
            "List users using SCIM filter, startIndex, and count query parameters.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/realms/{realm_id}/scim/v2/Users",
            "post",
            "scim",
            "Create SCIM user",
            "Create a user from a SCIM User resource. The response includes the created resource and location.",
            Some("operatorBearer"),
            Some("application/scim+json"),
        ),
        (
            "/realms/{realm_id}/scim/v2/Users/{user_id}",
            "get",
            "scim",
            "Read SCIM user",
            "Read one user by SCIM resource identifier.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/realms/{realm_id}/scim/v2/Users/{user_id}",
            "put",
            "scim",
            "Replace SCIM user",
            "Replace writable user attributes. Tenant and realm boundaries are enforced.",
            Some("operatorBearer"),
            Some("application/scim+json"),
        ),
        (
            "/realms/{realm_id}/scim/v2/Users/{user_id}",
            "patch",
            "scim",
            "Patch SCIM user",
            "Apply SCIM PATCH operations to writable user attributes.",
            Some("operatorBearer"),
            Some("application/scim+json"),
        ),
        (
            "/realms/{realm_id}/scim/v2/Users/{user_id}",
            "delete",
            "scim",
            "Deprovision SCIM user",
            "Disable the user and revoke active sessions. Returns no content on success.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/realms/{realm_id}/scim/v2/Bulk",
            "post",
            "scim",
            "Apply SCIM bulk operations",
            "Apply the supported ordered SCIM bulk operations. Unsupported methods and resource types are rejected.",
            Some("operatorBearer"),
            Some("application/scim+json"),
        ),
        (
            "/realms/{realm_id}/scim/v2/Groups",
            "get",
            "scim",
            "SCIM groups (unsupported)",
            "This route is intentionally unsupported and returns an error; group provisioning is not implemented in the SCIM surface.",
            Some("operatorBearer"),
            None,
        ),
        (
            "/realms/{realm_id}/broker/{alias}/endpoint",
            "get",
            "federation",
            "OIDC broker callback",
            "OIDC identity-provider callback. Validates state, nonce, issuer, signature, and the configured provider before establishing a local session.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/broker/{alias}/login",
            "get",
            "federation",
            "Start OIDC broker login",
            "Redirect the browser to the configured upstream OIDC provider. State and nonce are generated and validated by the server.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/broker/{alias}/logout",
            "post",
            "federation",
            "Start broker logout",
            "Start logout at the configured upstream provider for the current linked session.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/broker/{alias}/logout/callback",
            "get",
            "federation",
            "Complete broker logout",
            "Validate the upstream logout callback and complete the local logout transaction.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/broker/{alias}/saml/login",
            "get",
            "saml",
            "Start SAML login",
            "Create a signed AuthnRequest and redirect to the configured SAML identity provider.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/broker/{alias}/saml/metadata",
            "get",
            "saml",
            "SAML service-provider metadata",
            "Return SP metadata and the currently published signing/encryption certificates.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/broker/{alias}/saml/acs",
            "post",
            "saml",
            "SAML assertion consumer service",
            "Accept the IdP HTTP-POST response only after signature, issuer, audience, destination, correlation, time, and replay checks.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/broker/{alias}/saml/logout",
            "post",
            "saml",
            "Start SAML logout",
            "Start SP-initiated single logout using a signed request and the session's IdP SessionIndex. Send no request body; authenticate with the browser session cookie and include the expected same-origin Origin header.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/broker/{alias}/saml/slo",
            "get",
            "saml",
            "Receive SAML logout response (Redirect)",
            "Process the signed SAML single-logout message using the HTTP-Redirect binding.",
            None,
            None,
        ),
        (
            "/realms/{realm_id}/broker/{alias}/saml/slo",
            "post",
            "saml",
            "Receive SAML logout response (POST)",
            "Process the signed SAML single-logout message using the HTTP-POST binding.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/browser/logout",
            "post",
            "account",
            "Submit browser logout",
            "End the current browser session. Requires the identity_session cookie and same-origin protections.",
            Some("browserSession"),
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/account-api/recovery-codes",
            "post",
            "account",
            "Create MFA recovery codes",
            "Replace the signed-in user's recovery codes with 10 new one-time codes and return them once. Requires an authenticator app and a session that completed MFA (403 step_up_required otherwise). Each code can be used once instead of an authenticator code at the MFA challenge.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/account-api/email-mfa",
            "post",
            "account",
            "Turn on email sign-in codes",
            "Use 6-digit codes sent to the user's verified email address as a second factor. The address is fixed when the factor is turned on. A user who already has an authenticator app needs an MFA-completed session (403 step_up_required otherwise).",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/account-api/email-mfa",
            "delete",
            "account",
            "Turn off email sign-in codes",
            "Requires an MFA-completed session (403 step_up_required otherwise).",
            Some("browserSession"),
            None,
        ),
        (
            "/browser/mfa/email",
            "post",
            "account",
            "Email a sign-in code (browser)",
            "Sends a 6-digit code for the MFA challenge in the identity_mfa cookie to the address saved for email codes. Same-origin only. The code expires with the challenge (at most 5 minutes) and works once. At most 3 sends, 30 seconds apart (429 otherwise).",
            None,
            None,
        ),
        (
            "/v1/mfa/email/send",
            "post",
            "session",
            "Email a sign-in code (API)",
            "Body: {\"challenge\": <MFAChallenge access_token>}. Sends a 6-digit code to the address saved for email codes; finish with /v1/mfa/totp/verify-login. Same limits as the browser endpoint.",
            None,
            Some("application/json"),
        ),
        (
            "/browser/session/refresh",
            "post",
            "account",
            "Refresh the browser session",
            "Replace the identity_session cookie with a new value and reopen the access window, up to 7 days after sign-in. Same-origin only. Returns 204 with a new cookie, 204 without one when another tab already refreshed, or 401 when the user must sign in again. A replaced cookie presented again revokes the session.",
            Some("browserSession"),
            None,
        ),
        (
            "/browser/login",
            "post",
            "account",
            "Submit browser login",
            "Submit tenant_id, username, and password. On success sets an HttpOnly session cookie; may continue to TOTP or the requested authorization flow.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/browser/consent",
            "post",
            "oauth",
            "Submit browser consent",
            "Approve or deny the pending authorization request using the form action. Requires browser session, state binding, and same-origin protections.",
            Some("browserSession"),
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/browser/mfa",
            "post",
            "session",
            "Submit browser MFA challenge",
            "Submit the one-time TOTP challenge and code from the browser login flow. Successful verification resumes the pending authorization request.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/browser/required-actions",
            "post",
            "flows",
            "Complete required action",
            "Submit the pending required-action form. Actions must be completed before the user receives a grant.",
            Some("browserSession"),
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/browser/reset-password",
            "post",
            "account",
            "Request password reset",
            "Request a password-reset email for the supplied account. Responses avoid confirming whether an account exists.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/browser/reset-password/confirm",
            "post",
            "account",
            "Confirm password reset",
            "Submit the one-time reset token and new password. Successful reset revokes the user's existing sessions.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/browser/verify-email",
            "post",
            "account",
            "Confirm email address",
            "Submit the one-time email-verification token. Tokens are time limited and single use.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/browser/first-broker-login",
            "post",
            "federation",
            "Complete first broker login",
            "Complete the configured first-login action for an upstream identity. Account linking requires explicit user choice and does not rely on email alone.",
            None,
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/device",
            "post",
            "oauth",
            "Approve or deny device authorization",
            "Submit the browser decision for a displayed device code. Requires the authenticated user session and same-origin protections.",
            Some("browserSession"),
            Some("application/x-www-form-urlencoded"),
        ),
        (
            "/realms/{realm_id}/buyer-api/streams",
            "get",
            "buyer streams",
            "List event streams",
            "List environment-scoped HTTPS webhook streams, delivery counts, and pause status. Signing secrets are never returned.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/streams",
            "post",
            "buyer streams",
            "Create event stream",
            "Create an environment-scoped HTTPS webhook stream with SSRF-checked URL and category filter. Returns the HMAC signing secret once.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/buyer-api/streams/{stream_id}",
            "patch",
            "buyer streams",
            "Update event stream",
            "Update stream name, HTTPS URL, categories, timeout, or enabled/pause state. Resuming clears failure pause state.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/buyer-api/streams/{stream_id}",
            "delete",
            "buyer streams",
            "Delete event stream",
            "Delete an event stream and its delivery queue from the current environment.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/rotate-secret",
            "post",
            "buyer streams",
            "Rotate event stream secret",
            "Generate and encrypt a new HMAC-SHA256 signing secret and return it once.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/test",
            "post",
            "buyer streams",
            "Send test stream event",
            "Enqueue a redacted synthetic stream.test event for asynchronous signed webhook delivery.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/deliveries",
            "get",
            "buyer streams",
            "List stream deliveries",
            "List recent delivery attempts, HTTP status codes, and outcomes for the stream.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/queue",
            "get",
            "buyer streams",
            "List stream delivery queue",
            "List pending, delivered, and dead-lettered webhook deliveries for the stream without payloads or secrets.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/streams/{stream_id}/queue/{delivery_id}/retry",
            "post",
            "buyer streams",
            "Retry dead-letter delivery",
            "Reset a dead-lettered delivery back to pending for redelivery.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/email-provider",
            "get",
            "buyer email",
            "Get tenant email provider",
            "Return the tenant email provider configuration (smtp or api) and whether global fallback is available. Credentials are never returned.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/email-provider",
            "put",
            "buyer email",
            "Save tenant email provider",
            "Save a tenant-scoped SMTP (mandatory TLS) or HTTPS API email provider with AES-256-GCM encrypted credentials.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/buyer-api/email-provider",
            "delete",
            "buyer email",
            "Delete tenant email provider",
            "Remove the tenant email provider configuration and revert to the global fallback.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/email-provider/test",
            "post",
            "buyer email",
            "Send test email via provider",
            "Send a test email through the configured email provider to verify connectivity and credentials.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/buyer-api/email-templates",
            "get",
            "buyer email",
            "List tenant email templates",
            "List the verify_email, reset_password, welcome, invite, and mfa templates with their allowlisted variables.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/email-templates/{kind}",
            "put",
            "buyer email",
            "Save tenant email template",
            "Save a custom email template. Validates the allowlisted variable set and rejects raw HTML, script tags, or template code.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/buyer-api/email-templates/{kind}",
            "delete",
            "buyer email",
            "Reset tenant email template",
            "Delete the custom email template override and restore the built-in default template.",
            Some("browserSession"),
            None,
        ),
        (
            "/realms/{realm_id}/buyer-api/email-templates/{kind}/preview",
            "post",
            "buyer email",
            "Preview tenant email template",
            "Render the subject, text body, and escaped HTML body of an email template using sample variables without sending mail.",
            Some("browserSession"),
            Some("application/json"),
        ),
        (
            "/realms/{realm_id}/buyer-api/email-templates/{kind}/test-send",
            "post",
            "buyer email",
            "Send test email template",
            "Render and send a sample email for the selected template through the active provider.",
            Some("browserSession"),
            Some("application/json"),
        ),
    ] {
        add_catalog_operation(
            &mut paths,
            (path, method),
            tag,
            summary,
            description,
            security,
            content_type,
        );
    }
    for path in [
        "/v1/passkeys/register/start",
        "/v1/passkeys/register/finish",
    ] {
        paths[path]["post"]["security"] = json!([{"sessionBearer":[]},{"browserSession":[]}]);
    }
    paths["/v1/login"]["post"]["description"] = json!(
        "On success token_type is Bearer and access_token is a user session. If TOTP is enabled, token_type is MFAChallenge and access_token is a one-time challenge for POST /v1/mfa/totp/verify-login. A wrong password is 401 with the same body as an unknown user."
    );
    paths["/v1/login/negotiate"]["post"]["security"] = json!([{"kerberosNegotiate":[]}]);
    paths["/realms/{realm_id}/scim/v2/Users"]["get"]["parameters"] = json!([
        {"name":"filter","in":"query","description":"SCIM filter expression.","required":false,"schema":{"type":"string"}},
        {"name":"startIndex","in":"query","description":"1-based result offset.","required":false,"schema":{"type":"integer","minimum":1}},
        {"name":"count","in":"query","description":"Maximum number of results.","required":false,"schema":{"type":"integer","minimum":0}}
    ]);
    paths["/realms/{realm_id}/admin-api/orgs/{org_id}/users"]["get"]["parameters"] = json!([
        {"name":"q","in":"query","description":"Optional username or email search text.","required":false,"schema":{"type":"string"}}
    ]);
    paths["/realms/{realm_id}/scim/v2/Groups"]["get"]["responses"] = json!({
        "404": {"description":"SCIM Groups are unsupported by this implementation."}
    });
    let mut spec = json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Identity SaaS API",
            "version": "1.0.0",
            "description": "## Getting started\n\nThis API is intended for local development and interoperability testing; it is not a production deployment. Start the stack with `docker compose up -d --build identity-saas`, then use `http://127.0.0.1:8080` as the server URL. Use **Try it out** to call an operation. The API container is published on host loopback only.\n\n### Authentication\n\n- **operatorBearer**: enter the development `ADMIN_API_TOKEN` value in the Authorize dialog. Swagger UI adds the Bearer scheme. This bootstrap credential is for operator and SCIM APIs; never use it as an end-user credential.\n- **sessionBearer**: enter the `access_token` returned by `POST /v1/login` after choosing Authorize. It authorizes user/session APIs and is not interchangeable with the operator token.\n- **browserSession**: account and admin-console APIs use the HttpOnly `identity_session` cookie created by browser login, not the bootstrap token. State-changing calls also require the expected same-origin request.\n- OAuth token, introspection, revocation, PAR, device and CIBA endpoints use OAuth form encoding and their documented client-authentication rules. Discovery and JWKS are public.\n\n### Suggested first-use flow\n\n1. Create a tenant with `POST /v1/tenants`, then create a realm with `POST /v1/realms` using the returned `tenant_id`.\n2. Create a user with `POST /v1/users` and set a development password with `POST /v1/credentials/password`.\n3. Register a client with `POST /v1/clients`. Redirect URIs must match exactly; confidential-client secrets are returned only once.\n4. Call `POST /v1/login` with the tenant, username, and password. Copy the returned `access_token` into the `sessionBearer` Authorize scheme, then try `/v1/me`, session management, or MFA endpoints.\n5. For OIDC clients, start at `GET /realms/{realm_id}/.well-known/openid-configuration`; use authorization code with PKCE S256 and the exact registered redirect URI. Exchange the code at the discovered token endpoint.\n\nExample operator request (use a development token in your shell; do not save real secrets in Swagger examples):\n\n```sh\ncurl -X POST http://127.0.0.1:8080/v1/tenants \\\\\n  -H 'Authorization: Bearer '\"$ADMIN_API_TOKEN\" \\\\\n  -H 'Content-Type: application/json' \\\\\n  -d '{\"slug\":\"example\"}'\n```\n\nPasswords, client secrets, TOTP seeds, passkey challenges, OAuth codes, and bearer tokens are sensitive. Do not commit them, paste them into shared Swagger examples, or log them. OIDC/SAML and SCIM operations document this server's implemented profiles, not certification or full Keycloak parity. Browser-rendered pages and static assets are not API operations and are omitted."
        },
        "servers": [
            {"url": "/", "description": "Current host; local Docker default is http://127.0.0.1:8080"}
        ],
        "tags": [
            {"name": "health", "description": "Liveness and service availability."},
            {"name": "fixture", "description": "Operator routes that create the records a test needs."},
            {"name": "onboarding", "description": "Public self-service workspace onboarding; owner access requires email verification."},
            {"name": "access", "description": "Organizations, groups, roles, delegated administration, and permission checks."},
            {"name": "session", "description": "Password login, session management, MFA, and passkeys."},
            {"name": "account", "description": "Self-service account APIs. Uses the browser session cookie and same-origin protections."},
            {"name": "admin-console", "description": "Organization-scoped administration APIs. Requires browser login and delegated permissions, not a global administrator shortcut."},
            {"name": "clients", "description": "Client scopes, protocol mappers, policies, and role mappings."},
            {"name": "flows", "description": "Authentication policy, user profile, and required-action administration."},
            {"name": "federation", "description": "Identity-provider configuration, OIDC brokering, LDAP synchronization, and Kerberos."},
            {"name": "saml", "description": "SAML service-provider metadata, assertion consumer service, and single logout."},
            {"name": "oauth", "description": "OAuth authorization, tokens, revocation, introspection, PAR, device authorization, CIBA, and logout."},
            {"name": "oidc", "description": "OpenID Connect discovery, JWKS, UserInfo, and signing-key operations."},
            {"name": "scim", "description": "SCIM 2.0 user provisioning. This implementation does not support SCIM Groups."},
            {"name": "operations", "description": "Operator metrics and retention maintenance."}
        ],
        "components": {
            "securitySchemes": {
                "operatorBearer": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Bootstrap operator token from the local environment. It is not a user session."
                },
                "sessionBearer": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Session token from POST /v1/login. It is 96 characters and is not the operator token."
                },
                "browserSession": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "identity_session",
                    "description": "HttpOnly browser session cookie established by browser login. Same-origin protections still apply to state-changing requests."
                },
                "kerberosNegotiate": {
                    "type": "http",
                    "scheme": "Negotiate",
                    "description": "SPNEGO token supplied by a configured Kerberos client."
                }
            }
        },
        "paths": paths
    });
    spec["info"]["description"] = json!(developer_guide());
    spec["paths"]["/v1/login"]["post"]["description"] = json!(
        "On success the response contains a user session access token. If TOTP is enabled, token_type is MFAChallenge and access_token is a one-time challenge for POST /v1/mfa/totp/verify-login. A wrong password is 401 with the same body as an unknown user."
    );
    spec
}

fn developer_guide() -> &'static str {
    r#"## Getting started

This API is intended for local development and interoperability testing, not as a production deployment. Start the stack with `docker compose up -d --build identity-saas`, then use `http://127.0.0.1:8080` as the server URL. Use **Try it out** to call an operation. The API container is published on host loopback only.

### Authentication

- **operatorBearer**: paste the local development operator credential into the Authorize dialog. Swagger UI attaches bearer authorization automatically. This bootstrap credential is for operator and SCIM APIs; never use it as an end-user credential.
- **sessionBearer**: enter the `access_token` returned by `POST /v1/login` in the Authorize dialog. It authorizes user/session APIs and is not interchangeable with the operator credential.
- **browserSession**: account and admin-console APIs use the HttpOnly `identity_session` cookie created by browser login. State-changing calls also require the expected same-origin request.
- OAuth token, introspection, revocation, PAR, device, and CIBA endpoints use OAuth form encoding and client-authentication rules. Discovery and JWKS are public.

### Suggested first-use flow

1. Configure development-only environment values as described in the README and start the Compose stack.
2. Create a tenant with `POST /v1/tenants`, then create a realm with `POST /v1/realms` using the returned `tenant_id`.
3. Create a user with `POST /v1/users` and set a development password with `POST /v1/credentials/password`.
4. Register a client with `POST /v1/clients`. Redirect URIs must match exactly; a confidential-client secret is returned only once.
5. Call `POST /v1/login` with the tenant, username, and password. Copy the returned `access_token` into the `sessionBearer` Authorize scheme, then try `/v1/me`, session management, or MFA endpoints.
6. For OIDC clients, start at `GET /realms/{realm_id}/.well-known/openid-configuration`; use authorization code with PKCE S256 and the exact registered redirect URI. Exchange the code at the discovered token endpoint.

Example operator request (replace the placeholder with a development credential; do not save real secrets in Swagger examples):

```sh
curl -X POST http://127.0.0.1:8080/v1/tenants \
  -H 'Authorization: Bearer <development-operator-token>' \
  -H 'Content-Type: application/json' \
  -d '{"slug":"example"}'
```

Passwords, client secrets, TOTP seeds, passkey challenges, OAuth codes, and access tokens are sensitive. Do not commit them, paste them into shared Swagger examples, or log them. OIDC/SAML and SCIM operations document this server's implemented profiles, not certification or full Keycloak parity. Browser-rendered pages and static assets are not API operations and are omitted."#
}

fn add_catalog_operation(
    paths: &mut serde_json::Map<String, Value>,
    (path, method): (&str, &str),
    tag: &str,
    summary: &str,
    description: &str,
    security: Option<&str>,
    content_type: Option<&str>,
) {
    let mut operation = json!({
        "tags": [tag],
        "summary": summary,
        "description": description,
        "responses": {
            "2XX": {"description": "Successful response; see the operation description for behavior."},
            "400": {"description": "Rejected request."},
            "401": {"description": "Missing or rejected credentials."},
            "403": {"description": "Request is not authorized for this resource."}
        }
    });
    if let Some(scheme) = security {
        operation["security"] = json!([{scheme: []}]);
    }
    let parameters = path
        .split('{')
        .skip(1)
        .filter_map(|segment| segment.split_once('}').map(|(name, _)| name))
        .map(|name| {
            json!({
                "name": name,
                "in": "path",
                "required": true,
                "description": "Route identifier.",
                "schema": {"type": "string"}
            })
        })
        .collect::<Vec<_>>();
    if !parameters.is_empty() {
        operation["parameters"] = json!(parameters);
    }
    if let Some(media_type) = content_type {
        let schema = if media_type == "application/x-www-form-urlencoded" {
            json!({"type":"object","additionalProperties":{"type":"string"}})
        } else {
            json!({"type":"object","additionalProperties":true})
        };
        operation["requestBody"] = json!({
            "required": true,
            "description": "See the operation description for the required fields and protocol-specific validation.",
            "content": {media_type: {"schema": schema}}
        });
    }
    let item = paths.entry(path.to_string()).or_insert_with(|| json!({}));
    item[method] = operation;
}

fn uuid() -> Value {
    json!({"type":"string","format":"uuid"})
}
fn scope() -> Value {
    json!({"type":"string","enum":["local","subtree"]})
}
fn obj(fields: &[(&str, Value)], required: &[&str]) -> Value {
    let mut properties = serde_json::Map::new();
    for (name, schema) in fields {
        properties.insert((*name).to_string(), schema.clone());
    }
    json!({"type":"object","properties":properties,"required":required})
}
fn assignment() -> Value {
    obj(
        &[
            ("tenant_id", uuid()),
            ("user_id", uuid()),
            ("role_id", uuid()),
            ("organization_id", uuid()),
            ("scope", scope()),
        ],
        &[
            "tenant_id",
            "user_id",
            "role_id",
            "organization_id",
            "scope",
        ],
    )
}
fn group_member() -> Value {
    obj(
        &[
            ("tenant_id", uuid()),
            ("group_id", uuid()),
            ("user_id", uuid()),
        ],
        &["tenant_id", "group_id", "user_id"],
    )
}
fn client_request() -> Value {
    obj(
        &[
            ("realm_id", uuid()),
            ("client_id", json!({"type":"string"})),
            (
                "redirect_uris",
                json!({"type":"array","items":{"type":"string"}}),
            ),
            (
                "post_logout_redirect_uris",
                json!({"type":"array","items":{"type":"string"}}),
            ),
            ("backchannel_logout_uri", json!({"type":"string"})),
            (
                "backchannel_logout_session_required",
                json!({"type":"boolean"}),
            ),
            ("confidential", json!({"type":"boolean"})),
            ("device_authorization_enabled", json!({"type":"boolean"})),
            ("ciba_enabled", json!({"type":"boolean"})),
        ],
        &["realm_id", "client_id", "redirect_uris"],
    )
}
fn client_response() -> Value {
    obj(
        &[
            ("id", uuid()),
            ("realm_id", uuid()),
            ("client_id", json!({"type":"string"})),
            (
                "redirect_uris",
                json!({"type":"array","items":{"type":"string"}}),
            ),
            ("backchannel_logout_uri", json!({"type":"string"})),
            (
                "backchannel_logout_session_required",
                json!({"type":"boolean"}),
            ),
            (
                "client_secret",
                json!({"type":"string","description":"Present only for a confidential client, and only in this response."}),
            ),
        ],
        &["id", "realm_id", "client_id", "redirect_uris"],
    )
}
fn session_token() -> Value {
    obj(
        &[
            ("access_token", json!({"type":"string"})),
            ("token_type", json!({"type":"string"})),
            ("expires_in", json!({"type":"integer"})),
        ],
        &["access_token", "token_type", "expires_in"],
    )
}
fn session_list() -> Value {
    json!({
        "type": "array",
        "items": {
            "type": "object",
            "required": ["id", "created_at", "expires_at", "current"],
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "created_at": {"type": "string"},
                "expires_at": {"type": "string"},
                "current": {"type": "boolean"}
            }
        }
    })
}
fn effective_response() -> Value {
    json!({
        "type": "object",
        "required": ["permissions"],
        "properties": {
            "permissions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["permission", "subtree"],
                    "properties": {
                        "permission": {"type": "string"},
                        "subtree": {"type": "boolean"}
                    }
                }
            }
        }
    })
}
fn param(name: &str, location: &str, description: &str, required: bool) -> Value {
    let mut value = json!({
        "name": name,
        "in": location,
        "required": required,
        "description": description,
        "schema": {"type":"string","format":"uuid"}
    });
    if location == "path" {
        value["required"] = json!(true);
    }
    value
}
fn responses(status: u16, description: &str, schema: Option<Value>) -> Value {
    let mut success = json!({"description": description});
    if let Some(schema) = schema {
        let content_type = if schema.get("type").and_then(Value::as_str) == Some("string") {
            "text/plain"
        } else {
            "application/json"
        };
        success["content"] = json!({content_type: {"schema": schema}});
    }
    json!({
        status.to_string(): success,
        "400": {"description": "Rejected request", "content": {"text/plain": {"schema": {"type":"string"}}}},
        "401": {"description": "Missing or rejected bearer, or invalid credentials", "content": {"text/plain": {"schema": {"type":"string"}}}}
    })
}
fn op(
    tag: &str,
    summary: &str,
    description: &str,
    status: u16,
    status_text: &str,
    schema: Option<Value>,
) -> Value {
    json!({
        "tags": [tag],
        "summary": summary,
        "description": description,
        "responses": responses(status, status_text, schema)
    })
}
fn secured_get(
    tag: &str,
    summary: &str,
    description: &str,
    scheme: &str,
    status: u16,
    schema: Value,
) -> Value {
    let schema = if schema.is_null() { None } else { Some(schema) };
    let mut value = op(
        tag,
        summary,
        description,
        status,
        if status == 204 { "Done" } else { "OK" },
        schema,
    );
    value["security"] = json!([{scheme: []}]);
    value
}
#[allow(clippy::too_many_arguments)]
fn body_op(
    tag: &str,
    summary: &str,
    description: &str,
    scheme: &str,
    request: Value,
    status: u16,
    status_text: &str,
    response: Value,
) -> Value {
    let response = if response.is_null() {
        None
    } else {
        Some(response)
    };
    let mut value = json!({
        "tags": [tag],
        "summary": summary,
        "description": description,
        "requestBody": {"required": true, "content": {"application/json": {"schema": request}}},
        "responses": responses(status, status_text, response)
    });
    if !scheme.is_empty() {
        value["security"] = json!([{scheme: []}]);
    }
    value
}
#[allow(clippy::too_many_arguments)]
fn path_body(
    tag: &str,
    summary: &str,
    description: &str,
    scheme: &str,
    params: &[(&str, &str)],
    request: Value,
    status: u16,
    status_text: &str,
) -> Value {
    let mut value = body_op(
        tag,
        summary,
        description,
        scheme,
        request,
        status,
        status_text,
        Value::Null,
    );
    value["parameters"] = json!(
        params
            .iter()
            .map(|(name, text)| param(name, "path", text, true))
            .collect::<Vec<_>>()
    );
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_api_document_lists_the_fixture_flow() {
        let spec = document();
        let paths = spec["paths"].as_object().unwrap();
        for path in [
            "/health",
            "/v1/tenants",
            "/v1/realms",
            "/v1/users",
            "/v1/credentials/password",
            "/v1/clients",
            "/v1/login",
            "/v1/me",
            "/v1/mfa/totp/verify-login",
            "/v1/ops/retention",
        ] {
            assert!(paths.contains_key(path), "{path} missing");
        }
        assert!(spec["paths"]["/v1/tenants"]["post"]["security"][0]["operatorBearer"].is_array());
        assert!(spec["paths"]["/v1/me"]["get"]["security"][0]["sessionBearer"].is_array());
        assert!(spec["paths"]["/v1/login"]["post"].get("security").is_none());
        let rendered = spec.to_string();
        assert!(!rendered.contains("ADMIN_API_TOKEN"));
        assert!(spec["components"]["securitySchemes"]["operatorBearer"]["scheme"] == "bearer");
    }

    #[test]
    fn test_api_document_covers_protocol_and_management_apis() {
        let spec = document();
        let paths = spec["paths"].as_object().unwrap();
        let required = [
            ("/v1/public/onboarding", "post"),
            ("/realms/{realm_id}/buyer-api/checkout", "post"),
            ("/realms/{realm_id}/buyer-api/activity-summary", "get"),
            ("/realms/{realm_id}/buyer-api/activity-analytics", "get"),
            ("/v1/webhooks/paddle", "post"),
            ("/v1/identity-providers", "post"),
            ("/v1/realms/{realm_id}/identity-providers", "get"),
            ("/v1/realms/{realm_id}/authentication-policy", "put"),
            (
                "/v1/realms/{realm_id}/client-scopes/{scope_id}/mappers",
                "post",
            ),
            ("/v1/realms/{realm_id}/signing-keys/rotate", "post"),
            ("/v1/delegated/role-assignments", "post"),
            ("/v1/passkeys/register/start", "post"),
            ("/realms/{realm_id}/account-api/profile", "put"),
            ("/realms/{realm_id}/admin-api/role-assignments", "post"),
            ("/realms/{realm_id}/.well-known/openid-configuration", "get"),
            ("/realms/{realm_id}/protocol/openid-connect/auth", "get"),
            ("/realms/{realm_id}/protocol/openid-connect/token", "post"),
            (
                "/realms/{realm_id}/protocol/openid-connect/ext/par/request",
                "post",
            ),
            (
                "/realms/{realm_id}/protocol/openid-connect/ext/ciba/auth",
                "post",
            ),
            (
                "/realms/{realm_id}/protocol/openid-connect/auth/device",
                "post",
            ),
            ("/realms/{realm_id}/scim/v2/Users", "post"),
            ("/realms/{realm_id}/broker/{alias}/saml/acs", "post"),
            ("/realms/{realm_id}/broker/{alias}/saml/slo", "get"),
            ("/browser/first-broker-login", "post"),
        ];
        for (path, method) in required {
            let operation = &paths[path][method];
            assert!(!operation.is_null(), "{method} {path} missing from OpenAPI");
            assert!(
                operation["summary"].as_str().is_some(),
                "{method} {path} has no summary"
            );
            assert!(
                operation["description"].as_str().is_some(),
                "{method} {path} has no usage notes"
            );
            assert!(
                operation["responses"].is_object(),
                "{method} {path} has no responses"
            );
        }

        assert!(
            spec["info"]["description"]
                .as_str()
                .unwrap()
                .contains("Suggested first-use flow")
        );
        assert!(
            spec["components"]["securitySchemes"]["browserSession"]["name"] == "identity_session"
        );
        assert!(
            spec["components"]["securitySchemes"]["kerberosNegotiate"]["scheme"] == "Negotiate"
        );
        assert!(
            paths["/realms/{realm_id}/scim/v2/Groups"]["get"]["description"]
                .as_str()
                .unwrap()
                .contains("intentionally unsupported")
        );
        assert!(paths["/realms/{realm_id}/scim/v2/Groups"]["get"]["responses"]["404"].is_object());
        assert!(
            paths["/realms/{realm_id}/scim/v2/Groups"]["get"]["responses"]
                .get("2XX")
                .is_none()
        );
        assert!(
            paths["/v1/passkeys/register/start"]["post"]
                .get("requestBody")
                .is_none()
        );
        assert!(
            paths["/realms/{realm_id}/broker/{alias}/saml/logout"]["post"]
                .get("requestBody")
                .is_none()
        );
        assert!(
            paths["/realms/{realm_id}/broker/{alias}/saml/logout"]["post"]["security"][0]
                ["browserSession"]
                .is_array()
        );
    }

    #[test]
    fn test_api_document_operations_have_tags_and_descriptions() {
        let spec = document();
        for (path, methods) in spec["paths"].as_object().unwrap() {
            for (method, operation) in methods.as_object().unwrap() {
                assert!(
                    operation["tags"].as_array().is_some(),
                    "{method} {path} has no tag"
                );
                assert!(
                    operation["summary"].as_str().is_some(),
                    "{method} {path} has no summary"
                );
                assert!(
                    operation["description"].as_str().is_some(),
                    "{method} {path} has no description"
                );
                assert!(
                    operation["responses"].is_object(),
                    "{method} {path} has no response documentation"
                );
            }
        }
    }
}
