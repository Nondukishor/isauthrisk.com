#!/usr/bin/env python3
"""KC-ADMIN-API runtime regression suite (self-contained local PostgreSQL 17 + live identity-api).

Verifies `/admin/realms/{realm_id}/...` contract and security invariants:
- Unauthenticated -> 401, unprivileged user token -> 403, cross-realm user token -> 401
- User tokens need the `realm-management` scope and must not be DPoP-bound (401 otherwise);
  an impersonated session's token may read but not write (403)
- Permissions count only with realm-wide reach: a sub-organization administrator, or one whose
  grant misses a root organization, is refused (403)
- A user-targeted change is refused when the target holds permissions the caller lacks (403)
- Delegated realm admin token manages realms, users, password reset (temporary -> UPDATE_PASSWORD),
  sessions, logout, groups, roles (system/operator role delete -> 403), clients, IdPs, and events
- Strict realm isolation: sibling-realm users/groups/roles/clients are invisible and unmodifiable (404)
- Audit events recorded with redacted details and zero secrets/passwords leaked.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence/KC-ADMIN-API"

CHECKS = []


def record(name: str, expected, received):
    ok = expected == received
    CHECKS.append({"check": name, "expected": expected, "received": received, "pass": ok})
    if not ok:
        raise AssertionError(f"{name}: expected {expected!r}, got {received!r}")


def load_env() -> dict:
    env = os.environ.copy()
    for line in (ROOT / ".env").read_text().splitlines():
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    return env


def req(api: str, method: str, path: str, body=None, bearer=None, headers=None):
    hdrs = {"Accept": "application/json"}
    if bearer:
        hdrs["Authorization"] = f"Bearer {bearer}"
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(f"{api}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            try:
                parsed = json.loads(raw) if raw else None
            except json.JSONDecodeError:
                parsed = raw
            return resp.status, parsed, resp.headers
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw
        return e.code, parsed, e.headers


def mint_oauth_access_token(
    psql_fn,
    tenant_id: str,
    realm_id: str,
    user_id: str,
    client_pk: str,
    scope: str = "openid realm-management",
    dpop_jkt: Optional[str] = None,
    impersonator: Optional[str] = None,
) -> str:
    sess_tok = secrets.token_hex(48)
    sess_hash = hashlib.sha256(sess_tok.encode()).hexdigest()
    acc_tok = secrets.token_hex(48)
    acc_hash = hashlib.sha256(acc_tok.encode()).hexdigest()
    fam = str(uuid.uuid4())
    psql_fn(
        f"INSERT INTO user_sessions(token_hash,tenant_id,realm_id,user_id,expires_at,amr,acr,impersonator_id) "
        f"VALUES (decode('{sess_hash}','hex'),'{tenant_id}','{realm_id}','{user_id}',now()+interval '1 hour','[\"pwd\"]'::jsonb,'urn:identity:loa:1',{sql_opt(impersonator)});"
        f"INSERT INTO oauth_tokens(token_hash,family_id,realm_id,client_pk,tenant_id,user_id,kind,scope,expires_at,session_hash,hook_claims,dpop_jkt) "
        f"VALUES (decode('{acc_hash}','hex'),'{fam}','{realm_id}','{client_pk}','{tenant_id}','{user_id}','access','{scope}',now()+interval '1 hour',decode('{sess_hash}','hex'),'{{}}'::jsonb,{sql_opt(dpop_jkt)});"
    )
    return acc_tok


def sql_opt(value: Optional[str]) -> str:
    return "NULL" if value is None else f"'{value}'"


def run_checks(api: str, admin: str, psql_fn):
    st, t, _ = req(api, "POST", "/v1/tenants", {"slug": "kc-admin-tenant"}, bearer=admin)
    record("create tenant", 201, st)
    tid = t["id"]

    st, r1, _ = req(api, "POST", "/v1/realms", {"tenant_id": tid, "name": "realm-one"}, bearer=admin)
    record("create realm 1", 201, st)
    r1_id = r1["id"]

    st, r2, _ = req(api, "POST", "/v1/realms", {"tenant_id": tid, "name": "realm-two"}, bearer=admin)
    record("create realm 2", 201, st)
    r2_id = r2["id"]

    st, org1, _ = req(api, "POST", "/v1/organizations", {"tenant_id": tid, "realm_id": r1_id, "name": "RootOrg"}, bearer=admin)
    record("create org in realm 1", 201, st)
    org1_id = org1["id"]

    st, admin_role, _ = req(
        api,
        "POST",
        "/v1/roles",
        {
            "tenant_id": tid,
            "realm_id": r1_id,
            "name": "realm-admin",
            "permissions": [
                "admin:users:read",
                "admin:users:manage",
                "admin:roles:manage",
                "admin:organizations:manage",
                "admin:authentication:manage",
                "admin:sessions:manage",
                "admin:audit:read",
            ],
        },
        bearer=admin,
    )
    record("create realm-admin role", 201, st)

    st, op_role, _ = req(
        api,
        "POST",
        "/v1/roles",
        {"tenant_id": tid, "realm_id": r1_id, "name": "ws-owner-locked", "permissions": []},
        bearer=admin,
    )
    record("create workspace_operator role", 201, st)
    psql_fn(f"UPDATE roles SET workspace_operator = true WHERE id = '{op_role['id']}';")

    st, u_admin, _ = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": r1_id, "username": "r1-admin"}, bearer=admin)
    u_admin_id = u_admin["id"]
    req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": org1_id, "user_id": u_admin_id}, bearer=admin)
    req(api, "POST", "/v1/role-assignments", {"tenant_id": tid, "organization_id": org1_id, "user_id": u_admin_id, "role_id": admin_role["id"], "scope": "subtree"}, bearer=admin)

    st, u_plain, _ = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": r1_id, "username": "r1-plain"}, bearer=admin)
    u_plain_id = u_plain["id"]

    st, u_r2, _ = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": r2_id, "username": "r2-user"}, bearer=admin)
    u_r2_id = u_r2["id"]

    st, _, _ = req(api, "POST", "/v1/clients", {"realm_id": r1_id, "client_id": "admin-cli-1", "client_type_name": "spa", "redirect_uris": ["https://app.example/cb"]}, bearer=admin)
    record("register realm 1 client", 201, st)
    c1_pk = psql_fn(f"SELECT id FROM oauth_clients WHERE realm_id='{r1_id}' AND client_id='admin-cli-1';")

    admin_bearer = mint_oauth_access_token(psql_fn, tid, r1_id, u_admin_id, c1_pk)
    plain_bearer = mint_oauth_access_token(psql_fn, tid, r1_id, u_plain_id, c1_pk)

    # 1. Security negatives.
    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}/users")
    record("unauthenticated /admin/realms/{id}/users rejected (401)", 401, st)

    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}/users", bearer=plain_bearer)
    record("unprivileged user token denied (403)", 403, st)

    st, _, _ = req(api, "GET", f"/admin/realms/{r2_id}/users", bearer=admin_bearer)
    record("realm 1 admin token rejected on realm 2 (401)", 401, st)

    no_scope = mint_oauth_access_token(psql_fn, tid, r1_id, u_admin_id, c1_pk, scope="openid")
    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}/users", bearer=no_scope)
    record("admin token without realm-management scope rejected (401)", 401, st)

    dpop_bound = mint_oauth_access_token(psql_fn, tid, r1_id, u_admin_id, c1_pk, dpop_jkt="A" * 43)
    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}/users", bearer=dpop_bound)
    record("DPoP-bound admin token replayed as Bearer rejected (401)", 401, st)

    impersonated = mint_oauth_access_token(psql_fn, tid, r1_id, u_admin_id, c1_pk, impersonator=u_plain_id)
    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}", bearer=impersonated)
    record("impersonated session token may read (200)", 200, st)
    st, _, _ = req(api, "PUT", f"/admin/realms/{r1_id}", {"verifyEmail": False}, bearer=impersonated)
    record("impersonated session token may not write (403)", 403, st)

    # Delegated sub-organization administrator: full admin role, but only on a child organization.
    st, sub_org, _ = req(api, "POST", "/v1/organizations", {"tenant_id": tid, "parent_id": org1_id, "name": "SubOrg"}, bearer=admin)
    record("create sub-organization", 201, st)
    st, u_sub, _ = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": r1_id, "username": "r1-sub-admin"}, bearer=admin)
    u_sub_id = u_sub["id"]
    req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": sub_org["id"], "user_id": u_sub_id}, bearer=admin)
    st, _, _ = req(api, "POST", "/v1/role-assignments", {"tenant_id": tid, "organization_id": sub_org["id"], "user_id": u_sub_id, "role_id": admin_role["id"], "scope": "subtree"}, bearer=admin)
    record("assign admin role on sub-organization", 201, st)
    sub_bearer = mint_oauth_access_token(psql_fn, tid, r1_id, u_sub_id, c1_pk)
    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}/users", bearer=sub_bearer)
    record("sub-organization admin cannot list realm users (403)", 403, st)
    st, _, _ = req(
        api,
        "PUT",
        f"/admin/realms/{r1_id}/users/{u_admin_id}/reset-password",
        {"type": "password", "value": "Str0ng!TakeoverAttempt2026", "temporary": False},
        bearer=sub_bearer,
    )
    record("sub-organization admin cannot reset realm admin password (403)", 403, st)
    st, _, _ = req(api, "POST", f"/admin/realms/{r1_id}/admin-permissions", {"resourceType": "user", "resourceId": u_admin_id, "scope": "manage", "effect": "allow", "subjectType": "user", "subjectId": u_sub_id}, bearer=sub_bearer)
    record("sub-organization admin cannot grant itself an allow policy (403)", 403, st)

    # Realm-wide helpdesk with user management only: may manage plain users, not the realm admin.
    st, help_role, _ = req(api, "POST", "/v1/roles", {"tenant_id": tid, "realm_id": r1_id, "name": "helpdesk", "permissions": ["admin:users:read", "admin:users:manage"]}, bearer=admin)
    record("create helpdesk role", 201, st)
    st, u_help, _ = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": r1_id, "username": "r1-helpdesk"}, bearer=admin)
    u_help_id = u_help["id"]
    req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": org1_id, "user_id": u_help_id}, bearer=admin)
    req(api, "POST", "/v1/role-assignments", {"tenant_id": tid, "organization_id": org1_id, "user_id": u_help_id, "role_id": help_role["id"], "scope": "subtree"}, bearer=admin)
    help_bearer = mint_oauth_access_token(psql_fn, tid, r1_id, u_help_id, c1_pk)
    st, _, _ = req(api, "PUT", f"/admin/realms/{r1_id}/users/{u_admin_id}/reset-password", {"type": "password", "value": "Str0ng!TakeoverAttempt2026", "temporary": False}, bearer=help_bearer)
    record("helpdesk cannot reset password of higher-privileged admin (403)", 403, st)
    st, _, _ = req(api, "PUT", f"/admin/realms/{r1_id}/users/{u_plain_id}/reset-password", {"type": "password", "value": "Str0ng!HelpdeskReset2026", "temporary": True}, bearer=help_bearer)
    record("helpdesk resets plain user password (204)", 204, st)

    # 2. Realm GET + PUT.
    st, realm_rep, _ = req(api, "GET", f"/admin/realms/{r1_id}", bearer=admin_bearer)
    record("GET /admin/realms/{id} returns Keycloak-shaped realm", (200, "realm-one"), (st, realm_rep["realm"]))

    st, _, _ = req(api, "PUT", f"/admin/realms/{r1_id}", {"verifyEmail": True, "resetPasswordAllowed": True}, bearer=admin_bearer)
    record("PUT /admin/realms/{id} updates realm policy", 204, st)
    st, realm_rep2, _ = req(api, "GET", f"/admin/realms/{r1_id}", bearer=admin_bearer)
    record("updated realm policy persisted", (True, True), (realm_rep2["verifyEmail"], realm_rep2["resetPasswordAllowed"]))

    # 3. Users CRUD + reset-password + sessions + logout + cross-realm isolation.
    st, created_u, hdrs = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/users",
        {
            "username": "kc-alice",
            "email": "kc-alice@example.test",
            "firstName": "Alice",
            "lastName": "K",
            "enabled": True,
            "emailVerified": True,
        },
        bearer=admin_bearer,
    )
    record("POST /admin/realms/{id}/users creates user (201)", 201, st)
    alice_id = created_u["id"]
    record("Location header points to new user", f"/admin/realms/{r1_id}/users/{alice_id}", hdrs.get("Location"))

    st, users_list, _ = req(api, "GET", f"/admin/realms/{r1_id}/users?search=kc-alice", bearer=admin_bearer)
    record("GET /users?search=kc-alice finds only realm 1 user", (200, 1, "kc-alice"), (st, len(users_list), users_list[0]["username"]))

    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}/users/{u_r2_id}", bearer=admin_bearer)
    record("GET sibling-realm user via realm 1 returns 404", 404, st)

    st, _, _ = req(
        api,
        "PUT",
        f"/admin/realms/{r1_id}/users/{alice_id}/reset-password",
        {"type": "password", "value": "Str0ng!KcAdminPass2026", "temporary": True},
        bearer=admin_bearer,
    )
    record("PUT reset-password with temporary=true succeeds", 204, st)
    st, alice_rep, _ = req(api, "GET", f"/admin/realms/{r1_id}/users/{alice_id}", bearer=admin_bearer)
    record("temporary reset-password assigns UPDATE_PASSWORD", True, "UPDATE_PASSWORD" in alice_rep["requiredActions"])

    mint_oauth_access_token(psql_fn, tid, r1_id, alice_id, c1_pk)
    st, sess_list, _ = req(api, "GET", f"/admin/realms/{r1_id}/users/{alice_id}/sessions", bearer=admin_bearer)
    record("GET /users/{id}/sessions lists active session without secret hash", (200, 1), (st, len(sess_list)))

    st, _, _ = req(api, "POST", f"/admin/realms/{r1_id}/users/{alice_id}/logout", bearer=admin_bearer)
    record("POST /users/{id}/logout revokes sessions", 204, st)
    st, sess_after, _ = req(api, "GET", f"/admin/realms/{r1_id}/users/{alice_id}/sessions", bearer=admin_bearer)
    record("sessions empty after logout", 0, len(sess_after))
    record("OAuth token revoked after logout", "0", psql_fn(f"SELECT count(*) FROM oauth_tokens WHERE user_id='{alice_id}' AND revoked_at IS NULL;"))

    st, _, _ = req(api, "PUT", f"/admin/realms/{r1_id}/users/{alice_id}", {"firstName": "Alicia", "enabled": False}, bearer=admin_bearer)
    record("PUT /users/{id} updates profile and disables user", 204, st)
    st, alice_rep2, _ = req(api, "GET", f"/admin/realms/{r1_id}/users/{alice_id}", bearer=admin_bearer)
    record("user update persisted", ("Alicia", False), (alice_rep2["firstName"], alice_rep2["enabled"]))

    st, _, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/users/{u_admin_id}", bearer=admin_bearer)
    record("admin cannot delete own account (403)", 403, st)

    st, _, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/users/{alice_id}", bearer=admin_bearer)
    record("DELETE /users/{id} removes user", 204, st)

    # 4. Groups CRUD.
    st, grp, _ = req(api, "POST", f"/admin/realms/{r1_id}/groups", {"name": "platform-eng"}, bearer=admin_bearer)
    record("POST /groups creates group", 201, st)
    st, grps, _ = req(api, "GET", f"/admin/realms/{r1_id}/groups", bearer=admin_bearer)
    record("GET /groups lists created group", (200, ["platform-eng"]), (st, [g["name"] for g in grps]))
    st, _, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/groups/{grp['id']}", bearer=admin_bearer)
    record("DELETE /groups/{id} deletes group", 204, st)

    # 5. Roles CRUD + system operator role protection.
    st, _, _ = req(api, "POST", f"/admin/realms/{r1_id}/roles", {"name": "auditor", "permissions": ["admin:audit:read"]}, bearer=admin_bearer)
    record("POST /roles creates role", 201, st)
    st, _, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/roles/ws-owner-locked", bearer=admin_bearer)
    record("DELETE workspace_operator role forbidden (403)", 403, st)
    st, _, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/roles/auditor", bearer=admin_bearer)
    record("DELETE /roles/{name} deletes custom role", 204, st)

    # 6. Clients CRUD.
    st, cli, _ = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/clients",
        {
            "clientId": "kc-service",
            "publicClient": False,
            "standardFlowEnabled": False,
            "serviceAccountsEnabled": True,
        },
        bearer=admin_bearer,
    )
    record("POST /clients creates confidential client with one-time secret", (201, True), (st, len(cli.get("secret", "")) == 96))
    st, clis, _ = req(api, "GET", f"/admin/realms/{r1_id}/clients", bearer=admin_bearer)
    record("GET /clients omits client secret", True, all("secret" not in x and "secret_hash" not in x for x in clis))
    st, _, _ = req(api, "PUT", f"/admin/realms/{r1_id}/clients/{cli['id']}", {"enabled": False}, bearer=admin_bearer)
    record("PUT /clients/{id} disables client", 204, st)
    st, _, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/clients/{cli['id']}", bearer=admin_bearer)
    record("DELETE /clients/{id} removes client", 204, st)

    # 7. Identity providers & Events.
    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}/identity-provider/instances", bearer=admin_bearer)
    record("GET /identity-provider/instances returns 200", 200, st)

    st, evs, _ = req(api, "GET", f"/admin/realms/{r1_id}/events?max=50", bearer=admin_bearer)
    record("GET /events returns realm audit events", 200, st)
    ev_types = {e["type"] for e in evs}
    record(
        "events record kc_admin mutations without leaking passwords or secrets",
        True,
        {"kc_admin.realm_updated", "kc_admin.user_created", "kc_admin.user_password_reset", "kc_admin.client_created"}.issubset(ev_types)
        and "Str0ng!KcAdminPass2026" not in json.dumps(evs)
        and cli["secret"] not in json.dumps(evs),
    )

    # A second root organization outside the admin's grant ends realm-wide reach.
    st, _, _ = req(api, "POST", "/v1/organizations", {"tenant_id": tid, "realm_id": r1_id, "name": "OtherRoot"}, bearer=admin)
    record("create second root organization", 201, st)
    st, _, _ = req(api, "GET", f"/admin/realms/{r1_id}/users", bearer=admin_bearer)
    record("admin without reach over every root organization denied (403)", 403, st)

    summary = {
        "task": "KC-ADMIN-API",
        "keycloak_feature": "ADMIN_API",
        "command": "python3 scripts/kc_admin_regression.py",
        "checks_total": len(CHECKS),
        "passed": True,
        "checks": CHECKS,
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (OUT / "runtime-results.json").write_text(
        json.dumps([{"command": "python3 scripts/kc_admin_regression.py", "exit_code": 0, "checks": len(CHECKS)}], indent=2) + "\n"
    )
    print(f"PASS: KC-ADMIN-API {len(CHECKS)}/{len(CHECKS)} checks passed")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    env = load_env()
    admin = env["ADMIN_API_TOKEN"]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    api = f"http://127.0.0.1:{port}"

    with disposable_postgres("identity_kc_admin") as (db_url, psql_fn):
        api_env = env.copy()
        api_env["DATABASE_URL"] = db_url
        api_env["LISTEN_ADDR"] = f"127.0.0.1:{port}"
        api_env["BROWSER_ORIGIN"] = f"http://localhost:{port}"
        api_env["WEBAUTHN_ORIGIN"] = f"http://localhost:{port}"
        api_env["ALLOW_INSECURE_BROWSER_COOKIES"] = "true"

        proc = None
        try:
            log_path = OUT / "api.log"
            with log_path.open("w") as log:
                proc = subprocess.Popen(
                    [str(ROOT / "backend/target/debug/identity-api")],
                    env=api_env,
                    cwd=ROOT,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError(f"API exited early; check {log_path}")
                    try:
                        st, body, _ = req(api, "GET", "/health")
                        if st == 200 and body == "ok":
                            break
                    except OSError:
                        pass
                    time.sleep(0.2)
                else:
                    raise RuntimeError("API health timeout")

                run_checks(api, admin, psql_fn)
        finally:
            if proc is not None:
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == "__main__":
    main()
