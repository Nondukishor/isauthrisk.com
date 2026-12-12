#!/usr/bin/env python3
"""KC-ADMIN-FINE-GRAINED-AUTHZ runtime regression suite (local PG 17 + live identity-api).

Verifies fine-grained per-resource admin permissions v1:
- Deny-by-default for unprivileged realm users (403)
- Fine-grained allow grants scoped access to one user/client/group without broad roles
- Sibling resources in the same realm remain denied (403)
- Anti-escalation: fine-grained grantees cannot manage `/admin-permissions` (403)
- Explicit deny overrides broad realm-admin role permissions (403)
- `/admin-permissions/evaluate` reflects allow/deny decisions accurately
- Deleting a deny policy restores broad role access; invalid/cross-realm subjects rejected (400)
- Audit events record policy creation and deletion.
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence/KC-ADMIN-FINE-GRAINED-AUTHZ"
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


def req(api: str, method: str, path: str, body=None, bearer=None):
    hdrs = {"Accept": "application/json"}
    if bearer:
        hdrs["Authorization"] = f"Bearer {bearer}"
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
            return resp.status, parsed
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw
        return e.code, parsed


def mint_oauth_access_token(psql_fn, tenant_id: str, realm_id: str, user_id: str, client_pk: str) -> str:
    sess_tok = secrets.token_hex(48)
    sess_hash = hashlib.sha256(sess_tok.encode()).hexdigest()
    acc_tok = secrets.token_hex(48)
    acc_hash = hashlib.sha256(acc_tok.encode()).hexdigest()
    fam = str(uuid.uuid4())
    psql_fn(
        f"INSERT INTO user_sessions(token_hash,tenant_id,realm_id,user_id,expires_at,amr,acr) "
        f"VALUES (decode('{sess_hash}','hex'),'{tenant_id}','{realm_id}','{user_id}',now()+interval '1 hour','[\"pwd\"]'::jsonb,'urn:identity:loa:1');"
        f"INSERT INTO oauth_tokens(token_hash,family_id,realm_id,client_pk,tenant_id,user_id,kind,scope,expires_at,session_hash,hook_claims) "
        f"VALUES (decode('{acc_hash}','hex'),'{fam}','{realm_id}','{client_pk}','{tenant_id}','{user_id}','access','openid realm-management',now()+interval '1 hour',decode('{sess_hash}','hex'),'{{}}'::jsonb);"
    )
    return acc_tok


def run_checks(api: str, admin: str, psql_fn):
    st, t = req(api, "POST", "/v1/tenants", {"slug": "kc-fgap-tenant"}, bearer=admin)
    record("create tenant", 201, st)
    tid = t["id"]

    st, r1 = req(api, "POST", "/v1/realms", {"tenant_id": tid, "name": "fgap-realm-1"}, bearer=admin)
    record("create realm 1", 201, st)
    r1_id = r1["id"]

    st, r2 = req(api, "POST", "/v1/realms", {"tenant_id": tid, "name": "fgap-realm-2"}, bearer=admin)
    record("create realm 2", 201, st)
    r2_id = r2["id"]

    st, org1 = req(api, "POST", "/v1/organizations", {"tenant_id": tid, "realm_id": r1_id, "name": "RootOrg"}, bearer=admin)
    record("create root org", 201, st)
    org1_id = org1["id"]

    # Broad realm-admin role + empty helper role
    st, admin_role = req(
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
                "admin:audit:read",
            ],
        },
        bearer=admin,
    )
    record("create broad realm-admin role", 201, st)

    st, helper_role = req(
        api,
        "POST",
        "/v1/roles",
        {"tenant_id": tid, "realm_id": r1_id, "name": "group-helper", "permissions": []},
        bearer=admin,
    )
    record("create empty helper role", 201, st)

    def make_user(realm_id, uname):
        st_u, u = req(
            api,
            "POST",
            "/v1/users",
            {"tenant_id": tid, "realm_id": realm_id, "username": uname, "email": f"{uname}@example.test"},
            bearer=admin,
        )
        record(f"create user {uname}", 201, st_u)
        return u["id"]

    realm_admin_uid = make_user(r1_id, "realmadmin")
    delegated_uid = make_user(r1_id, "delegated")
    u1_id = make_user(r1_id, "target-u1")
    u2_id = make_user(r1_id, "target-u2")
    r2_uid = make_user(r2_id, "other-realm-user")

    for uid, role_id in [(realm_admin_uid, admin_role["id"]), (delegated_uid, helper_role["id"])]:
        st_m, _ = req(api, "POST", "/v1/memberships", {"tenant_id": tid, "user_id": uid, "organization_id": org1_id}, bearer=admin)
        record(f"add membership {uid[:8]}", 201, st_m)
        st_a, _ = req(
            api,
            "POST",
            "/v1/role-assignments",
            {"tenant_id": tid, "user_id": uid, "role_id": role_id, "organization_id": org1_id, "scope": "subtree"},
            bearer=admin,
        )
        record(f"assign role {uid[:8]}", 201, st_a)

    # Seed clients + groups
    st, c_tok = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/clients",
        {"clientId": "fgap-cli", "publicClient": True, "redirectUris": ["https://cli.example.test/cb"]},
        bearer=admin,
    )
    record("create token client", 201, st)
    cli_pk = c_tok["id"]

    st, c1 = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/clients",
        {"clientId": "app-one", "publicClient": True, "redirectUris": ["https://app1.example.test/cb"]},
        bearer=admin,
    )
    record("create client c1", 201, st)
    c1_pk = c1["id"]

    st, c2 = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/clients",
        {"clientId": "app-two", "publicClient": True, "redirectUris": ["https://app2.example.test/cb"]},
        bearer=admin,
    )
    record("create client c2", 201, st)
    c2_pk = c2["id"]

    st, g1 = req(api, "POST", f"/admin/realms/{r1_id}/groups", {"name": "team-alpha"}, bearer=admin)
    record("create group g1", 201, st)
    g1_id = g1["id"]

    st, g2 = req(api, "POST", f"/admin/realms/{r1_id}/groups", {"name": "team-beta"}, bearer=admin)
    record("create group g2", 201, st)
    g2_id = g2["id"]

    realm_admin_tok = mint_oauth_access_token(psql_fn, tid, r1_id, realm_admin_uid, cli_pk)
    delegated_tok = mint_oauth_access_token(psql_fn, tid, r1_id, delegated_uid, cli_pk)

    # 1. Deny-by-default for delegated user
    st, _ = req(api, "GET", f"/admin/realms/{r1_id}/users/{u1_id}", bearer=delegated_tok)
    record("delegated denied GET u1 before policy", 403, st)
    st, _ = req(api, "PUT", f"/admin/realms/{r1_id}/users/{u1_id}", {"firstName": "Nope"}, bearer=delegated_tok)
    record("delegated denied PUT u1 before policy", 403, st)
    st, _ = req(api, "PUT", f"/admin/realms/{r1_id}/clients/{c1_pk}", {"enabled": False}, bearer=delegated_tok)
    record("delegated denied PUT c1 before policy", 403, st)
    st, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/groups/{g1_id}", bearer=delegated_tok)
    record("delegated denied DELETE g1 before policy", 403, st)
    st, _ = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/admin-permissions",
        {
            "resourceType": "user",
            "resourceId": u1_id,
            "scope": "manage",
            "effect": "allow",
            "subjectType": "user",
            "subjectId": delegated_uid,
        },
        bearer=delegated_tok,
    )
    record("anti-escalation: delegated cannot create policy", 403, st)

    # 2. Input validation negatives
    st, _ = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/admin-permissions",
        {
            "resourceType": "invalid_type",
            "resourceId": u1_id,
            "scope": "view",
            "effect": "allow",
            "subjectType": "user",
            "subjectId": delegated_uid,
        },
        bearer=realm_admin_tok,
    )
    record("invalid resourceType rejected 400", 400, st)

    st, _ = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/admin-permissions",
        {
            "resourceType": "user",
            "resourceId": u1_id,
            "scope": "view",
            "effect": "allow",
            "subjectType": "user",
            "subjectId": r2_uid,
        },
        bearer=realm_admin_tok,
    )
    record("cross-realm subject rejected 400", 400, st)

    # 3. Grant fine-grained allow policies (user u1 view+manage, client c1 manage, role-based group g1 manage)
    for res_type, res_id, scope, subj_type, subj_id in [
        ("user", u1_id, "view", "user", delegated_uid),
        ("user", u1_id, "manage", "user", delegated_uid),
        ("client", c1_pk, "manage", "user", delegated_uid),
        ("group", g1_id, "manage", "role", helper_role["id"]),
    ]:
        st, p = req(
            api,
            "POST",
            f"/admin/realms/{r1_id}/admin-permissions",
            {
                "resourceType": res_type,
                "resourceId": res_id,
                "scope": scope,
                "effect": "allow",
                "subjectType": subj_type,
                "subjectId": subj_id,
            },
            bearer=realm_admin_tok,
        )
        record(f"create allow policy {res_type}:{scope}", 201, st)

    # 4. Delegated user can access ONLY granted resources
    st, u1_rep = req(api, "GET", f"/admin/realms/{r1_id}/users/{u1_id}", bearer=delegated_tok)
    record("delegated allowed GET u1", 200, st)
    record("u1 username matches", "target-u1", u1_rep["username"])

    st, _ = req(api, "PUT", f"/admin/realms/{r1_id}/users/{u1_id}", {"firstName": "Delegated"}, bearer=delegated_tok)
    record("delegated allowed PUT u1", 204, st)

    st, _ = req(api, "GET", f"/admin/realms/{r1_id}/users/{u2_id}", bearer=delegated_tok)
    record("delegated denied sibling GET u2", 403, st)
    st, _ = req(api, "PUT", f"/admin/realms/{r1_id}/users/{u2_id}", {"firstName": "Hacked"}, bearer=delegated_tok)
    record("delegated denied sibling PUT u2", 403, st)

    st, _ = req(api, "PUT", f"/admin/realms/{r1_id}/clients/{c1_pk}", {"enabled": False}, bearer=delegated_tok)
    record("delegated allowed PUT c1", 204, st)
    st, _ = req(api, "PUT", f"/admin/realms/{r1_id}/clients/{c2_pk}", {"enabled": False}, bearer=delegated_tok)
    record("delegated denied sibling PUT c2", 403, st)

    # Role-based fine-grained policy on g1
    st, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/groups/{g1_id}", bearer=delegated_tok)
    record("delegated allowed role-based DELETE g1", 204, st)
    st, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/groups/{g2_id}", bearer=delegated_tok)
    record("delegated denied sibling DELETE g2", 403, st)

    # Still cannot list or create policies
    st, _ = req(api, "GET", f"/admin/realms/{r1_id}/admin-permissions", bearer=delegated_tok)
    record("anti-escalation: delegated cannot list policies", 403, st)

    # 5. Explicit deny overrides broad realm-admin role
    st, deny_pol = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/admin-permissions",
        {
            "resourceType": "user",
            "resourceId": u2_id,
            "scope": "manage",
            "effect": "deny",
            "subjectType": "user",
            "subjectId": realm_admin_uid,
        },
        bearer=realm_admin_tok,
    )
    record("create explicit deny policy on u2 for realm_admin", 201, st)
    deny_id = deny_pol["id"]

    st, _ = req(api, "PUT", f"/admin/realms/{r1_id}/users/{u2_id}", {"firstName": "Blocked"}, bearer=realm_admin_tok)
    record("explicit deny overrides broad role on PUT u2", 403, st)
    st, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/users/{u2_id}", bearer=realm_admin_tok)
    record("explicit deny overrides broad role on DELETE u2", 403, st)

    # Evaluate endpoint
    st, eval_deny = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/admin-permissions/evaluate",
        {"userId": realm_admin_uid, "resourceType": "user", "resourceId": u2_id, "scope": "manage"},
        bearer=realm_admin_tok,
    )
    record("evaluate deny policy status", 200, st)
    record("evaluate deny decision", "deny", eval_deny["decision"])
    record("evaluate deny matchedPolicyId", deny_id, eval_deny["matchedPolicyId"])

    st, eval_allow = req(
        api,
        "POST",
        f"/admin/realms/{r1_id}/admin-permissions/evaluate",
        {"userId": delegated_uid, "resourceType": "user", "resourceId": u1_id, "scope": "manage"},
        bearer=realm_admin_tok,
    )
    record("evaluate allow policy status", 200, st)
    record("evaluate allow decision", True, eval_allow["allowed"])

    # 6. Deleting deny policy restores broad role access
    st, _ = req(api, "DELETE", f"/admin/realms/{r1_id}/admin-permissions/{deny_id}", bearer=realm_admin_tok)
    record("delete deny policy", 204, st)

    st, _ = req(api, "PUT", f"/admin/realms/{r1_id}/users/{u2_id}", {"firstName": "Restored"}, bearer=realm_admin_tok)
    record("broad role restored after deny policy deleted", 204, st)

    # 7. Audit events recorded
    st, evs = req(api, "GET", f"/admin/realms/{r1_id}/events?max=100", bearer=realm_admin_tok)
    record("list audit events", 200, st)
    types = {e["type"] for e in evs}
    record("audit records fgap_policy_created", True, "kc_admin.fgap_policy_created" in types)
    record("audit records fgap_policy_deleted", True, "kc_admin.fgap_policy_deleted" in types)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    env = load_env()
    admin_secret = env["ADMIN_API_TOKEN"]
    api_bin = ROOT / "backend/target/debug/identity-api"
    if not api_bin.exists():
        raise SystemExit(f"missing {api_bin}; run cargo build -p identity-api")

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    api_url = f"http://127.0.0.1:{port}"

    with disposable_postgres(db_name="identity_fgap_test") as (db_url, psql_fn):
        api_env = env.copy()
        api_env.update(
            {
                "DATABASE_URL": db_url,
                "LISTEN_ADDR": f"127.0.0.1:{port}",
                "BROWSER_ORIGIN": f"http://localhost:{port}",
                "WEBAUTHN_ORIGIN": f"http://localhost:{port}",
                "ALLOW_INSECURE_BROWSER_COOKIES": "true",
                "RUST_LOG": "warn",
            }
        )
        log_path = OUT / "api.log"
        with log_path.open("w") as logf:
            proc = subprocess.Popen([str(api_bin)], env=api_env, stdout=logf, stderr=logf)
            try:
                for _ in range(80):
                    try:
                        st, _ = req(api_url, "GET", "/health")
                        if st == 200:
                            break
                    except Exception:
                        pass
                    time.sleep(0.2)
                else:
                    raise RuntimeError("identity-api did not become healthy")
                run_checks(api_url, admin_secret, psql_fn)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()

    summary = {
        "task_id": "KC-ADMIN-FINE-GRAINED-AUTHZ",
        "passed": sum(1 for c in CHECKS if c["pass"]),
        "total": len(CHECKS),
        "all_passed": all(c["pass"] for c in CHECKS),
    }
    (OUT / "runtime-results.json").write_text(json.dumps({"summary": summary, "checks": CHECKS}, indent=2) + "\n")
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"PASS: KC-ADMIN-FINE-GRAINED-AUTHZ {summary['passed']}/{summary['total']} checks passed")


if __name__ == "__main__":
    main()
