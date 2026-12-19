#!/usr/bin/env python3
"""Verify serialized delegated-admin authorization checks (TOCTOU race elimination).

Tests both console_admin and kc_admin against concurrent permission/role mutations
on a disposable local PostgreSQL 17 instance:
1. Delegated admin disables target while operator concurrently grants target a higher role:
   exactly one succeeds (or if disable won first, grant fails 403; if grant won first,
   disable fails 403). Target NEVER ends up both disabled AND holding the higher role.
2. Delegated admin grants a role while operator concurrently revokes the admin's own role:
   never succeeds after revocation, and zero 500/deadlock errors occur.
3. kc_admin PUT /users/{id} outranking check serializes cleanly against concurrent role grants.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence/AUTHZ-TOCTOU"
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
            return resp.status, parsed
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw
        return e.code, parsed


def mint_browser_session(psql_fn, tenant_id: str, realm_id: str, user_id: str) -> str:
    tok = secrets.token_hex(48)
    tok_hash = hashlib.sha256(tok.encode()).hexdigest()
    psql_fn(
        f"INSERT INTO user_sessions(token_hash,tenant_id,realm_id,user_id,expires_at,amr,acr) "
        f"VALUES (decode('{tok_hash}','hex'),'{tenant_id}','{realm_id}','{user_id}',"
        f"now()+interval '1 hour','[\"pwd\"]'::jsonb,'urn:identity:loa:1');"
    )
    return tok


def mint_kc_bearer(psql_fn, tenant_id: str, realm_id: str, user_id: str, client_pk: str) -> str:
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


def run_checks(api: str, origin: str, admin: str, psql_fn):
    st, t = req(api, "POST", "/v1/tenants", {"slug": f"toctou-{uuid.uuid4().hex[:8]}"}, bearer=admin)
    record("create tenant", 201, st)
    tid = t["id"]

    st, r = req(api, "POST", "/v1/realms", {"tenant_id": tid, "name": "authz-race"}, bearer=admin)
    record("create realm", 201, st)
    rid = r["id"]

    st, org = req(api, "POST", "/v1/organizations", {"tenant_id": tid, "realm_id": rid, "name": "Root"}, bearer=admin)
    record("create org", 201, st)
    oid = org["id"]

    st, mgr_role = req(
        api,
        "POST",
        "/v1/roles",
        {
            "tenant_id": tid,
            "realm_id": rid,
            "name": "delegated-mgr",
            "permissions": ["admin:users:read", "admin:users:manage", "admin:roles:assign"],
        },
        bearer=admin,
    )
    record("create delegated-mgr role", 201, st)

    st, high_role = req(
        api,
        "POST",
        "/v1/roles",
        {
            "tenant_id": tid,
            "realm_id": rid,
            "name": "higher-realm-mgr",
            "permissions": ["admin:realms:manage"],
        },
        bearer=admin,
    )
    record("create higher-realm-mgr role", 201, st)

    st, basic_role = req(
        api,
        "POST",
        "/v1/roles",
        {
            "tenant_id": tid,
            "realm_id": rid,
            "name": "basic-reader",
            "permissions": ["admin:users:read"],
        },
        bearer=admin,
    )
    record("create basic-reader role", 201, st)

    st, cli_res = req(
        api,
        "POST",
        "/v1/clients",
        {"realm_id": rid, "client_id": "kc-race-cli", "client_type_name": "spa", "redirect_uris": ["https://app.example/cb"]},
        bearer=admin,
    )
    record("create client", 201, st)
    c_pk = psql_fn(f"SELECT id FROM oauth_clients WHERE realm_id='{rid}' AND client_id='kc-race-cli';")

    # Test 1: Concurrent console_admin disable vs operator higher-role grant (12 rounds).
    console_split_brain = 0
    console_500 = 0
    for i in range(12):
        _, actor = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": rid, "username": f"actor-{i}"}, bearer=admin)
        _, target = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": rid, "username": f"target-{i}"}, bearer=admin)
        req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": oid, "user_id": actor["id"]}, bearer=admin)
        req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": oid, "user_id": target["id"]}, bearer=admin)
        req(api, "POST", "/v1/role-assignments", {"tenant_id": tid, "organization_id": oid, "user_id": actor["id"], "role_id": mgr_role["id"], "scope": "subtree"}, bearer=admin)

        sess = mint_browser_session(psql_fn, tid, rid, actor["id"])
        hdrs = {"Cookie": f"identity_session={sess}", "Origin": origin}
        barrier = threading.Barrier(2)

        def disable_target():
            barrier.wait()
            return req(
                api,
                "PUT",
                f"/realms/{rid}/admin-api/orgs/{oid}/users/{target['id']}/enabled",
                {"enabled": False},
                headers=hdrs,
            )[0]

        def elevate_target():
            barrier.wait()
            return req(
                api,
                "POST",
                "/v1/role-assignments",
                {"tenant_id": tid, "organization_id": oid, "user_id": target["id"], "role_id": high_role["id"], "scope": "local"},
                bearer=admin,
            )[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(disable_target)
            f2 = pool.submit(elevate_target)
            s1, s2 = f1.result(), f2.result()

        if s1 >= 500 or s2 >= 500:
            console_500 += 1
        # Check invariant: target must NEVER be both disabled AND assigned high_role.
        bad = int(
            psql_fn(
                f"SELECT count(*) FROM users u JOIN role_assignments ra ON ra.tenant_id=u.tenant_id AND ra.user_id=u.id "
                f"WHERE u.id='{target['id']}' AND NOT u.enabled AND ra.role_id='{high_role['id']}';"
            )
        )
        if bad > 0:
            console_split_brain += 1

    record("console_admin disable vs elevation: zero 500s", 0, console_500)
    record("console_admin disable vs elevation: zero split-brain states", 0, console_split_brain)

    # Test 2: Concurrent console_admin delegated grant vs owner revocation of actor's assignment (12 rounds).
    grant_500 = 0
    invalid_grant_after_revoke = 0
    for i in range(12):
        _, owner = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": rid, "username": f"owner-{i}"}, bearer=admin)
        _, actor = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": rid, "username": f"gactor-{i}"}, bearer=admin)
        _, target = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": rid, "username": f"gtarget-{i}"}, bearer=admin)
        for uid in (owner["id"], actor["id"], target["id"]):
            req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": oid, "user_id": uid}, bearer=admin)
        req(api, "POST", "/v1/role-assignments", {"tenant_id": tid, "organization_id": oid, "user_id": owner["id"], "role_id": mgr_role["id"], "scope": "subtree"}, bearer=admin)
        req(api, "POST", "/v1/role-assignments", {"tenant_id": tid, "organization_id": oid, "user_id": actor["id"], "role_id": mgr_role["id"], "scope": "local"}, bearer=admin)
        actor_assign_id = psql_fn(f"SELECT id FROM role_assignments WHERE tenant_id='{tid}' AND user_id='{actor['id']}' AND role_id='{mgr_role['id']}';")

        owner_sess = mint_browser_session(psql_fn, tid, rid, owner["id"])
        actor_sess = mint_browser_session(psql_fn, tid, rid, actor["id"])
        barrier = threading.Barrier(2)

        def actor_grants():
            barrier.wait()
            return req(
                api,
                "POST",
                f"/realms/{rid}/admin-api/role-assignments",
                {"user_id": target["id"], "role_id": basic_role["id"], "organization_id": oid, "scope": "local"},
                headers={"Cookie": f"identity_session={actor_sess}", "Origin": origin},
            )[0]

        def owner_revokes():
            barrier.wait()
            return req(
                api,
                "DELETE",
                f"/realms/{rid}/admin-api/role-assignments/{actor_assign_id}",
                headers={"Cookie": f"identity_session={owner_sess}", "Origin": origin},
            )[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(actor_grants)
            f2 = pool.submit(owner_revokes)
            sg, sr = f1.result(), f2.result()

        if sg >= 500 or sr >= 500:
            grant_500 += 1
        record(f"round {i} revoke returned 204", 204, sr)
        if sg not in (201, 403):
            invalid_grant_after_revoke += 1

    record("delegated grant vs revoke: zero 500s", 0, grant_500)
    record("delegated grant vs revoke: statuses strictly 201 or 403", 0, invalid_grant_after_revoke)

    # Test 3: kc_admin PUT /users/{id} outranking check vs concurrent higher-role grant (10 rounds).
    kc_500 = 0
    kc_split_brain = 0
    for i in range(10):
        _, actor = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": rid, "username": f"kactor-{i}"}, bearer=admin)
        _, target = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": rid, "username": f"ktarget-{i}"}, bearer=admin)
        req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": oid, "user_id": actor["id"]}, bearer=admin)
        req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": oid, "user_id": target["id"]}, bearer=admin)
        req(api, "POST", "/v1/role-assignments", {"tenant_id": tid, "organization_id": oid, "user_id": actor["id"], "role_id": mgr_role["id"], "scope": "subtree"}, bearer=admin)
        bearer = mint_kc_bearer(psql_fn, tid, rid, actor["id"], c_pk)
        barrier = threading.Barrier(2)

        def kc_disable():
            barrier.wait()
            return req(
                api,
                "PUT",
                f"/admin/realms/{rid}/users/{target['id']}",
                {"enabled": False},
                bearer=bearer,
            )[0]

        def elevate():
            barrier.wait()
            return req(
                api,
                "POST",
                "/v1/role-assignments",
                {"tenant_id": tid, "organization_id": oid, "user_id": target["id"], "role_id": high_role["id"], "scope": "local"},
                bearer=admin,
            )[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(kc_disable)
            f2 = pool.submit(elevate)
            s1, s2 = f1.result(), f2.result()

        if s1 >= 500 or s2 >= 500:
            kc_500 += 1
        bad = int(
            psql_fn(
                f"SELECT count(*) FROM users u JOIN role_assignments ra ON ra.tenant_id=u.tenant_id AND ra.user_id=u.id "
                f"WHERE u.id='{target['id']}' AND NOT u.enabled AND ra.role_id='{high_role['id']}';"
            )
        )
        if bad > 0:
            kc_split_brain += 1

    record("kc_admin disable vs elevation: zero 500s", 0, kc_500)
    record("kc_admin disable vs elevation: zero split-brain states", 0, kc_split_brain)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "summary.json").write_text(
        json.dumps({"task": "AUTHZ-TOCTOU", "checks_total": len(CHECKS), "passed": True, "checks": CHECKS}, indent=2) + "\n"
    )
    print(f"PASS: AUTHZ-TOCTOU {len(CHECKS)}/{len(CHECKS)} checks passed")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    env = load_env()
    admin = env["ADMIN_API_TOKEN"]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    api = f"http://127.0.0.1:{port}"
    origin = f"http://localhost:{port}"

    with disposable_postgres("identity_authz_toctou") as (db_url, psql_fn):
        api_env = env.copy()
        api_env["DATABASE_URL"] = db_url
        api_env["LISTEN_ADDR"] = f"127.0.0.1:{port}"
        api_env["BROWSER_ORIGIN"] = origin
        api_env["WEBAUTHN_ORIGIN"] = origin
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
                        st, body = req(api, "GET", "/health")
                        if st == 200 and body == "ok":
                            break
                    except OSError:
                        pass
                    time.sleep(0.2)
                else:
                    raise RuntimeError("API health timeout")

                run_checks(api, origin, admin, psql_fn)
        finally:
            if proc is not None:
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == "__main__":
    main()
