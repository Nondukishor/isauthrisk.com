#!/usr/bin/env python3
"""Verify environment-scoped audit feeds, security summaries, and daily failed-login metrics
across multiple environments (realms) of the same tenant on disposable PostgreSQL 17.
"""
import datetime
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
OUT = ROOT / "evidence/ENV-AUDIT-ISOLATION"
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


def mint_session(psql_fn, tenant_id: str, realm_id: str, user_id: str) -> str:
    tok = secrets.token_hex(48)
    tok_hash = hashlib.sha256(tok.encode()).hexdigest()
    psql_fn(
        f"INSERT INTO user_sessions(token_hash,tenant_id,realm_id,user_id,expires_at,amr,acr) "
        f"VALUES (decode('{tok_hash}','hex'),'{tenant_id}','{realm_id}','{user_id}',"
        f"now()+interval '1 hour','[\"pwd\"]'::jsonb,'urn:identity:loa:1');"
    )
    return tok


def run_checks(api: str, origin: str, admin: str, psql_fn):
    st, t = req(api, "POST", "/v1/tenants", {"slug": f"env-audit-{uuid.uuid4().hex[:8]}"}, bearer=admin)
    record("create tenant", 201, st)
    tid = t["id"]

    st, dev = req(api, "POST", "/v1/realms", {"tenant_id": tid, "name": "dev-env", "environment": "development"}, bearer=admin)
    record("create dev realm", 201, st)
    dev_id = dev["id"]

    st, stg = req(api, "POST", "/v1/realms", {"tenant_id": tid, "name": "stg-env", "environment": "staging"}, bearer=admin)
    record("create staging realm", 201, st)
    stg_id = stg["id"]

    st, dev_org = req(api, "POST", "/v1/organizations", {"tenant_id": tid, "realm_id": dev_id, "name": "DevRoot"}, bearer=admin)
    record("create dev root org", 201, st)
    dev_org_id = dev_org["id"]

    st, _ = req(api, "POST", "/v1/organizations", {"tenant_id": tid, "realm_id": stg_id, "name": "StgRoot"}, bearer=admin)
    record("create staging root org", 201, st)

    st, owner_role = req(
        api,
        "POST",
        "/v1/roles",
        {
            "tenant_id": tid,
            "realm_id": dev_id,
            "name": "ws-op-audit",
            "permissions": ["admin:audit:read", "admin:subscription:read", "admin:users:read"],
        },
        bearer=admin,
    )
    record("create workspace operator role", 201, st)
    psql_fn(f"UPDATE roles SET workspace_operator=true WHERE id='{owner_role['id']}';")

    st, owner = req(
        api,
        "POST",
        "/v1/users",
        {"tenant_id": tid, "realm_id": dev_id, "username": "ws-owner", "email": "ws-owner@example.test"},
        bearer=admin,
    )
    record("create owner user", 201, st)
    owner_id = owner["id"]
    req(api, "POST", "/v1/memberships", {"tenant_id": tid, "organization_id": dev_org_id, "user_id": owner_id}, bearer=admin)
    req(
        api,
        "POST",
        "/v1/role-assignments",
        {"tenant_id": tid, "organization_id": dev_org_id, "user_id": owner_id, "role_id": owner_role["id"], "scope": "subtree"},
        bearer=admin,
    )
    owner_sess = mint_session(psql_fn, tid, dev_id, owner_id)
    hdrs = {"Cookie": f"identity_session={owner_sess}", "Origin": origin}

    # Create one distinct user in each environment and generate distinct failed-login counts.
    st, dev_u = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": dev_id, "username": "dev-only-user"}, bearer=admin)
    record("create dev user", 201, st)
    st, stg_u = req(api, "POST", "/v1/users", {"tenant_id": tid, "realm_id": stg_id, "username": "stg-only-user"}, bearer=admin)
    record("create staging user", 201, st)

    # 3 failed logins in dev, 1 failed login in staging.
    for _ in range(3):
        st_l, _ = req(api, "POST", "/v1/login", {"tenant_id": tid, "realm_id": dev_id, "username": "dev-only-user", "password": "WrongPassword123!"})
        record("dev failed login returns 401", 401, st_l)
    st_l, _ = req(api, "POST", "/v1/login", {"tenant_id": tid, "realm_id": stg_id, "username": "stg-only-user", "password": "WrongPassword123!"})
    record("staging failed login returns 401", 401, st_l)

    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    st_da, dev_an = req(api, "GET", f"/realms/{dev_id}/buyer-api/activity-analytics", headers=hdrs)
    record("GET dev activity-analytics 200", 200, st_da)
    dev_today = next(row for row in dev_an["daily"] if row["day"] == today)
    record("dev failed_logins isolated to dev (3)", 3, dev_today["failed_logins"])

    st_sa, stg_an = req(api, "GET", f"/realms/{stg_id}/buyer-api/activity-analytics", headers=hdrs)
    record("GET staging activity-analytics 200", 200, st_sa)
    stg_today = next(row for row in stg_an["daily"] if row["day"] == today)
    record("staging failed_logins isolated to staging (1)", 1, stg_today["failed_logins"])

    # Activity feeds are environment-isolated.
    st_df, dev_feed = req(api, "GET", f"/realms/{dev_id}/buyer-api/activity?days=1", headers=hdrs)
    record("GET dev activity feed 200", 200, st_df)
    dev_res = {e.get("resource_id") for e in dev_feed}
    record("dev feed includes dev_u", True, dev_u["id"] in dev_res)
    record("dev feed excludes stg_u", False, stg_u["id"] in dev_res)

    st_sf, stg_feed = req(api, "GET", f"/realms/{stg_id}/buyer-api/activity?days=1", headers=hdrs)
    record("GET staging activity feed 200", 200, st_sf)
    stg_res = {e.get("resource_id") for e in stg_feed}
    record("staging feed includes stg_u", True, stg_u["id"] in stg_res)
    record("staging feed excludes dev_u", False, dev_u["id"] in stg_res)

    # Summary recent_security_events is environment-isolated (3 login.failed in dev vs 1 in staging).
    st_ds, dev_sum = req(api, "GET", f"/realms/{dev_id}/buyer-api/summary", headers=hdrs)
    record("GET dev summary 200", 200, st_ds)
    st_ss, stg_sum = req(api, "GET", f"/realms/{stg_id}/buyer-api/summary", headers=hdrs)
    record("GET staging summary 200", 200, st_ss)
    record("dev recent_security_events counts dev only (3)", 3, dev_sum["recent_security_events"])
    record("staging recent_security_events counts staging only (1)", 1, stg_sum["recent_security_events"])

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "summary.json").write_text(
        json.dumps({"task": "ENV-AUDIT-ISOLATION", "checks_total": len(CHECKS), "passed": True, "checks": CHECKS}, indent=2) + "\n"
    )
    print(f"PASS: ENV-AUDIT-ISOLATION {len(CHECKS)}/{len(CHECKS)} checks passed")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    env = load_env()
    admin = env["ADMIN_API_TOKEN"]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    api = f"http://127.0.0.1:{port}"
    origin = f"http://localhost:{port}"

    with disposable_postgres("identity_env_audit") as (db_url, psql_fn):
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
                chk = subprocess.run(
                    [str(ROOT / "backend/target/debug/identity-api"), "--check-rolling-update"],
                    env=api_env,
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                chk_json = json.loads(chk.stdout)
                record("check-rolling-update compatible after migration 0116", True, chk_json["compatible"])
        finally:
            if proc is not None:
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == "__main__":
    main()
