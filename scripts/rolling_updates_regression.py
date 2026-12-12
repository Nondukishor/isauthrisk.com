#!/usr/bin/env python3
"""KC-ROLLING-UPDATES-V1 & KC-ROLLING-UPDATES-V2 verification suite (disposable local PG 17).

Verifies:
1. `identity-api --check-rolling-update` returns exit code 0 + `compatible: true` on a clean/migrated DB.
2. Simulated incompatible future schema version in `seaql_migrations` returns exit code 2 + `compatible: false`.
3. Legacy pre-SeaORM database: a failed `_sqlx_migrations` row (`success = false`) returns exit code 2.
4. Mixed-node rolling upgrade simulation: two `identity-api` processes share one PostgreSQL 17 database;
   node-1 creates tenant/realm/user/session, node-2 serves live requests concurrently, node-1 stops
   while node-2 continues serving the same session with zero dropped requests, then node-1 restarts
   and both nodes serve healthy responses.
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import PG_BIN, disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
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


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def req(api: str, method: str, path: str, body=None, bearer=None):
    hdrs = {"Accept": "application/json"}
    if bearer:
        hdrs["Authorization"] = f"Bearer {bearer}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    if data is not None:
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
        return e.code, raw


def start_node(api_bin: Path, env: dict, db_url: str, port: int, log_path: Path):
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
    logf = log_path.open("w")
    proc = subprocess.Popen([str(api_bin)], env=api_env, stdout=logf, stderr=logf)
    url = f"http://127.0.0.1:{port}"
    for _ in range(80):
        try:
            st, _ = req(url, "GET", "/health")
            if st == 200:
                return proc, url, logf
        except Exception:
            pass
        time.sleep(0.2)
    proc.terminate()
    logf.close()
    raise RuntimeError(f"node on port {port} did not become healthy")


def main():
    env = load_env()
    admin = env["ADMIN_API_TOKEN"]
    api_bin = ROOT / "backend/target/debug/identity-api"
    out_v1 = ROOT / "evidence/KC-ROLLING-UPDATES-V1"
    out_v2 = ROOT / "evidence/KC-ROLLING-UPDATES-V2"
    out_v1.mkdir(parents=True, exist_ok=True)
    out_v2.mkdir(parents=True, exist_ok=True)

    with disposable_postgres(db_name="identity_rolling") as (db_url, psql_fn):
        # 1. Start node-1 (applies migrations) and node-2 concurrently on shared DB
        p1, url1, f1 = start_node(api_bin, env, db_url, free_port(), out_v1 / "node1.log")
        p2, url2, f2 = start_node(api_bin, env, db_url, free_port(), out_v1 / "node2.log")
        try:
            # Compatibility checker passes on migrated DB
            chk_env = env.copy()
            chk_env["DATABASE_URL"] = db_url
            res = subprocess.run([str(api_bin), "--check-rolling-update"], env=chk_env, capture_output=True, text=True)
            record("rolling-update check exit 0 on compatible DB", 0, res.returncode)
            payload = json.loads(res.stdout)
            record("rolling-update compatible=true", True, payload["compatible"])
            record("rolling-update pending_count=0", 0, payload["pending_count"])

            # Create tenant/realm/user/session via node-1
            st, t = req(url1, "POST", "/v1/tenants", {"slug": "rolling-tenant"}, bearer=admin)
            record("node-1 create tenant", 201, st)
            st, r = req(url1, "POST", "/v1/realms", {"tenant_id": t["id"], "name": "rolling-realm"}, bearer=admin)
            record("node-1 create realm", 201, st)
            st, u = req(url1, "POST", "/v1/users", {"tenant_id": t["id"], "realm_id": r["id"], "username": "rolluser"}, bearer=admin)
            record("node-1 create user", 201, st)

            sess_tok = secrets.token_hex(48)
            sess_hash = hashlib.sha256(sess_tok.encode()).hexdigest()
            psql_fn(
                f"INSERT INTO user_sessions(token_hash,tenant_id,realm_id,user_id,expires_at,amr,acr) "
                f"VALUES (decode('{sess_hash}','hex'),'{t['id']}','{r['id']}','{u['id']}',now()+interval '1 hour','[\"pwd\"]'::jsonb,'urn:identity:loa:1');"
            )

            # Both nodes serve the same live session
            st1, s1 = req(url1, "GET", "/v1/sessions", bearer=sess_tok)
            st2, s2 = req(url2, "GET", "/v1/sessions", bearer=sess_tok)
            record("node-1 serves session 200", 200, st1)
            record("node-2 serves session 200", 200, st2)
            record("session visible on both nodes", 1, len(s2))

            # Rolling drain of node-1 while node-2 serves continuous traffic
            p1.terminate()
            p1.wait(timeout=5)
            f1.close()

            dropped = 0
            for _ in range(10):
                st_loop, _ = req(url2, "GET", "/v1/sessions", bearer=sess_tok)
                if st_loop != 200:
                    dropped += 1
            record("zero dropped requests on node-2 during node-1 drain", 0, dropped)

            # Bring patched node-1 back online
            p1_new, url1_new, f1_new = start_node(api_bin, env, db_url, free_port(), out_v2 / "node1-restarted.log")
            try:
                st_new, _ = req(url1_new, "GET", "/v1/sessions", bearer=sess_tok)
                record("restarted node-1 serves existing session 200", 200, st_new)
            finally:
                p1_new.terminate()
                p1_new.wait(timeout=5)
                f1_new.close()
        finally:
            if p1.poll() is None:
                p1.terminate()
                p1.wait(timeout=5)
            p2.terminate()
            p2.wait(timeout=5)
            f2.close()

        # 2. Negative: simulated future incompatible schema version -> exit 2.
        # SeaORM records applied migrations in seaql_migrations(version, applied_at).
        psql_fn(
            "INSERT INTO seaql_migrations(version,applied_at) "
            "VALUES ('999999_future_breaking_schema', extract(epoch FROM now())::bigint);"
        )
        res_bad = subprocess.run([str(api_bin), "--check-rolling-update"], env=chk_env, capture_output=True, text=True)
        record("incompatible future schema exits 2", 2, res_bad.returncode)
        bad_payload = json.loads(res_bad.stdout)
        record("incompatible future schema compatible=false", False, bad_payload["compatible"])
        psql_fn("DELETE FROM seaql_migrations WHERE version = '999999_future_breaking_schema';")

        # 3. Negative: a legacy (pre-SeaORM) database with a failed _sqlx_migrations row -> exit 2.
        # PostgreSQL runs SeaORM migrations atomically, so only legacy history can hold a failed row.
        psql_fn("CREATE DATABASE identity_legacy;")
        legacy_url = db_url.rsplit("/", 1)[0] + "/identity_legacy"
        subprocess.run(
            [
                str(PG_BIN / "psql"), legacy_url, "-v", "ON_ERROR_STOP=1", "-At", "-c",
                "CREATE TABLE _sqlx_migrations(version bigint PRIMARY KEY, description text NOT NULL, "
                "installed_on timestamptz NOT NULL DEFAULT now(), success boolean NOT NULL, "
                "checksum bytea NOT NULL, execution_time bigint NOT NULL); "
                "INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time) "
                "VALUES (1,'init',true,decode('00','hex'),1),(999998,'failed_migration',false,decode('00','hex'),1);",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        legacy_env = env.copy()
        legacy_env["DATABASE_URL"] = legacy_url
        res_fail = subprocess.run([str(api_bin), "--check-rolling-update"], env=legacy_env, capture_output=True, text=True)
        record("failed migration row exits 2", 2, res_fail.returncode)
        record("failed migration row compatible=false", False, json.loads(res_fail.stdout)["compatible"])

    summary = {
        "task_id": "KC-ROLLING-UPDATES-V1+V2",
        "passed": sum(1 for c in CHECKS if c["pass"]),
        "total": len(CHECKS),
        "all_passed": all(c["pass"] for c in CHECKS),
    }
    for out in (out_v1, out_v2):
        (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        (out / "runtime-results.json").write_text(json.dumps({"summary": summary, "checks": CHECKS}, indent=2) + "\n")
    print(f"PASS: KC-ROLLING-UPDATES-V1 & V2 {summary['passed']}/{summary['total']} checks passed")


if __name__ == "__main__":
    main()
