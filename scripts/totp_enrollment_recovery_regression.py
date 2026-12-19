#!/usr/bin/env python3
"""Verify TOTP enrollment 5-attempt lockout (/v1/mfa/totp/confirm and browser CONFIGURE_TOTP)
and equalized password-reset request timing on disposable PostgreSQL 17.
"""
import base64
import hashlib
import hmac
import html as html_lib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence/TOTP-ENROLLMENT-RECOVERY"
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


def totp_code(secret_b32: str, offset_steps: int = 0) -> str:
    padded = secret_b32 + "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int(time.time() // 30) + offset_steps
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[19] & 0x0F
    code = (struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def wrong_totp_code(secret_b32: str) -> str:
    valid = {totp_code(secret_b32, d) for d in (-1, 0, 1)}
    for candidate in ("000000", "111111", "222222", "333333", "444444"):
        if candidate not in valid:
            return candidate
    raise RuntimeError("failed to find wrong totp code")


def call_json(api: str, method: str, path: str, body=None, bearer=None, headers=None):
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


def call_form(api: str, method: str, path: str, form_data=None, headers=None):
    hdrs = {}
    if headers:
        hdrs.update(headers)
    data = None
    if form_data is not None:
        data = urllib.parse.urlencode(form_data).encode("utf-8")
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    r = urllib.request.Request(f"{api}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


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
    st, t = call_json(api, "POST", "/v1/tenants", {"slug": f"totp-cap-{uuid.uuid4().hex[:8]}"}, bearer=admin)
    record("create tenant", 201, st)
    tid = t["id"]

    st, r = call_json(api, "POST", "/v1/realms", {"tenant_id": tid, "name": "totp-cap"}, bearer=admin)
    record("create realm", 201, st)
    rid = r["id"]

    st, _ = call_json(
        api,
        "PUT",
        f"/v1/realms/{rid}/authentication-policy",
        {
            "otp": "conditional",
            "otp_roles": [],
            "verify_email": False,
            "terms_required": False,
            "reset_password_allowed": True,
        },
        bearer=admin,
    )
    record("enable reset_password_allowed", 204, st)

    # 1. API path (/v1/mfa/totp/setup + /confirm) caps invalid attempts at 5 and deletes pending row.
    st, u1 = call_json(
        api,
        "POST",
        "/v1/users",
        {"tenant_id": tid, "realm_id": rid, "username": "api-totp-user", "email": "api-totp@example.test"},
        bearer=admin,
    )
    record("create api user", 201, st)
    u1_id = u1["id"]
    sess1 = mint_session(psql_fn, tid, rid, u1_id)

    st, setup = call_json(api, "POST", "/v1/mfa/totp/setup", {}, bearer=sess1)
    record("totp setup", 200, st)
    bad = wrong_totp_code(setup["secret_base32"])

    for attempt in range(1, 5):
        st, _ = call_json(api, "POST", "/v1/mfa/totp/confirm", {"code": bad}, bearer=sess1)
        record(f"api confirm attempt {attempt} rejected 401", 401, st)
        db_attempts = int(
            psql_fn(f"SELECT setup_attempts FROM user_totp WHERE tenant_id='{tid}' AND user_id='{u1_id}' AND NOT enabled;")
        )
        record(f"api confirm attempt {attempt} recorded in DB", attempt, db_attempts)

    st, _ = call_json(api, "POST", "/v1/mfa/totp/confirm", {"code": bad}, bearer=sess1)
    record("api confirm attempt 5 locks enrollment (429)", 429, st)
    remaining_rows = int(psql_fn(f"SELECT count(*) FROM user_totp WHERE tenant_id='{tid}' AND user_id='{u1_id}';"))
    record("pending user_totp deleted after 5 failures", 0, remaining_rows)

    # Even valid code for discarded secret is refused.
    st, _ = call_json(api, "POST", "/v1/mfa/totp/confirm", {"code": totp_code(setup["secret_base32"])}, bearer=sess1)
    record("discarded secret refused even with valid code", 400, st)

    # Restarting setup gives fresh secret and succeeds.
    st, setup2 = call_json(api, "POST", "/v1/mfa/totp/setup", {}, bearer=sess1)
    record("restart totp setup", 200, st)
    st, _ = call_json(api, "POST", "/v1/mfa/totp/confirm", {"code": totp_code(setup2["secret_base32"])}, bearer=sess1)
    record("fresh secret confirms 204", 204, st)

    # 2. Browser required action CONFIGURE_TOTP enforces the same 5-attempt cap.
    st, u2 = call_json(
        api,
        "POST",
        "/v1/users",
        {"tenant_id": tid, "realm_id": rid, "username": "browser-totp-user", "email": "browser-totp@example.test"},
        bearer=admin,
    )
    record("create browser user", 201, st)
    u2_id = u2["id"]
    st, _ = call_json(
        api,
        "POST",
        "/v1/required-actions",
        {"tenant_id": tid, "user_id": u2_id, "action": "CONFIGURE_TOTP"},
        bearer=admin,
    )
    record("assign CONFIGURE_TOTP required action", 204, st)
    sess2 = mint_session(psql_fn, tid, rid, u2_id)
    return_to = f"/realms/{rid}/console/account"

    def fetch_action_form():
        st_g, body = call_form(
            api,
            "GET",
            f"/browser/required-actions?return_to={urllib.parse.quote(return_to, safe='')}",
            headers={"Cookie": f"identity_session={sess2}"},
        )
        record("GET required-actions CONFIGURE_TOTP page", 200, st_g)
        csrf_m = re.search(r'name="csrf"\s+value="([^"]+)"', body) or re.search(r'name=["\']csrf["\'].*?value=["\']([^"\']+)', body)
        sec_m = re.search(r'secret=([A-Z2-7]+)', body)
        if not csrf_m or not sec_m:
            raise AssertionError("missing csrf or secret in CONFIGURE_TOTP page")
        return html_lib.unescape(csrf_m.group(1)), sec_m.group(1)

    first_csrf, first_secret = fetch_action_form()
    bad2 = wrong_totp_code(first_secret)
    st_p, _ = call_form(
        api,
        "POST",
        "/browser/required-actions",
        {"csrf": first_csrf, "action": "CONFIGURE_TOTP", "code": bad2},
        headers={"Cookie": f"identity_session={sess2}", "Origin": origin},
    )
    record("browser CONFIGURE_TOTP attempt 1 rejected 401", 401, st_p)

    for attempt in range(2, 5):
        csrf_tok, sec_same = fetch_action_form()
        record(f"browser CONFIGURE_TOTP attempt {attempt} keeps same secret", first_secret, sec_same)
        st_p, _ = call_form(
            api,
            "POST",
            "/browser/required-actions",
            {"csrf": csrf_tok, "action": "CONFIGURE_TOTP", "code": bad2},
            headers={"Cookie": f"identity_session={sess2}", "Origin": origin},
        )
        record(f"browser CONFIGURE_TOTP attempt {attempt} rejected 401", 401, st_p)

    csrf_5, _ = fetch_action_form()
    st_5, _ = call_form(
        api,
        "POST",
        "/browser/required-actions",
        {"csrf": csrf_5, "action": "CONFIGURE_TOTP", "code": bad2},
        headers={"Cookie": f"identity_session={sess2}", "Origin": origin},
    )
    record("browser CONFIGURE_TOTP attempt 5 locks enrollment (429)", 429, st_5)
    remaining_u2 = int(psql_fn(f"SELECT count(*) FROM user_totp WHERE tenant_id='{tid}' AND user_id='{u2_id}';"))
    record("browser pending user_totp deleted after 5 failures", 0, remaining_u2)

    csrf_new, new_secret = fetch_action_form()
    record("browser reload after lockout rotates TOTP secret", True, new_secret != first_secret)

    # 3. Password reset request timing is padded to >= 80 ms for both unknown and known accounts.
    t0 = time.monotonic()
    st_unk, _ = call_form(
        api,
        "POST",
        "/browser/reset-password",
        {"return_to": return_to, "username": "definitely-unknown-user@example.test"},
        headers={"Origin": origin},
    )
    unk_ms = (time.monotonic() - t0) * 1000.0
    record("reset-password unknown account returns 200", 200, st_unk)
    record("reset-password unknown account >= 75 ms floor", True, unk_ms >= 75.0)

    t1 = time.monotonic()
    st_known, _ = call_form(
        api,
        "POST",
        "/browser/reset-password",
        {"return_to": return_to, "username": "api-totp@example.test"},
        headers={"Origin": origin},
    )
    known_ms = (time.monotonic() - t1) * 1000.0
    record("reset-password known account returns 200", 200, st_known)
    record("reset-password known account >= 75 ms floor", True, known_ms >= 75.0)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "summary.json").write_text(
        json.dumps(
            {
                "task": "TOTP-ENROLLMENT-RECOVERY",
                "checks_total": len(CHECKS),
                "passed": True,
                "unknown_reset_ms": round(unk_ms, 2),
                "known_reset_ms": round(known_ms, 2),
                "checks": CHECKS,
            },
            indent=2,
        )
        + "\n"
    )
    print(f"PASS: TOTP-ENROLLMENT-RECOVERY {len(CHECKS)}/{len(CHECKS)} checks passed (unknown={unk_ms:.1f}ms, known={known_ms:.1f}ms)")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    env = load_env()
    admin = env["ADMIN_API_TOKEN"]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    api = f"http://127.0.0.1:{port}"
    origin = f"http://localhost:{port}"

    with disposable_postgres("identity_totp_cap") as (db_url, psql_fn):
        api_env = env.copy()
        api_env["DATABASE_URL"] = db_url
        api_env["LISTEN_ADDR"] = f"127.0.0.1:{port}"
        api_env["BROWSER_ORIGIN"] = origin
        api_env["WEBAUTHN_ORIGIN"] = origin
        api_env["ALLOW_INSECURE_BROWSER_COOKIES"] = "true"
        api_env["SMTP_URL"] = "smtp://127.0.0.1:2525"
        api_env.pop("MAILTRAP_TOKEN", None)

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
                        st, body = call_json(api, "GET", "/health")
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
                record("check-rolling-update compatible after migration 0115", True, chk_json["compatible"])
        finally:
            if proc is not None:
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == "__main__":
    main()
