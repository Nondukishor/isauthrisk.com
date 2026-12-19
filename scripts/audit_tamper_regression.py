#!/usr/bin/env python3
"""Tamper-evident audit log, Ed25519 signed checkpoints, and protocol audit coverage regression suite.

Runs against disposable local PostgreSQL 17 instances and live `identity-api` processes.
Verifies:
- Forward-only upgrade backfill from pre-0114 `audit_events` rows + `--check-rolling-update`
- Per-tenant SHA-256 hash chaining, concurrent inserts, and zero-gap rollback behavior
- Protocol audit coverage (login failures, lockouts, OAuth consent/code/token/refresh-replay/revoke,
  TOTP enrollment & challenge pass/fail, session logout/revoke/revoke-all, OIDC signing key rotation)
  with zero secret or credential leakage
- Ed25519 checkpoint key initialization, immutability triggers, key rotation, and JWKS exposure
- Signed checkpoint creation, checkpoint chaining, SIEM redaction preservation, and independent
  offline pure-Python verification of exported bundles
- Buyer API RBAC (`admin:audit:read`), browser-session-only boundary, and cross-tenant isolation
- Adversarial DB-owner tamper simulations (payload edit, action edit, middle-row delete, forged
  checkpoint signature, full-chain rewrite + checkpoint wipe defeated by external SIEM anchor,
  and tail truncation) verified via HTTP API and `identity-api --verify-audit`.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "backend/target/debug/identity-api"
MIGRATIONS_DIR = ROOT / "backend/migrations"
EVIDENCE_DIR = ROOT / "evidence/AUDIT-INTEGRITY"

CHECKS: list[dict] = []


def record(name: str, expected, received):
    ok = expected == received
    CHECKS.append({"check": name, "expected": expected, "received": received, "pass": ok})
    if not ok:
        raise AssertionError(f"{name}: expected {expected!r}, got {received!r}")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def b64url_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def totp_code(secret_b32: str, step_offset: int = 0) -> str:
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    seed = base64.b32decode(secret_b32 + pad)
    counter = int(time.time()) // 30 + step_offset
    digest = hmac.new(seed, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def base_env(db_url: str, port: int, admin_token: str) -> dict:
    env = os.environ.copy()
    env.update(
        {
            "DATABASE_URL": db_url,
            "LISTEN_ADDR": f"127.0.0.1:{port}",
            "ADMIN_API_TOKEN": admin_token,
            "OIDC_ISSUER_BASE": f"https://127.0.0.1:{port}",
            "OIDC_KEY_ENCRYPTION_KEY_HEX": secrets.token_hex(32),
            "MFA_ENCRYPTION_KEY_HEX": secrets.token_hex(32),
            "BROWSER_ORIGIN": "http://localhost:3000",
            "ALLOW_INSECURE_BROWSER_COOKIES": "true",
            "WEBAUTHN_ORIGIN": "http://localhost:8080",
            "WEBAUTHN_RP_ID": "localhost",
            "RATE_LIMIT_ENABLED": "false",
            "PROXY_HEADERS": "",
            "PROXY_TRUSTED_ADDRESSES": "",
            "HOSTNAME_BACKCHANNEL_DYNAMIC": "false",
            "TRUSTED_CLIENT_IP_HEADER": "",
        }
    )
    return env


def start_api(env: dict, log_path: Path) -> subprocess.Popen:
    log_f = log_path.open("w")
    proc = subprocess.Popen([str(BIN)], stdout=log_f, stderr=subprocess.STDOUT, env=env)
    port = int(env["LISTEN_ADDR"].rsplit(":", 1)[1])
    deadline = time.time() + 25
    while time.time() < deadline:
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError(
                f"identity-api exited early ({proc.returncode}):\n{log_path.read_text()}"
            )
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            conn.close()
            if resp.status == 200 and body.strip() == "ok":
                return proc
        except OSError:
            pass
        time.sleep(0.15)
    proc.terminate()
    log_f.close()
    raise RuntimeError(f"identity-api health timeout:\n{log_path.read_text()}")


def stop_api(proc: subprocess.Popen | None):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def http_req(
    port: int,
    method: str,
    path: str,
    body=None,
    headers: dict | None = None,
    form: bool = False,
) -> tuple[int, str, dict]:
    hdrs = dict(headers or {})
    raw = None
    if body is not None:
        if form:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
            raw = urllib.parse.urlencode(body).encode("utf-8")
        else:
            hdrs["Content-Type"] = "application/json"
            raw = json.dumps(body).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    conn.request(method, path, body=raw, headers=hdrs)
    resp = conn.getresponse()
    text = resp.read().decode("utf-8", errors="replace")
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, text, resp_headers


def run_cli(flag: str, db_url: str) -> tuple[int, dict]:
    env = os.environ.copy()
    env["DATABASE_URL"] = db_url
    proc = subprocess.run([str(BIN), flag], env=env, capture_output=True, text=True)
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    return proc.returncode, data


def offline_verify_export(bundle: dict) -> None:
    """Independent pure-Python offline verification using zero DB or Rust code."""
    assert bundle["format"] == "identity-audit-export:v1"
    entries = bundle["entries"]
    assert len(entries) > 0, "export bundle must not be empty"
    expected_seq = bundle["from_seq"]
    expected_prev = "00" * 32 if expected_seq == 1 else entries[0]["prev_hash"]
    seq_to_hash: dict[int, str] = {}

    for e in entries:
        assert e["chain_seq"] == expected_seq, f"seq mismatch {e['chain_seq']} != {expected_seq}"
        assert e["prev_hash"] == expected_prev, f"prev_hash broken at seq {expected_seq}"
        action = e["action"]
        details_canon = e["details_canonical"]
        preimage = (
            "identity-audit-entry:v1\n"
            f"{e['id']}\n"
            f"{e['tenant_id']}\n"
            f"{e['chain_seq']}\n"
            f"{e['prev_hash']}\n"
            f"{e['actor_kind']}\n"
            f"{e.get('actor_id') or ''}\n"
            f"{len(action.encode('utf-8'))}:{action}\n"
            f"{e.get('resource_id') or ''}\n"
            f"{e['recorded_at']}\n"
            f"{len(details_canon.encode('utf-8'))}:{details_canon}"
        )
        computed = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
        assert computed == e["entry_hash"], (
            f"offline entry_hash mismatch at seq {expected_seq}: {computed} != {e['entry_hash']}"
        )
        seq_to_hash[expected_seq] = computed
        expected_prev = computed
        expected_seq += 1

    keys_by_kid = {k["kid"]: Ed25519PublicKey.from_public_bytes(b64url_decode(k["x"])) for k in bundle["keys"]}
    # Checkpoints are returned newest-first; reverse for chronological chaining check.
    cps = list(reversed(bundle["checkpoints"]))
    assert len(cps) >= 2, f"expected >= 2 checkpoints, got {len(cps)}"
    prev_cp_id = None
    prev_cp_hash = None
    for cp in cps:
        assert cp.get("prev_checkpoint_id") == prev_cp_id
        assert cp.get("prev_checkpoint_hash") == prev_cp_hash
        payload = (
            "identity-audit-checkpoint:v1\n"
            f"{cp['id']}\n"
            f"{cp['tenant_id']}\n"
            f"{cp['chain_seq']}\n"
            f"{cp['tip_hash']}\n"
            f"{cp.get('prev_checkpoint_id') or ''}\n"
            f"{cp.get('prev_checkpoint_hash') or ''}\n"
            f"{cp['signing_kid']}\n"
            f"{cp['issued_at']}"
        ).encode("utf-8")
        assert hashlib.sha256(payload).hexdigest() == cp["checkpoint_hash"]
        pk = keys_by_kid[cp["signing_kid"]]
        pk.verify(b64url_decode(cp["signature"]), payload)
        assert seq_to_hash[cp["chain_seq"]] == cp["tip_hash"]
        prev_cp_id = cp["id"]
        prev_cp_hash = cp["checkpoint_hash"]


def psql_expect_error(db_url: str, sql: str, expected_substring: str) -> bool:
    pg_bin = Path(os.environ.get("PG_BIN", "/opt/homebrew/opt/postgresql@17/bin"))
    r = subprocess.run(
        [str(pg_bin / "psql"), db_url, "-v", "ON_ERROR_STOP=1", "-c", sql],
        capture_output=True,
        text=True,
    )
    return r.returncode != 0 and expected_substring in r.stderr


def test_pre_0114_upgrade_backfill():
    """Apply 0001..0113, insert pre-existing audit rows, apply 0114, and verify via `--verify-audit`."""
    with disposable_postgres("identity_audit_backfill") as (db_url, psql):
        pg_bin = Path(os.environ.get("PG_BIN", "/opt/homebrew/opt/postgresql@17/bin"))
        migrations = sorted(MIGRATIONS_DIR.glob("*.sql"))
        for m in migrations:
            if m.name.startswith("0114_"):
                continue
            r = subprocess.run(
                [str(pg_bin / "psql"), db_url, "-1", "-v", "ON_ERROR_STOP=1", "-f", str(m)],
                capture_output=True,
                text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"pre-0114 migration {m.name} failed:\n{r.stderr}")

        t1 = str(uuid.uuid4())
        t2 = str(uuid.uuid4())
        u1 = str(uuid.uuid4())
        psql(
            f"""
            INSERT INTO tenants(id, slug) VALUES ('{t1}', 'legacy-a'), ('{t2}', 'legacy-b');
            INSERT INTO audit_events(tenant_id, actor_kind, actor_id, action, resource_id, details)
            VALUES
              ('{t1}', 'operator', NULL, 'tenant.created', '{t1}', '{{}}'::jsonb),
              ('{t1}', 'user', '{u1}', 'session.started', '{u1}', '{{"acr":"urn:identity:loa:1"}}'::jsonb),
              ('{t1}', 'system', NULL, 'legacy.event', NULL, '{{"note":"line1\\nline2"}}'::jsonb),
              ('{t2}', 'operator', NULL, 'tenant.created', '{t2}', '{{}}'::jsonb);
            """
        )

        r = subprocess.run(
            [str(pg_bin / "psql"), db_url, "-1", "-v", "ON_ERROR_STOP=1", "-f", str(MIGRATIONS_DIR / "0114_audit_integrity.sql")],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(f"0114 migration failed:\n{r.stderr}")

        # Verify append-only trigger was re-enabled after backfill.
        record(
            "backfill re-enables audit_events_no_update",
            True,
            psql_expect_error(
                db_url,
                f"UPDATE audit_events SET action='tampered' WHERE tenant_id='{t1}';",
                "audit_events are append-only",
            ),
        )

        # Verify via CLI `--verify-audit` that backfilled rows validate cleanly.
        code, report = run_cli("--verify-audit", db_url)
        record("backfill --verify-audit exit code", 0, code)
        record("backfill --verify-audit valid", True, report["valid"])
        record("backfill tenants checked", 2, report["tenants_checked"])
        by_tenant = {r["tenant_id"]: r for r in report["results"]}
        record("backfill tenant1 entries", 3, by_tenant[t1]["entries_verified"])
        record("backfill tenant2 entries", 1, by_tenant[t2]["entries_verified"])


def main():
    if not BIN.exists():
        raise SystemExit(f"binary not found: {BIN}")

    # 1. Pre-0114 upgrade backfill proof.
    test_pre_0114_upgrade_backfill()

    # 2. Full live server + protocol audit + checkpoints + buyer RBAC + adversarial tamper proofs.
    with disposable_postgres("identity_audit_integrity") as (db_url, psql), tempfile.TemporaryDirectory(
        prefix="audit_integrity_"
    ) as tmp:
        tmp_path = Path(tmp)
        admin_token = secrets.token_urlsafe(36)
        port = free_port()
        env = base_env(db_url, port, admin_token)

        # Rolling update compatibility check: migration 114 itself must have zero destructive DDL issues,
        # and after migrations apply `--check-rolling-update` must report compatible=true at v114.
        _, ru_before = run_cli("--check-rolling-update", db_url)
        record(
            "migration 114 has zero rolling-update DDL issues",
            [],
            [issue for issue in ru_before.get("issues", []) if "114" in issue],
        )

        proc = start_api(env, tmp_path / "api.log")
        try:
            ru_after_code, ru_after = run_cli("--check-rolling-update", db_url)
            record(
                "rolling-update compatible after migrate at >= v114",
                True,
                ru_after_code == 0
                and ru_after["compatible"]
                and ru_after["max_db_version"] >= 114
                and ru_after["max_db_version"] == ru_after["max_app_version"],
            )

            op_hdr = {"Authorization": f"Bearer {admin_token}"}

            # Operator auth boundaries on /v1/ops/audit/keys
            st, _, _ = http_req(port, "GET", "/v1/ops/audit/keys")
            record("unauthenticated /v1/ops/audit/keys rejected", 401, st)
            st, _, _ = http_req(port, "GET", "/v1/ops/audit/keys", headers={"Authorization": "Bearer wrong-token"})
            record("forged bearer /v1/ops/audit/keys rejected", 401, st)

            st, body, hdrs = http_req(port, "GET", "/v1/ops/audit/keys", headers=op_hdr)
            record("operator /v1/ops/audit/keys status", 200, st)
            record("audit keys cache-control no-store", "no-store", hdrs.get("cache-control"))
            keys_initial = json.loads(body)["keys"]
            record("startup provisioned one active Ed25519 key", 1, len(keys_initial))
            record("audit key kty/crv/alg", ("OKP", "Ed25519", "EdDSA", "active"), (
                keys_initial[0]["kty"],
                keys_initial[0]["crv"],
                keys_initial[0]["alg"],
                keys_initial[0]["state"],
            ))
            record("audit key response leaks no private seed", False, "encrypted_seed" in body or "private" in body)
            key1 = keys_initial[0]

            # Fail-closed multi-node check (with 0 realms): starting a replica with a mismatched
            # OIDC KEK against an existing active audit_signing_keys row must refuse to boot.
            bad_env = dict(env)
            bad_env["LISTEN_ADDR"] = f"127.0.0.1:{free_port()}"
            bad_env["OIDC_KEY_ENCRYPTION_KEY_HEX"] = secrets.token_hex(32)
            bad_proc = subprocess.run([str(BIN)], env=bad_env, capture_output=True, text=True, timeout=15)
            record(
                "mismatched OIDC KEK fails closed on audit key startup check",
                True,
                bad_proc.returncode != 0 and "audit signing-key initialization failed" in bad_proc.stderr,
            )

            # Provision Tenant A, Realm A, User A, Client A (confidential), and Tenant B.
            st, b, _ = http_req(port, "POST", "/v1/tenants", {"slug": "audit-a"}, headers=op_hdr)
            record("create tenant A", 201, st)
            tenant_a = json.loads(b)["id"]

            st, b, _ = http_req(port, "POST", "/v1/tenants", {"slug": "audit-b"}, headers=op_hdr)
            record("create tenant B", 201, st)
            tenant_b = json.loads(b)["id"]

            st, b, _ = http_req(port, "POST", "/v1/realms", {"tenant_id": tenant_a, "name": "prod"}, headers=op_hdr)
            record("create realm A", 201, st)
            realm_a = json.loads(b)["id"]

            st, b, _ = http_req(port, "POST", "/v1/realms", {"tenant_id": tenant_b, "name": "prod"}, headers=op_hdr)
            record("create realm B", 201, st)
            realm_b = json.loads(b)["id"]

            st, b, _ = http_req(
                port,
                "POST",
                "/v1/users",
                {"tenant_id": tenant_a, "realm_id": realm_a, "username": "alice"},
                headers=op_hdr,
            )
            record("create user alice", 201, st)
            alice_id = json.loads(b)["id"]

            st, b, _ = http_req(
                port,
                "POST",
                "/v1/users",
                {"tenant_id": tenant_a, "realm_id": realm_a, "username": "bob-unpriv"},
                headers=op_hdr,
            )
            record("create user bob-unpriv", 201, st)
            bob_id = json.loads(b)["id"]

            alice_pw = "Correct-Audit-Pass-9876!"
            bob_pw = "Bob-Unpriv-Pass-9876!"
            bad_pw = "Wrong-Secret-Attempt-0001!"
            for uid, pw in [(alice_id, alice_pw), (bob_id, bob_pw)]:
                st, _, _ = http_req(
                    port,
                    "POST",
                    "/v1/credentials/password",
                    {"tenant_id": tenant_a, "user_id": uid, "password": pw},
                    headers=op_hdr,
                )
                record(f"set password {uid[:6]}", 204, st)

            # Grant alice root org admin:audit:read for buyer API tests.
            st, b, _ = http_req(
                port,
                "POST",
                "/v1/organizations",
                {"tenant_id": tenant_a, "realm_id": realm_a, "name": "Root Org"},
                headers=op_hdr,
            )
            record("create root org A", 201, st)
            root_org = json.loads(b)["id"]

            st, b, _ = http_req(
                port,
                "POST",
                "/v1/roles",
                {
                    "tenant_id": tenant_a,
                    "realm_id": realm_a,
                    "name": "auditor",
                    "permissions": ["admin:audit:read"],
                },
                headers=op_hdr,
            )
            record("create auditor role", 201, st)
            auditor_role = json.loads(b)["id"]

            st, _, _ = http_req(
                port,
                "POST",
                "/v1/memberships",
                {"tenant_id": tenant_a, "user_id": alice_id, "organization_id": root_org},
                headers=op_hdr,
            )
            record("add alice org membership", 201, st)

            st, _, _ = http_req(
                port,
                "POST",
                "/v1/role-assignments",
                {
                    "tenant_id": tenant_a,
                    "user_id": alice_id,
                    "organization_id": root_org,
                    "role_id": auditor_role,
                    "scope": "subtree",
                },
                headers=op_hdr,
            )
            record("assign auditor role to alice", 201, st)

            # 1. Failed login + lockout protocol auditing (5 failures trigger lockout).
            for i in range(5):
                st, _, _ = http_req(
                    port,
                    "POST",
                    "/v1/login",
                    {"tenant_id": tenant_a, "username": "bob-unpriv", "password": bad_pw},
                )
                record(f"failed login #{i+1} returns 401", 401, st)
            st, _, _ = http_req(
                port,
                "POST",
                "/v1/login",
                {"tenant_id": tenant_a, "username": "bob-unpriv", "password": bob_pw},
            )
            record("6th attempt locked with 429", 429, st)
            # Clear bob's lockout row directly so bob can sign in later for RBAC negative test.
            psql(f"DELETE FROM login_throttle WHERE tenant_id = '{tenant_a}';")

            # 2. Alice login + OAuth client (confidential + client_credentials) + consent deny/approve + code + token + refresh replay + revoke.
            st, b, _ = http_req(
                port,
                "POST",
                "/v1/login",
                {"tenant_id": tenant_a, "username": "alice", "password": alice_pw},
            )
            record("alice login", 200, st)
            alice_sess = json.loads(b)["access_token"]

            redirect_uri = "https://rp.example.test/cb"
            st, b, _ = http_req(
                port,
                "POST",
                "/v1/clients",
                {
                    "realm_id": realm_a,
                    "client_id": "audit-client",
                    "redirect_uris": [redirect_uri],
                    "confidential": True,
                    "client_credentials_enabled": True,
                },
                headers=op_hdr,
            )
            record("create confidential client", 201, st)
            client_secret = json.loads(b)["client_secret"]

            verifier = secrets.token_urlsafe(48)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            browser_hdr = {
                "Cookie": f"identity_session={alice_sess}",
                "Origin": "http://localhost:3000",
            }
            auth_qs = urllib.parse.urlencode(
                {
                    "client_id": "audit-client",
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "openid",
                    "state": secrets.token_urlsafe(24),
                    "nonce": secrets.token_urlsafe(24),
                }
            )
            st, _, hdrs = http_req(
                port, "GET", f"/realms/{realm_a}/protocol/openid-connect/auth?{auth_qs}", headers=browser_hdr
            )
            record("authorize redirects to consent", 303, st)
            consent_url = hdrs["location"]

            # Deny consent first -> audits oauth.consent_denied
            st, html, _ = http_req(port, "GET", consent_url, headers=browser_hdr)
            record("consent page loads for deny", 200, st)
            csrf = re.search(r"name='csrf' value='([^']+)'", html).group(1)
            st, _, _ = http_req(
                port, "POST", "/browser/consent", {"csrf": csrf, "decision": "deny"}, headers=browser_hdr, form=True
            )
            record("consent deny redirects", 303, st)

            # Approve consent -> audits oauth.consent_granted
            st, html, _ = http_req(port, "GET", consent_url, headers=browser_hdr)
            csrf = re.search(r"name='csrf' value='([^']+)'", html).group(1)
            st, _, _ = http_req(
                port, "POST", "/browser/consent", {"csrf": csrf, "decision": "approve"}, headers=browser_hdr, form=True
            )
            record("consent approve redirects", 303, st)

            # Issue auth code -> audits oauth.code_issued
            st, _, hdrs = http_req(
                port, "GET", f"/realms/{realm_a}/protocol/openid-connect/auth?{auth_qs}", headers=browser_hdr
            )
            record("authorize issues code", 303, st)
            auth_code = urllib.parse.parse_qs(urllib.parse.urlsplit(hdrs["location"]).query)["code"][0]

            # Exchange code -> audits token.issued
            st, b, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_a}/protocol/openid-connect/token",
                {
                    "grant_type": "authorization_code",
                    "client_id": "audit-client",
                    "client_secret": client_secret,
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
                form=True,
            )
            record("token exchange succeeds", 200, st)
            tok1 = json.loads(b)

            # Rotate refresh token once, then REPLAY consumed tok1['refresh_token'] -> audits token.refresh_replay
            st, b, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_a}/protocol/openid-connect/token",
                {
                    "grant_type": "refresh_token",
                    "client_id": "audit-client",
                    "client_secret": client_secret,
                    "refresh_token": tok1["refresh_token"],
                },
                form=True,
            )
            record("refresh rotation succeeds", 200, st)
            tok2 = json.loads(b)

            st, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_a}/protocol/openid-connect/token",
                {
                    "grant_type": "refresh_token",
                    "client_id": "audit-client",
                    "client_secret": client_secret,
                    "refresh_token": tok1["refresh_token"],
                },
                form=True,
            )
            record("replayed refresh token rejected", 400, st)

            # Client credentials grant + RFC 7009 revoke -> audits token.client_credentials_issued + token.revoked
            st, b, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_a}/protocol/openid-connect/token",
                {
                    "grant_type": "client_credentials",
                    "client_id": "audit-client",
                    "client_secret": client_secret,
                },
                form=True,
            )
            record("client_credentials succeeds", 200, st)
            cc_token = json.loads(b)["access_token"]

            st, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_a}/protocol/openid-connect/revoke",
                {
                    "client_id": "audit-client",
                    "client_secret": client_secret,
                    "token": cc_token,
                },
                form=True,
            )
            record("RFC 7009 revoke succeeds", 200, st)

            # 3. TOTP setup/confirm + MFA challenge failure & success.
            st, b, _ = http_req(
                port,
                "POST",
                "/v1/mfa/totp/setup",
                headers={"Authorization": f"Bearer {alice_sess}"},
            )
            record("totp setup succeeds", 200, st)
            totp_secret = json.loads(b)["secret_base32"]
            st, _, _ = http_req(
                port,
                "POST",
                "/v1/mfa/totp/confirm",
                {"code": totp_code(totp_secret, step_offset=-1)},
                headers={"Authorization": f"Bearer {alice_sess}"},
            )
            record("totp confirm succeeds", 204, st)

            # Alice logs in again -> MFA pending; test wrong code then right code!
            st, b, _ = http_req(
                port,
                "POST",
                "/v1/login",
                {"tenant_id": tenant_a, "username": "alice", "password": alice_pw},
            )
            record("alice mfa login returns 200 challenge", 200, st)
            mfa_resp = json.loads(b)
            record("alice mfa login token_type is MFAChallenge", "MFAChallenge", mfa_resp["token_type"])
            mfa_challenge = mfa_resp["access_token"]

            st, _, _ = http_req(
                port,
                "POST",
                "/v1/mfa/totp/verify-login",
                {"challenge": mfa_challenge, "code": "000000"},
            )
            record("wrong mfa code rejected", 401, st)

            st, b, _ = http_req(
                port,
                "POST",
                "/v1/mfa/totp/verify-login",
                {"challenge": mfa_challenge, "code": totp_code(totp_secret, step_offset=0)},
            )
            record("valid mfa code accepted", 200, st)
            alice_sess2 = json.loads(b)["access_token"]

            # 4. Session revocation & OIDC signing key rotation.
            st, b, _ = http_req(
                port,
                "POST",
                "/v1/login",
                {"tenant_id": tenant_a, "username": "bob-unpriv", "password": bob_pw},
            )
            record("bob login succeeds", 200, st)
            bob_sess = json.loads(b)["access_token"]

            st, b, _ = http_req(
                port,
                "POST",
                "/v1/login",
                {"tenant_id": tenant_a, "username": "bob-unpriv", "password": bob_pw},
            )
            bob_sess2 = json.loads(b)["access_token"]

            st, _, _ = http_req(
                port,
                "POST",
                "/v1/logout",
                headers={"Authorization": f"Bearer {bob_sess2}"},
            )
            record("bob /v1/logout succeeds", 204, st)

            st, _, _ = http_req(
                port,
                "POST",
                "/v1/sessions/revoke-all",
                headers={"Authorization": f"Bearer {bob_sess}"},
            )
            record("bob revoke-all succeeds", 204, st)

            st, _, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm_a}/signing-keys/rotate",
                headers=op_hdr,
            )
            record("realm signing key rotate succeeds", 200, st)

            # Verify every expected protocol audit action was recorded for Tenant A.
            recorded_actions = set(
                psql(f"SELECT DISTINCT action FROM audit_events WHERE tenant_id = '{tenant_a}';").splitlines()
            )
            expected_actions = {
                "tenant.created",
                "realm.created",
                "login.failed",
                "lockout.triggered",
                "session.started",
                "oauth.consent_denied",
                "oauth.consent_granted",
                "oauth.code_issued",
                "token.issued",
                "token.refresh_replay",
                "token.client_credentials_issued",
                "token.revoked",
                "mfa.totp_confirmed",
                "mfa.challenge_failed",
                "mfa.challenge_verified",
                "session.revoked",
                "session.revoked_all",
                "signing_key.rotated",
            }
            missing = sorted(expected_actions - recorded_actions)
            record("all protocol audit actions recorded", [], missing)

            # Zero secret/credential/PII leakage check across ALL audit_events rows.
            all_details = psql(f"SELECT details::text FROM audit_events WHERE tenant_id = '{tenant_a}';")
            leaked = [
                label
                for label, secret in [
                    ("alice_pw", alice_pw),
                    ("bob_pw", bob_pw),
                    ("bad_pw", bad_pw),
                    ("admin_token", admin_token),
                    ("client_secret", client_secret),
                    ("auth_code", auth_code),
                    ("pkce_verifier", verifier),
                    ("access_token_1", tok1["access_token"]),
                    ("refresh_token_1", tok1["refresh_token"]),
                    ("access_token_2", tok2["access_token"]),
                    ("cc_token", cc_token),
                    ("alice_sess", alice_sess),
                    ("alice_sess2", alice_sess2),
                    ("totp_secret", totp_secret),
                    ("bob-unpriv raw username", "bob-unpriv"),
                ]
                if secret in all_details
            ]
            record("zero secrets or raw usernames leaked in audit_events", [], leaked)

            # 5. Concurrency + rollback zero-gap proof.
            def concurrent_cc(_idx: int) -> int:
                s_code, _, _ = http_req(
                    port,
                    "POST",
                    f"/realms/{realm_a}/protocol/openid-connect/token",
                    {
                        "grant_type": "client_credentials",
                        "client_id": "audit-client",
                        "client_secret": client_secret,
                    },
                    form=True,
                )
                return s_code

            with ThreadPoolExecutor(max_workers=8) as ex:
                statuses = list(ex.map(concurrent_cc, range(16)))
            record("16 concurrent audit writes all succeed", [200] * 16, statuses)

            # Rolled-back INSERT must leave zero sequence gaps.
            psql(
                f"BEGIN; INSERT INTO audit_events(tenant_id, actor_kind, action) VALUES ('{tenant_a}', 'system', 'rolled.back'); ROLLBACK;"
            )
            st, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_a}/protocol/openid-connect/token",
                {
                    "grant_type": "client_credentials",
                    "client_id": "audit-client",
                    "client_secret": client_secret,
                },
                form=True,
            )
            record("post-rollback write succeeds", 200, st)

            # 6. Checkpoints, Ed25519 key rotation, SIEM redaction preservation, and offline verification.
            st, b, _ = http_req(
                port, "POST", f"/v1/ops/audit/tenants/{tenant_a}/checkpoints", headers=op_hdr
            )
            record("create checkpoint #1", 201, st)
            cp1 = json.loads(b)
            record("cp1 signed by key1", key1["kid"], cp1["signing_kid"])
            record("cp1 has no parent", None, cp1.get("prev_checkpoint_id"))

            # Verify redact_stream_jsonb preserves checkpoint digest & signature for external SIEMs.
            siem_redacted = json.loads(
                psql(
                    f"SELECT redact_stream_jsonb(details)::text FROM audit_events WHERE tenant_id='{tenant_a}' AND action='audit.checkpoint' ORDER BY chain_seq DESC LIMIT 1;"
                )
            )
            record("SIEM redaction preserves checkpoint signature_b64", cp1["signature"], siem_redacted["signature_b64"])
            record("SIEM redaction preserves checkpoint_tip_digest", cp1["tip_hash"], siem_redacted["checkpoint_tip_digest"])

            # Rotate Ed25519 audit signing key.
            st, b, _ = http_req(port, "POST", "/v1/ops/audit/keys/rotate", headers=op_hdr)
            record("rotate audit signing key", 201, st)
            key2 = json.loads(b)
            record("rotated key kid differs", True, key2["kid"] != key1["kid"])

            st, b, _ = http_req(port, "GET", "/v1/ops/audit/keys", headers=op_hdr)
            keys_after_rot = {k["kid"]: k["state"] for k in json.loads(b)["keys"]}
            record("key1 retiring and key2 active", ["active", "retiring"], sorted(set(keys_after_rot.values())))
            record("key1 state is retiring", "retiring", keys_after_rot[key1["kid"]])
            record("key2 state is active", "active", keys_after_rot[key2["kid"]])

            # Create checkpoint #2 signed by key2 and chained to cp1.
            st, b, _ = http_req(
                port, "POST", f"/v1/ops/audit/tenants/{tenant_a}/checkpoints", headers=op_hdr
            )
            record("create checkpoint #2", 201, st)
            cp2 = json.loads(b)
            record("cp2 signed by key2", key2["kid"], cp2["signing_kid"])
            record("cp2 chains to cp1 id", cp1["id"], cp2["prev_checkpoint_id"])
            record("cp2 chains to cp1 hash", cp1["checkpoint_hash"], cp2["prev_checkpoint_hash"])

            # Verify chain + both checkpoints via HTTP API and CLI.
            st, b, _ = http_req(port, "GET", f"/v1/ops/audit/tenants/{tenant_a}/verify", headers=op_hdr)
            record("operator verify status", 200, st)
            rep = json.loads(b)
            record("operator verify valid", True, rep["valid"])
            record("operator verify checkpoints count", 2, rep["checkpoints_verified"])
            record("operator verify failures empty", [], rep["failures"])

            # Export and run independent pure-Python offline verification!
            st, b, _ = http_req(
                port, "GET", f"/v1/ops/audit/tenants/{tenant_a}/export?from_seq=1&limit=1000", headers=op_hdr
            )
            record("operator export status", 200, st)
            bundle = json.loads(b)
            offline_verify_export(bundle)
            record("independent pure-Python offline verification passes", True, True)

            cli_code, cli_rep = run_cli("--verify-audit", db_url)
            record("CLI --verify-audit exits 0 on intact DB", 0, cli_code)
            record("CLI --verify-audit valid", True, cli_rep["valid"])

            # 7. Buyer API RBAC & isolation checks.
            st, _, _ = http_req(
                port,
                "GET",
                f"/realms/{realm_a}/buyer-api/audit/verify",
                headers=op_hdr,
            )
            record("buyer audit rejects operator bearer", True, st in (401, 403))

            # Bob re-signs in without admin:audit:read -> 403.
            st, b, _ = http_req(
                port,
                "POST",
                "/v1/login",
                {"tenant_id": tenant_a, "username": "bob-unpriv", "password": bob_pw},
            )
            bob_sess3 = json.loads(b)["access_token"]
            st, _, _ = http_req(
                port,
                "GET",
                f"/realms/{realm_a}/buyer-api/audit/verify",
                headers={"Cookie": f"identity_session={bob_sess3}", "Origin": "http://localhost:3000"},
            )
            record("buyer audit rejects user without admin:audit:read", 403, st)

            # Alice (has admin:audit:read) accesses own realm -> 200; cannot access Tenant B realm -> 403.
            alice_browser = {"Cookie": f"identity_session={alice_sess2}", "Origin": "http://localhost:3000"}
            st, b, _ = http_req(port, "GET", f"/realms/{realm_a}/buyer-api/audit/verify", headers=alice_browser)
            record("buyer audit verify allowed for tenant auditor", 200, st)
            record("buyer audit verify valid", True, json.loads(b)["valid"])

            st, _, _ = http_req(port, "GET", f"/realms/{realm_b}/buyer-api/audit/verify", headers=alice_browser)
            record("buyer audit rejects cross-tenant realm", 403, st)

            # Cross-tenant external checkpoint anchor rejected with 400.
            st, _, _ = http_req(
                port,
                "POST",
                f"/v1/ops/audit/tenants/{tenant_b}/verify",
                {"external_checkpoint": cp2},
                headers=op_hdr,
            )
            record("cross-tenant external anchor rejected", 400, st)

            # 8. Append-only DB triggers resist ordinary mutations on all integrity tables.
            record(
                "audit_events rejects UPDATE",
                True,
                psql_expect_error(db_url, f"UPDATE audit_events SET action='evil' WHERE tenant_id='{tenant_a}' AND chain_seq=1;", "audit_events are append-only"),
            )
            record(
                "audit_chain_heads rejects rollback UPDATE",
                True,
                psql_expect_error(db_url, f"UPDATE audit_chain_heads SET chain_seq=1 WHERE tenant_id='{tenant_a}';", "audit_chain_heads may only advance monotonically"),
            )
            record(
                "audit_checkpoints rejects UPDATE",
                True,
                psql_expect_error(db_url, f"UPDATE audit_checkpoints SET chain_seq=1 WHERE id='{cp1['id']}';", "audit_checkpoints are append-only"),
            )
            record(
                "audit_checkpoints rejects DELETE",
                True,
                psql_expect_error(db_url, f"DELETE FROM audit_checkpoints WHERE id='{cp1['id']}';", "audit_checkpoints are append-only"),
            )
            record(
                "audit_signing_keys rejects public_key tamper",
                True,
                psql_expect_error(db_url, f"UPDATE audit_signing_keys SET public_key=decode('{'00'*32}','hex') WHERE kid='{key1['kid']}';", "audit_signing_keys key material is immutable"),
            )
            record(
                "audit_signing_keys rejects DELETE",
                True,
                psql_expect_error(db_url, f"DELETE FROM audit_signing_keys WHERE kid='{key1['kid']}';", "audit_signing_keys cannot be deleted"),
            )

            # 9. Adversarial privileged DB-owner tamper simulations!
            # Attack 1: Disable trigger and mutate `details` on chain_seq=2.
            orig_details = psql(
                f"SELECT details::text FROM audit_events WHERE tenant_id='{tenant_a}' AND chain_seq=2;"
            )
            psql(
                f"""
                ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update;
                UPDATE audit_events SET details = '{{"tampered": true}}'::jsonb WHERE tenant_id='{tenant_a}' AND chain_seq=2;
                ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update;
                """
            )
            st, b, _ = http_req(port, "GET", f"/v1/ops/audit/tenants/{tenant_a}/verify", headers=op_hdr)
            rep = json.loads(b)
            record("attack 1 (details edit) detected by verify", False, rep["valid"])
            record(
                "attack 1 reports entry_hash_mismatch at seq 2",
                True,
                any(f["code"] == "entry_hash_mismatch" and f.get("chain_seq") == 2 for f in rep["failures"]),
            )
            cli_code, _ = run_cli("--verify-audit", db_url)
            record("attack 1 CLI --verify-audit exits 2", 2, cli_code)

            # Restore row 2.
            psql(
                f"""
                ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update;
                UPDATE audit_events SET details = $tamper${orig_details}$tamper$::jsonb WHERE tenant_id='{tenant_a}' AND chain_seq=2;
                ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update;
                """
            )
            st, b, _ = http_req(port, "GET", f"/v1/ops/audit/tenants/{tenant_a}/verify", headers=op_hdr)
            record("restored after attack 1 is valid", True, json.loads(b)["valid"])

            # Attack 2: Tamper with checkpoint signature (1-bit flip).
            psql(
                f"""
                ALTER TABLE audit_checkpoints DISABLE TRIGGER audit_checkpoints_no_update;
                UPDATE audit_checkpoints
                   SET signature = set_byte(signature, 0, get_byte(signature, 0) # 1)
                 WHERE id = '{cp2['id']}';
                ALTER TABLE audit_checkpoints ENABLE TRIGGER audit_checkpoints_no_update;
                """
            )
            st, b, _ = http_req(port, "GET", f"/v1/ops/audit/tenants/{tenant_a}/verify", headers=op_hdr)
            rep = json.loads(b)
            record("attack 2 (forged checkpoint sig) detected", False, rep["valid"])
            record(
                "attack 2 reports checkpoint_signature_invalid",
                True,
                any(f["code"] == "checkpoint_signature_invalid" for f in rep["failures"]),
            )
            # Restore signature.
            psql(
                f"""
                ALTER TABLE audit_checkpoints DISABLE TRIGGER audit_checkpoints_no_update;
                UPDATE audit_checkpoints
                   SET signature = set_byte(signature, 0, get_byte(signature, 0) # 1)
                 WHERE id = '{cp2['id']}';
                ALTER TABLE audit_checkpoints ENABLE TRIGGER audit_checkpoints_no_update;
                """
            )

            # Attack 3: Delete an uncheckpointed middle row (seq 3).
            backup_row3 = psql(
                f"SELECT row_to_json(t)::text FROM (SELECT id, tenant_id, actor_kind, actor_id, action, resource_id, recorded_at, details, chain_seq, encode(prev_hash,'hex') AS ph, encode(entry_hash,'hex') AS eh FROM audit_events WHERE tenant_id='{tenant_a}' AND chain_seq=3) t;"
            )
            psql(
                f"""
                ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_delete;
                DELETE FROM audit_events WHERE tenant_id='{tenant_a}' AND chain_seq=3;
                ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_delete;
                """
            )
            st, b, _ = http_req(port, "GET", f"/v1/ops/audit/tenants/{tenant_a}/verify", headers=op_hdr)
            rep = json.loads(b)
            record("attack 3 (middle-row delete) detected", False, rep["valid"])
            codes = {f["code"] for f in rep["failures"]}
            record("attack 3 detects sequence_gap and prev_hash_mismatch", True, {"sequence_gap", "prev_hash_mismatch"}.issubset(codes))

            # Restore row 3 directly without firing chain trigger.
            r3 = json.loads(backup_row3)
            actor_sql = f"'{r3['actor_id']}'" if r3["actor_id"] else "NULL"
            res_sql = f"'{r3['resource_id']}'" if r3["resource_id"] else "NULL"
            psql(
                f"""
                ALTER TABLE audit_events DISABLE TRIGGER audit_events_zz_hash_chain;
                INSERT INTO audit_events(id, tenant_id, actor_kind, actor_id, action, resource_id, recorded_at, details, chain_seq, prev_hash, entry_hash)
                VALUES ('{r3['id']}', '{r3['tenant_id']}', '{r3['actor_kind']}', {actor_sql}, '{r3['action']}', {res_sql}, '{r3['recorded_at']}'::timestamptz, $d${json.dumps(r3['details'])}$d$::jsonb, {r3['chain_seq']}, decode('{r3['ph']}','hex'), decode('{r3['eh']}','hex'));
                ALTER TABLE audit_events ENABLE TRIGGER audit_events_zz_hash_chain;
                """
            )
            st, b, _ = http_req(port, "GET", f"/v1/ops/audit/tenants/{tenant_a}/verify", headers=op_hdr)
            record("restored after attack 3 is valid", True, json.loads(b)["valid"])

            # Attack 4 (worst-case DB-owner compromise): delete ALL checkpoints, tamper with row 2,
            # and RECOMPUTE the entire hash chain + audit_chain_heads!
            # Defeated by external SIEM-pinned checkpoint #2 + pinned public key!
            external_anchor = {
                "id": cp2["id"],
                "tenant_id": cp2["tenant_id"],
                "chain_seq": cp2["chain_seq"],
                "tip_hash": cp2["tip_hash"],
                "prev_checkpoint_id": cp2["prev_checkpoint_id"],
                "prev_checkpoint_hash": cp2["prev_checkpoint_hash"],
                "signing_kid": cp2["signing_kid"],
                "issued_at": cp2["issued_at"],
                "signature": cp2["signature"],
                "public_key": key2["x"],
            }
            # First prove external anchor passes on intact DB.
            st, b, _ = http_req(
                port,
                "POST",
                f"/v1/ops/audit/tenants/{tenant_a}/verify",
                {"external_checkpoint": external_anchor},
                headers=op_hdr,
            )
            rep = json.loads(b)
            record("external SIEM anchor passes on intact DB", True, rep["valid"] and rep["external_anchor_verified"])

            # Now execute full-chain rewrite + checkpoint wipe!
            psql(
                f"""
                DO $$
                DECLARE
                    v_row record;
                    v_prev bytea := decode('{'00'*32}', 'hex');
                    v_hash bytea;
                    v_seq bigint := 0;
                BEGIN
                    ALTER TABLE audit_checkpoints DISABLE TRIGGER audit_checkpoints_no_delete;
                    DELETE FROM audit_checkpoints WHERE tenant_id = '{tenant_a}';
                    ALTER TABLE audit_checkpoints ENABLE TRIGGER audit_checkpoints_no_delete;

                    ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update;
                    UPDATE audit_events SET details = '{{"rewritten_by_dba": true}}'::jsonb
                     WHERE tenant_id = '{tenant_a}' AND chain_seq = 2;

                    FOR v_row IN
                        SELECT id, tenant_id, chain_seq, actor_kind, actor_id, action, resource_id, recorded_at, details
                        FROM audit_events
                        WHERE tenant_id = '{tenant_a}'
                        ORDER BY chain_seq ASC
                    LOOP
                        v_seq := v_row.chain_seq;
                        v_hash := audit_entry_hash(
                            v_row.id, v_row.tenant_id, v_row.chain_seq, v_prev,
                            v_row.actor_kind, v_row.actor_id, v_row.action,
                            v_row.resource_id, v_row.recorded_at, v_row.details
                        );
                        UPDATE audit_events SET prev_hash = v_prev, entry_hash = v_hash WHERE id = v_row.id;
                        v_prev := v_hash;
                    END LOOP;
                    ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update;

                    ALTER TABLE audit_chain_heads DISABLE TRIGGER audit_chain_heads_monotonic;
                    UPDATE audit_chain_heads SET chain_seq = v_seq, tip_hash = v_prev WHERE tenant_id = '{tenant_a}';
                    ALTER TABLE audit_chain_heads ENABLE TRIGGER audit_chain_heads_monotonic;
                END $$;
                """
            )
            # Without external anchor, DB looks internally consistent; WITH external anchor, full rewrite is caught!
            st, b, _ = http_req(
                port,
                "POST",
                f"/v1/ops/audit/tenants/{tenant_a}/verify",
                {"external_checkpoint": external_anchor},
                headers=op_hdr,
            )
            rep = json.loads(b)
            record("attack 4 (full-chain rewrite + checkpoint wipe) caught by external SIEM anchor", False, rep["valid"])
            record("attack 4 external_anchor_verified is False", False, rep["external_anchor_verified"])
            record(
                "attack 4 reports external_checkpoint_tip_mismatch",
                True,
                any(f["code"] == "external_checkpoint_tip_mismatch" for f in rep["failures"]),
            )

            # Attack 5: Tail truncation caught by external SIEM anchor.
            psql(
                f"""
                ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_delete;
                DELETE FROM audit_events WHERE tenant_id = '{tenant_a}' AND chain_seq > 3;
                ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_delete;
                ALTER TABLE audit_chain_heads DISABLE TRIGGER audit_chain_heads_monotonic;
                UPDATE audit_chain_heads
                   SET chain_seq = 3,
                       tip_hash = (SELECT entry_hash FROM audit_events WHERE tenant_id = '{tenant_a}' AND chain_seq = 3)
                 WHERE tenant_id = '{tenant_a}';
                ALTER TABLE audit_chain_heads ENABLE TRIGGER audit_chain_heads_monotonic;
                """
            )
            st, b, _ = http_req(
                port,
                "POST",
                f"/v1/ops/audit/tenants/{tenant_a}/verify",
                {"external_checkpoint": external_anchor},
                headers=op_hdr,
            )
            rep = json.loads(b)
            record("attack 5 (tail truncation) caught by external SIEM anchor", False, rep["valid"])
            record(
                "attack 5 reports external_checkpoint_entry_missing",
                True,
                any(f["code"] == "external_checkpoint_entry_missing" for f in rep["failures"]),
            )
        finally:
            stop_api(proc)

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    summary = {
        "suite": "audit_tamper_regression",
        "total": len(CHECKS),
        "passed": sum(1 for c in CHECKS if c["pass"]),
        "failed": sum(1 for c in CHECKS if not c["pass"]),
        "checks": CHECKS,
    }
    (EVIDENCE_DIR / "results.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"PASS: {summary['passed']}/{summary['total']} checks passed (evidence: {EVIDENCE_DIR / 'results.json'})")


if __name__ == "__main__":
    main()
