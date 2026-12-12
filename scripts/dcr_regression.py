#!/usr/bin/env python3
"""OAuth 2.0 Dynamic Client Registration (RFC 7591) & Client Configuration Management (RFC 7592) suite.

Runs against a self-contained disposable local PostgreSQL 17 instance and live `identity-api`:
- Deny by default: discovery omits `registration_endpoint` and POST /register returns 403
- Operator policy validation + Initial Access Token (IAT) creation, listing (no plaintext),
  atomic max_uses concurrency race, revocation, expiry, and retention purge
- RFC 7591 registration metadata validation (HTTPS exact redirects, allowed_redirect_hosts,
  realm client_policy enforcement, no implicit grants, no caller-chosen client_id, max_clients cap)
- Dynamic client end-to-end OAuth flow (PKCE S256 + mandatory third-party consent + /token + /userinfo)
- Dynamic `private_key_jwt` + `require_signed_request_object` registration
- RFC 7592 GET/PUT/DELETE strictly authenticated by per-client Registration Access Token (RAT),
  rejecting wrong-client RATs, IATs, OAuth access tokens, operator tokens, and static clients
- DELETE immediately revokes all active tokens/codes/PAR rows and invalidates the RAT
- Audit log verification (zero secret/token leakage) and `--check-rolling-update`.
"""
from __future__ import annotations
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "backend/target/debug/identity-api"
BROWSER_ORIGIN = "http://localhost:3000"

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


def b64u_int(value: int) -> str:
    n_bytes = max(1, (value.bit_length() + 7) // 8)
    return base64.urlsafe_b64encode(value.to_bytes(n_bytes, "big")).decode("ascii").rstrip("=")


def gen_rsa_jwk(kid: str) -> dict:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": b64u_int(pub.n),
        "e": b64u_int(pub.e),
    }


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    return verifier, challenge


def start_api(env: dict, log_path: Path) -> subprocess.Popen:
    log_f = log_path.open("w")
    proc = subprocess.Popen([str(BIN)], stdout=log_f, stderr=subprocess.STDOUT, env=env)
    port = int(env["LISTEN_ADDR"].rsplit(":", 1)[1])
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError(f"identity-api exited early ({proc.returncode}):\n{log_path.read_text()}")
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
    raise RuntimeError(f"identity-api failed to start:\n{log_path.read_text()}")


def http_req(
    port: int,
    method: str,
    path: str,
    body=None,
    headers: dict[str, str] | None = None,
    form: bool = False,
):
    hdrs = dict(headers or {})
    raw_body: bytes | None = None
    if body is not None:
        if form:
            raw_body = urllib.parse.urlencode(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        else:
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=raw_body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    try:
        parsed = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        parsed = raw
    return resp.status, parsed, resp_hdrs


def main():
    if not BIN.exists():
        raise SystemExit(f"Missing binary: {BIN}")

    admin_token = secrets.token_hex(32)
    port = free_port()
    issuer_base = f"https://127.0.0.1:{port}"

    with disposable_postgres("identity_dcr_test") as (db_url, psql), tempfile.TemporaryDirectory(
        prefix="identity_dcr_"
    ) as tmp:
        env = os.environ.copy()
        env.update(
            {
                "DATABASE_URL": db_url,
                "LISTEN_ADDR": f"127.0.0.1:{port}",
                "ADMIN_API_TOKEN": admin_token,
                "OIDC_ISSUER_BASE": issuer_base,
                "OIDC_KEY_ENCRYPTION_KEY_HEX": secrets.token_hex(32),
                "MFA_ENCRYPTION_KEY_HEX": secrets.token_hex(32),
                "BROWSER_ORIGIN": BROWSER_ORIGIN,
                "ALLOW_INSECURE_BROWSER_COOKIES": "true",
                "WEBAUTHN_ORIGIN": "http://localhost:8080",
                "WEBAUTHN_RP_ID": "localhost",
                "RATE_LIMIT_ENABLED": "true",
            }
        )
        proc = start_api(env, Path(tmp) / "api.log")
        admin_hdr = {"Authorization": f"Bearer {admin_token}"}
        try:
            # Verify rolling-update compatibility with migration 0112.
            ru = subprocess.run(
                [str(BIN), "--check-rolling-update"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            record("rolling_update_exit_0", 0, ru.returncode)
            record("rolling_update_compatible", True, json.loads(ru.stdout).get("compatible"))

            # Setup tenant, 2 realms, user, and a static client.
            st, t_obj, _ = http_req(
                port, "POST", "/v1/tenants", {"slug": f"dcr-{secrets.token_hex(6)}"}, admin_hdr
            )
            record("create_tenant", 201, st)
            tenant_id = t_obj["id"]

            st, r1_obj, _ = http_req(
                port, "POST", "/v1/realms", {"tenant_id": tenant_id, "name": "dcr-main"}, admin_hdr
            )
            record("create_realm_1", 201, st)
            realm1 = r1_obj["id"]

            st, r2_obj, _ = http_req(
                port, "POST", "/v1/realms", {"tenant_id": tenant_id, "name": "dcr-other"}, admin_hdr
            )
            record("create_realm_2", 201, st)
            realm2 = r2_obj["id"]

            st, u_obj, _ = http_req(
                port,
                "POST",
                "/v1/users",
                {"tenant_id": tenant_id, "realm_id": realm1, "username": "dcr-user"},
                admin_hdr,
            )
            record("create_user", 201, st)
            user_id = u_obj["id"]
            user_pw = "CorrectHorseBatteryStaple99!"
            st, _, _ = http_req(
                port,
                "POST",
                "/v1/credentials/password",
                {"tenant_id": tenant_id, "user_id": user_id, "password": user_pw},
                admin_hdr,
            )
            record("set_password", 204, st)
            st, login_obj, _ = http_req(
                port,
                "POST",
                "/v1/login",
                {"tenant_id": tenant_id, "realm_id": realm1, "username": "dcr-user", "password": user_pw},
            )
            record("login_user", 200, st)
            browser_hdr = {
                "Cookie": f"identity_session={login_obj['access_token']}",
                "Origin": BROWSER_ORIGIN,
            }

            st, static_client, _ = http_req(
                port,
                "POST",
                "/v1/clients",
                {
                    "realm_id": realm1,
                    "client_id": "static-app",
                    "redirect_uris": ["https://mcp.example.com/static-cb"],
                    "confidential": True,
                },
                admin_hdr,
            )
            record("create_static_client", 201, st)

            reg_path = f"/realms/{realm1}/protocol/openid-connect/register"

            # 1. Deny-by-default checks.
            st, disc1, _ = http_req(port, "GET", f"/realms/{realm1}/.well-known/openid-configuration")
            record("discovery_200_disabled", 200, st)
            record("discovery_omits_reg_ep_when_disabled", False, "registration_endpoint" in disc1)

            st, body, _ = http_req(
                port,
                "POST",
                reg_path,
                {"redirect_uris": ["https://mcp.example.com/cb"]},
            )
            record("dcr_disabled_returns_403", (403, "access_denied"), (st, body.get("error")))

            # Policy validation negatives.
            st, _, _ = http_req(
                port,
                "PUT",
                f"/v1/realms/{realm1}/dcr/policy",
                {"enabled": True, "max_clients": 0},
                admin_hdr,
            )
            record("policy_rejects_zero_max_clients", 400, st)
            st, _, _ = http_req(
                port,
                "PUT",
                f"/v1/realms/{realm1}/dcr/policy",
                {"enabled": True, "allowed_redirect_hosts": ["*.example.com"]},
                admin_hdr,
            )
            record("policy_rejects_wildcard_host", 400, st)

            # Enable DCR on realm1 with IAT required, max_clients=2, allowed host mcp.example.com.
            st, pol, _ = http_req(
                port,
                "PUT",
                f"/v1/realms/{realm1}/dcr/policy",
                {
                    "enabled": True,
                    "require_initial_access_token": True,
                    "max_clients": 2,
                    "allowed_redirect_hosts": ["MCP.Example.COM"],
                },
                admin_hdr,
            )
            record("enable_dcr_policy_200", 200, st)
            record("policy_normalizes_host", ["mcp.example.com"], pol["allowed_redirect_hosts"])

            # Discovery now advertises registration_endpoint.
            st, disc2, _ = http_req(port, "GET", f"/realms/{realm1}/.well-known/openid-configuration")
            record(
                "discovery_advertises_reg_ep",
                f"{issuer_base}{reg_path}",
                disc2.get("registration_endpoint"),
            )

            # 2. Initial Access Token (IAT) auth & negative matrix.
            st, body, hdrs = http_req(
                port, "POST", reg_path, {"redirect_uris": ["https://mcp.example.com/cb"]}
            )
            record("missing_iat_401", (401, "invalid_token"), (st, body.get("error")))
            record("missing_iat_www_auth_bearer", "Bearer", hdrs.get("www-authenticate"))
            record("missing_iat_no_store", "no-store", hdrs.get("cache-control"))

            st, body, _ = http_req(
                port,
                "POST",
                reg_path,
                {"redirect_uris": ["https://mcp.example.com/cb"]},
                headers=admin_hdr,
            )
            record("operator_token_rejected_as_iat", (401, "invalid_token"), (st, body.get("error")))

            # IAT from realm2 rejected on realm1.
            st, r2_iat, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm2}/dcr/initial-access-tokens",
                {"description": "other realm", "max_uses": 1, "expires_in_seconds": 300},
                admin_hdr,
            )
            record("create_r2_iat_201", 201, st)
            st, body, _ = http_req(
                port,
                "POST",
                reg_path,
                {"redirect_uris": ["https://mcp.example.com/cb"]},
                headers={"Authorization": f"Bearer {r2_iat['initial_access_token']}"},
            )
            record("cross_realm_iat_rejected", (401, "invalid_token"), (st, body.get("error")))

            # Create IAT for realm1 with max_uses=3; listing must NOT return plaintext token.
            st, iat1, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm1}/dcr/initial-access-tokens",
                {"description": "mcp onboarding", "max_uses": 3, "expires_in_seconds": 600},
                admin_hdr,
            )
            record("create_r1_iat_201", 201, st)
            iat1_token = iat1["initial_access_token"]
            record("iat_prefix", True, iat1_token.startswith("iat_"))
            st, listed, _ = http_req(
                port, "GET", f"/v1/realms/{realm1}/dcr/initial-access-tokens", headers=admin_hdr
            )
            record("list_iats_200", 200, st)
            record("list_iats_hides_token", True, all("initial_access_token" not in item for item in listed))
            iat1_hdr = {"Authorization": f"Bearer {iat1_token}"}

            # 3. RFC 7591 metadata negative checks (failed validation must NOT consume IAT!).
            neg_meta = [
                ("caller_client_id", {"client_id": "custom", "redirect_uris": ["https://mcp.example.com/cb"]}, "invalid_client_metadata"),
                ("disallowed_host", {"redirect_uris": ["https://evil.example/cb"]}, "invalid_redirect_uri"),
                ("http_redirect", {"redirect_uris": ["http://mcp.example.com/cb"]}, "invalid_redirect_uri"),
                ("fragment_redirect", {"redirect_uris": ["https://mcp.example.com/cb#frag"]}, "invalid_redirect_uri"),
                ("implicit_flow", {"redirect_uris": ["https://mcp.example.com/cb"], "response_types": ["token"]}, "invalid_client_metadata"),
                ("public_client_creds", {"token_endpoint_auth_method": "none", "grant_types": ["client_credentials"], "response_types": []}, "invalid_client_metadata"),
                ("jar_without_jwks", {"redirect_uris": ["https://mcp.example.com/cb"], "require_signed_request_object": True}, "invalid_client_metadata"),
            ]
            for label, payload, err_code in neg_meta:
                st, body, _ = http_req(port, "POST", reg_path, payload, headers=iat1_hdr)
                record(f"neg_meta_{label}", (400, err_code), (st, body.get("error")))

            # 4. Register client #1 (`client_secret_basic`) and run real OAuth PKCE + consent + token + userinfo!
            st, c1, hdrs = http_req(
                port,
                "POST",
                reg_path,
                {
                    "client_name": "MCP Agent Alpha",
                    "redirect_uris": ["https://mcp.example.com/cb"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "client_secret_basic",
                },
                headers=iat1_hdr,
            )
            record("register_c1_201", 201, st)
            record("register_c1_no_store", "no-store", hdrs.get("cache-control"))
            c1_id = c1["client_id"]
            c1_secret = c1["client_secret"]
            c1_rat = c1["registration_access_token"]
            record("c1_id_prefix", True, c1_id.startswith("dcr_"))
            record("c1_rat_prefix", True, c1_rat.startswith("rat_"))
            record("c1_reg_uri", f"{issuer_base}{reg_path}/{c1_id}", c1["registration_client_uri"])

            # End-to-end OAuth flow using dynamically registered client #1.
            verifier, challenge = pkce_pair()
            state_val = secrets.token_urlsafe(24)
            auth_q = urllib.parse.urlencode(
                {
                    "client_id": c1_id,
                    "response_type": "code",
                    "redirect_uri": "https://mcp.example.com/cb",
                    "scope": "openid",
                    "state": state_val,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }
            )
            st, _, h = http_req(
                port, "GET", f"/realms/{realm1}/protocol/openid-connect/auth?{auth_q}", headers=browser_hdr
            )
            record("c1_auth_requires_consent_303", 303, st)
            consent_loc = h.get("location", "")
            record("c1_third_party_consent", True, consent_loc.startswith("/browser/consent?"))
            st, consent_html, _ = http_req(port, "GET", consent_loc, headers=browser_hdr)
            csrf = re.search(r"name='csrf' value='([^']+)'", consent_html).group(1)
            st, _, h = http_req(
                port,
                "POST",
                "/browser/consent",
                {"csrf": csrf, "decision": "approve"},
                headers=browser_hdr,
                form=True,
            )
            record("c1_consent_approve_303", 303, st)
            st, _, h = http_req(port, "GET", h["location"], headers=browser_hdr)
            record("c1_authorize_issues_code", 303, st)
            cb_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(h["location"]).query)
            record("c1_state_preserved", [state_val], cb_qs.get("state"))

            basic = base64.b64encode(f"{c1_id}:{c1_secret}".encode()).decode()
            st, tok1, _ = http_req(
                port,
                "POST",
                f"/realms/{realm1}/protocol/openid-connect/token",
                {
                    "grant_type": "authorization_code",
                    "client_id": c1_id,
                    "code": cb_qs["code"][0],
                    "code_verifier": verifier,
                    "redirect_uri": "https://mcp.example.com/cb",
                },
                headers={"Authorization": f"Basic {basic}"},
                form=True,
            )
            record("c1_token_200", 200, st)
            c1_access = tok1["access_token"]
            st, ui1, _ = http_req(
                port,
                "GET",
                f"/realms/{realm1}/protocol/openid-connect/userinfo",
                headers={"Authorization": f"Bearer {c1_access}"},
            )
            record("c1_userinfo_200", 200, st)
            record("c1_userinfo_sub", user_id, ui1.get("sub"))

            # 5. Register client #2 (`private_key_jwt` + `require_signed_request_object=true`).
            rsa_jwk1 = gen_rsa_jwk("dcr-k1")
            rsa_jwk2 = gen_rsa_jwk("dcr-k2")
            st, c2, _ = http_req(
                port,
                "POST",
                reg_path,
                {
                    "client_name": "MCP Agent PKJWT",
                    "redirect_uris": ["https://mcp.example.com/pkjwt-cb"],
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks": {"keys": [rsa_jwk1]},
                    "require_signed_request_object": True,
                },
                headers=iat1_hdr,
            )
            record("register_c2_pkjwt_201", 201, st)
            record("c2_no_secret", False, "client_secret" in c2)
            record("c2_require_jar_true", True, c2["require_signed_request_object"])
            c2_id = c2["client_id"]
            c2_rat = c2["registration_access_token"]

            # 6. Quota enforcement: max_clients=2 reached -> 3rd registration returns 403.
            st, body, _ = http_req(
                port,
                "POST",
                reg_path,
                {"redirect_uris": ["https://mcp.example.com/cb3"]},
                headers=iat1_hdr,
            )
            record("max_clients_quota_blocks_3rd", (403, "access_denied"), (st, body.get("error")))

            # 7. RFC 7592 GET / PUT / DELETE security & functional checks.
            c1_cfg_path = f"{reg_path}/{c1_id}"
            c1_rat_hdr = {"Authorization": f"Bearer {c1_rat}"}
            c2_rat_hdr = {"Authorization": f"Bearer {c2_rat}"}

            # Negative auth on RFC 7592 endpoint.
            for label, bad_hdr in [
                ("unauth", {}),
                ("wrong_client_rat", c2_rat_hdr),
                ("oauth_access_token", {"Authorization": f"Bearer {c1_access}"}),
                ("iat_as_rat", iat1_hdr),
                ("operator_as_rat", admin_hdr),
            ]:
                st, body, h = http_req(port, "GET", c1_cfg_path, headers=bad_hdr)
                record(f"rfc7592_reject_{label}", (401, "invalid_token"), (st, body.get("error")))
                record(f"rfc7592_reject_{label}_bearer", "Bearer", h.get("www-authenticate"))

            # Static client cannot be read via RFC 7592.
            st, body, _ = http_req(port, "GET", f"{reg_path}/static-app", headers=c1_rat_hdr)
            record("rfc7592_reject_static_client", (401, "invalid_token"), (st, body.get("error")))

            # Valid GET returns metadata without secret or RAT.
            st, got1, _ = http_req(port, "GET", c1_cfg_path, headers=c1_rat_hdr)
            record("rfc7592_get_200", 200, st)
            record("rfc7592_get_name", "MCP Agent Alpha", got1.get("client_name"))
            record("rfc7592_get_no_secret", False, "client_secret" in got1)
            record("rfc7592_get_no_rat", False, "registration_access_token" in got1)

            # Valid PUT updates name & redirects; rejects disallowed host & auth-method downgrade.
            st, body, _ = http_req(
                port,
                "PUT",
                c1_cfg_path,
                {
                    "client_id": c1_id,
                    "redirect_uris": ["https://evil.example/hijack"],
                    "token_endpoint_auth_method": "client_secret_basic",
                },
                headers=c1_rat_hdr,
            )
            record("rfc7592_put_disallowed_host", (400, "invalid_redirect_uri"), (st, body.get("error")))

            st, body, _ = http_req(
                port,
                "PUT",
                c1_cfg_path,
                {
                    "client_id": c1_id,
                    "redirect_uris": ["https://mcp.example.com/cb"],
                    "token_endpoint_auth_method": "none",
                },
                headers=c1_rat_hdr,
            )
            record("rfc7592_put_auth_method_change_rejected", (400, "invalid_client_metadata"), (st, body.get("error")))

            st, body, _ = http_req(
                port,
                "PUT",
                c1_cfg_path,
                {
                    "client_id": "wrong-id",
                    "redirect_uris": ["https://mcp.example.com/cb"],
                    "token_endpoint_auth_method": "client_secret_basic",
                },
                headers=c1_rat_hdr,
            )
            record("rfc7592_put_body_client_id_mismatch", (400, "invalid_client_metadata"), (st, body.get("error")))

            st, upd1, _ = http_req(
                port,
                "PUT",
                c1_cfg_path,
                {
                    "client_id": c1_id,
                    "client_name": "MCP Agent Alpha v2",
                    "redirect_uris": ["https://mcp.example.com/cb", "https://mcp.example.com/cb2"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "client_secret_basic",
                },
                headers=c1_rat_hdr,
            )
            record("rfc7592_put_200", 200, st)
            record("rfc7592_put_updated_name", "MCP Agent Alpha v2", upd1.get("client_name"))
            record(
                "rfc7592_put_updated_redirects",
                ["https://mcp.example.com/cb", "https://mcp.example.com/cb2"],
                upd1.get("redirect_uris"),
            )

            # Rotate inline JWKS on c2 via RFC 7592 PUT.
            st, upd2, _ = http_req(
                port,
                "PUT",
                f"{reg_path}/{c2_id}",
                {
                    "client_id": c2_id,
                    "redirect_uris": ["https://mcp.example.com/pkjwt-cb"],
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks": {"keys": [rsa_jwk2]},
                    "require_signed_request_object": True,
                },
                headers=c2_rat_hdr,
            )
            record("rfc7592_put_rotate_jwks_200", 200, st)

            # DELETE c1 revokes active access token immediately and invalidates RAT.
            st, _, _ = http_req(port, "DELETE", c1_cfg_path, headers=c1_rat_hdr)
            record("rfc7592_delete_204", 204, st)

            st, _, _ = http_req(
                port,
                "GET",
                f"/realms/{realm1}/protocol/openid-connect/userinfo",
                headers={"Authorization": f"Bearer {c1_access}"},
            )
            record("deleted_client_access_token_revoked", 401, st)

            st, body, _ = http_req(port, "GET", c1_cfg_path, headers=c1_rat_hdr)
            record("deleted_client_rat_invalidated", (401, "invalid_token"), (st, body.get("error")))

            # 8. Concurrent single-use IAT race (max_uses=1 -> exactly [201, 401]).
            st, iat_race, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm1}/dcr/initial-access-tokens",
                {"description": "race test", "max_uses": 1, "expires_in_seconds": 300},
                admin_hdr,
            )
            record("create_race_iat_201", 201, st)
            race_hdr = {"Authorization": f"Bearer {iat_race['initial_access_token']}"}
            # Raise max_clients to 5 so quota doesn't mask IAT concurrency check.
            st, _, _ = http_req(
                port,
                "PUT",
                f"/v1/realms/{realm1}/dcr/policy",
                {
                    "enabled": True,
                    "require_initial_access_token": True,
                    "max_clients": 5,
                    "allowed_redirect_hosts": ["mcp.example.com"],
                },
                admin_hdr,
            )
            record("raise_max_clients_200", 200, st)
            with ThreadPoolExecutor(max_workers=2) as pool:
                race_statuses = sorted(
                    r[0]
                    for r in pool.map(
                        lambda i: http_req(
                            port,
                            "POST",
                            reg_path,
                            {"redirect_uris": [f"https://mcp.example.com/race-{i}"]},
                            headers=race_hdr,
                        ),
                        range(2),
                    )
                )
            record("iat_max_uses_atomic_race", [201, 401], race_statuses)

            # Revoke IAT and verify immediate rejection.
            st, iat_rev, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm1}/dcr/initial-access-tokens",
                {"description": "to revoke", "max_uses": 5, "expires_in_seconds": 300},
                admin_hdr,
            )
            record("create_revoke_iat_201", 201, st)
            st, _, _ = http_req(
                port,
                "DELETE",
                f"/v1/realms/{realm1}/dcr/initial-access-tokens/{iat_rev['id']}",
                headers=admin_hdr,
            )
            record("revoke_iat_204", 204, st)
            st, body, _ = http_req(
                port,
                "POST",
                reg_path,
                {"redirect_uris": ["https://mcp.example.com/revoked"]},
                headers={"Authorization": f"Bearer {iat_rev['initial_access_token']}"},
            )
            record("revoked_iat_rejected_401", (401, "invalid_token"), (st, body.get("error")))

            # 9. Retention purge removes expired IAT rows + audit log leaks zero secrets.
            psql(
                f"UPDATE oauth_dcr_initial_tokens SET expires_at = now() - interval '2 minutes' WHERE id='{iat_rev['id']}';"
            )
            st, ret_body, _ = http_req(port, "POST", "/v1/ops/retention", headers=admin_hdr)
            record("retention_200", 200, st)
            record("retention_removed_expired_iat", True, ret_body.get("removed", 0) >= 1)
            left = psql(f"SELECT count(*) FROM oauth_dcr_initial_tokens WHERE id='{iat_rev['id']}';")
            record("expired_iat_purged", "0", left)

            audit_dump = psql(
                f"SELECT action || ':' || details::text FROM audit_events WHERE tenant_id='{tenant_id}' AND action LIKE 'dcr.%';"
            )
            for expected_action in [
                "dcr.policy_updated",
                "dcr.iat_created",
                "dcr.iat_revoked",
                "dcr.client_registered",
                "dcr.client_updated",
                "dcr.client_deleted",
            ]:
                record(f"audit_has_{expected_action}", True, expected_action in audit_dump)
            for secret_val in [iat1_token, c1_secret, c1_rat, c2_rat]:
                record("audit_leaks_zero_secrets", False, secret_val in audit_dump)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    passed = sum(1 for c in CHECKS if c["pass"])
    print(f"OK: {passed}/{len(CHECKS)} RFC 7591 / 7592 DCR checks passed")


if __name__ == "__main__":
    main()
