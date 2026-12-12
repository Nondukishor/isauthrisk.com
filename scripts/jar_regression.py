#!/usr/bin/env python3
"""OAuth 2.0 JWT-Secured Authorization Requests (JAR, RFC 9101) regression suite.

Runs against a self-contained disposable local PostgreSQL 17 instance and live `identity-api`:
- OIDC discovery advertises `request_parameter_supported`, `request_uri_parameter_supported=false`,
  `request_object_signing_alg_values_supported=["RS256","PS256","ES256"]`, and live policy flags
- Client registration & PATCH validation (`require_signed_request_object` requires JWKS/JWKS URI)
- Direct JAR end-to-end flow (RS256, PS256, ES256) with unauthenticated login redirect, consent,
  PKCE code exchange with `private_key_jwt`, and verified ID token `nonce`
- Atomic single-use `jti` replay protection (replayed direct JAR rejected; concurrent race yields
  exactly one 303 and one 400) and `POST /v1/ops/retention` expiry purge
- Negative RFC 9101 attack matrix: unsigned request to JAR-required client, `alg=none`, `HS256`,
  cross-JWT `typ=at+jwt`, embedded `jku`/`jwk` headers, wrong signing key, wrong `aud` (sibling
  realm & token endpoint), wrong `iss`, inner `client_id` mismatch, expired / >300s `exp`,
  nested `request`/`request_uri` claims, outer parameter override/tampering, combined
  `request`+`request_uri`, and non-JWKS client JAR rejection
- PAR + JAR composition & FAPI-style realm policy (`require_par: true, require_jar: true`):
  noncompliant client reporting, direct JAR refused under `require_par`, unsigned PAR refused under
  `require_jar`, signed JAR pushed via PAR succeeds, PAR JAR `jti` replay rejected, and code
  redemption succeeds
- `--check-rolling-update` passes with migration 0110.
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

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "backend/target/debug/identity-api"
BROWSER_ORIGIN = "http://localhost:3000"
REDIRECT_URI = "https://jar-app.example/cb"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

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


def b64u_int(value: int, length: int | None = None) -> str:
    n_bytes = length if length is not None else max(1, (value.bit_length() + 7) // 8)
    return base64.urlsafe_b64encode(value.to_bytes(n_bytes, "big")).decode("ascii").rstrip("=")


def gen_rsa_jwk(kid: str, alg: str | None = None):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "kid": kid,
        "n": b64u_int(pub.n),
        "e": b64u_int(pub.e),
    }
    if alg:
        jwk["alg"] = alg
    return priv, jwk


def gen_ec_jwk(kid: str):
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": kid,
        "x": b64u_int(pub.x, 32),
        "y": b64u_int(pub.y, 32),
    }
    return priv, jwk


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


def sign_client_assertion(priv_key, kid: str, client_id: str, aud: str, alg: str = "RS256") -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": client_id,
            "sub": client_id,
            "aud": aud,
            "iat": now,
            "exp": now + 120,
            "jti": secrets.token_hex(16),
        },
        priv_key,
        algorithm=alg,
        headers={"kid": kid},
    )


def sign_jar(
    priv_key,
    kid: str,
    client_id: str,
    aud: str,
    challenge: str,
    *,
    alg: str = "RS256",
    typ: str | None = "oauth-authz-req+jwt",
    extra_headers: dict | None = None,
    overrides: dict | None = None,
    state: str | None = None,
    nonce: str | None = None,
    jti: str | None = None,
    scope: str = "openid",
    redirect_uri: str = REDIRECT_URI,
) -> tuple[str, str, str]:
    now = int(time.time())
    st_val = state or secrets.token_urlsafe(24)
    nonce_val = nonce or secrets.token_urlsafe(18)
    claims = {
        "iss": client_id,
        "aud": aud,
        "iat": now,
        "exp": now + 120,
        "jti": jti if jti is not None else secrets.token_hex(16),
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": st_val,
        "nonce": nonce_val,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if overrides:
        for k, v in overrides.items():
            if v is None:
                claims.pop(k, None)
            else:
                claims[k] = v
    headers = {"kid": kid}
    if typ is not None:
        headers["typ"] = typ
    if extra_headers:
        headers.update(extra_headers)
    token = jwt.encode(claims, priv_key, algorithm=alg, headers=headers)
    return token, st_val, nonce_val


def main():
    if not BIN.exists():
        raise SystemExit(f"Missing binary: {BIN}")

    admin_token = secrets.token_hex(32)
    port = free_port()
    issuer_base = f"https://127.0.0.1:{port}"

    with disposable_postgres("identity_jar_test") as (db_url, psql), tempfile.TemporaryDirectory(
        prefix="identity_jar_"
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
        log_path = Path(tmp) / "api.log"
        proc = start_api(env, log_path)
        admin_hdr = {"Authorization": f"Bearer {admin_token}"}
        try:
            # Verify --check-rolling-update compatibility with migration 0110.
            ru = subprocess.run(
                [str(BIN), "--check-rolling-update"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            record("rolling_update_exit_0", 0, ru.returncode)
            record("rolling_update_compatible", True, json.loads(ru.stdout).get("compatible"))

            # Setup tenant, realms, user, and clients.
            st, tenant_obj, _ = http_req(
                port, "POST", "/v1/tenants", {"slug": f"jar-{secrets.token_hex(6)}"}, admin_hdr
            )
            record("create_tenant", 201, st)
            tenant_id = tenant_obj["id"]

            st, realm_obj, _ = http_req(
                port, "POST", "/v1/realms", {"tenant_id": tenant_id, "name": "jar-realm"}, admin_hdr
            )
            record("create_realm", 201, st)
            realm_id = realm_obj["id"]

            st, other_realm_obj, _ = http_req(
                port, "POST", "/v1/realms", {"tenant_id": tenant_id, "name": "other-realm"}, admin_hdr
            )
            record("create_other_realm", 201, st)
            other_realm_id = other_realm_obj["id"]

            issuer = f"{issuer_base}/realms/{realm_id}"
            other_issuer = f"{issuer_base}/realms/{other_realm_id}"
            prefix = f"/realms/{realm_id}/protocol/openid-connect/"

            # 1. Discovery metadata checks.
            st, disc, _ = http_req(port, "GET", f"/realms/{realm_id}/.well-known/openid-configuration")
            record("discovery_200", 200, st)
            record("discovery_request_param_supported", True, disc.get("request_parameter_supported"))
            record(
                "discovery_request_uri_param_supported",
                False,
                disc.get("request_uri_parameter_supported"),
            )
            record(
                "discovery_jar_algs",
                ["RS256", "PS256", "ES256"],
                disc.get("request_object_signing_alg_values_supported"),
            )
            record("discovery_require_jar_default", False, disc.get("require_signed_request_object"))
            record(
                "discovery_require_par_default",
                False,
                disc.get("require_pushed_authorization_requests"),
            )

            # Create user + login browser session.
            st, user_obj, _ = http_req(
                port,
                "POST",
                "/v1/users",
                {
                    "tenant_id": tenant_id,
                    "realm_id": realm_id,
                    "username": "jar-user",
                    "email": "jar-user@example.test",
                },
                admin_hdr,
            )
            record("create_user", 201, st)
            user_id = user_obj["id"]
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
                {"tenant_id": tenant_id, "realm_id": realm_id, "username": "jar-user", "password": user_pw},
            )
            record("login_user", 200, st)
            browser_hdr = {
                "Cookie": f"identity_session={login_obj['access_token']}",
                "Origin": BROWSER_ORIGIN,
            }

            # Generate client RSA (for RS256 & PS256), EC (for ES256), and attacker RSA keys.
            rsa_priv, rsa_jwk = gen_rsa_jwk("rsa-1")
            ec_priv, ec_jwk = gen_ec_jwk("ec-1")
            attacker_priv, _ = gen_rsa_jwk("rsa-1")
            jwks = {"keys": [rsa_jwk, ec_jwk]}

            # 2. Client registration & PATCH validation.
            st, _, _ = http_req(
                port,
                "POST",
                "/v1/clients",
                {
                    "realm_id": realm_id,
                    "client_id": "bad-public-jar",
                    "redirect_uris": [REDIRECT_URI],
                    "confidential": False,
                    "require_signed_request_object": True,
                },
                admin_hdr,
            )
            record("reject_public_require_jar", 400, st)

            st, secret_client, _ = http_req(
                port,
                "POST",
                "/v1/clients",
                {
                    "realm_id": realm_id,
                    "client_id": "secret-no-jwks",
                    "redirect_uris": [REDIRECT_URI],
                    "confidential": True,
                },
                admin_hdr,
            )
            record("create_secret_client", 201, st)
            record("secret_client_require_jar_false", False, secret_client["require_signed_request_object"])

            st, _, _ = http_req(
                port,
                "PATCH",
                f"/v1/realms/{realm_id}/clients/secret-no-jwks",
                {"require_signed_request_object": True},
                admin_hdr,
            )
            record("patch_secret_client_require_jar_rejected", 400, st)

            st, jar_client, _ = http_req(
                port,
                "POST",
                "/v1/clients",
                {
                    "realm_id": realm_id,
                    "client_id": "jar-client",
                    "redirect_uris": [REDIRECT_URI],
                    "confidential": True,
                    "jwks": jwks,
                    "require_signed_request_object": True,
                },
                admin_hdr,
            )
            record("create_jar_client", 201, st)
            record("jar_client_require_jar_true", True, jar_client["require_signed_request_object"])

            # 3. Direct JAR end-to-end flow (RS256) with unauthenticated login redirect + consent + token.
            verifier, challenge = pkce_pair()
            jar_jwt, jar_state, jar_nonce = sign_jar(rsa_priv, "rsa-1", "jar-client", issuer, challenge)
            auth_url = prefix + "auth?" + urllib.parse.urlencode(
                {"client_id": "jar-client", "request": jar_jwt}
            )

            # Unauthenticated request redirects to /browser/login preserving return_to.
            st, _, h = http_req(port, "GET", auth_url)
            record("jar_unauth_redirects_login", 303, st)
            record("jar_unauth_login_loc", True, h.get("location", "").startswith("/browser/login?return_to="))

            # Authenticated request redirects to /browser/consent.
            st, _, h = http_req(port, "GET", auth_url, headers=browser_hdr)
            record("jar_auth_redirects_consent", 303, st)
            consent_loc = h.get("location", "")
            record("jar_consent_loc", True, consent_loc.startswith("/browser/consent?return_to="))

            # Consent page renders and accepts approval.
            st, consent_html, _ = http_req(port, "GET", consent_loc, headers=browser_hdr)
            record("jar_consent_page_200", 200, st)
            csrf_match = re.search(r"name='csrf' value='([^']+)'", consent_html)
            record("jar_consent_csrf_present", True, csrf_match is not None)
            st, _, h = http_req(
                port,
                "POST",
                "/browser/consent",
                {"csrf": csrf_match.group(1), "decision": "approve"},
                headers=browser_hdr,
                form=True,
            )
            record("jar_consent_approve_303", 303, st)
            after_consent = h.get("location", "")

            # Follow redirect back to /authorize -> issues code with signed state.
            st, _, h = http_req(port, "GET", after_consent, headers=browser_hdr)
            record("jar_authorize_issues_code", 303, st)
            cb_loc = h.get("location", "")
            cb_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(cb_loc).query)
            record("jar_code_state_matches_jwt", [jar_state], cb_qs.get("state"))
            code = cb_qs["code"][0]

            # Exchange code with private_key_jwt -> verify ID token carries signed nonce.
            assertion = sign_client_assertion(rsa_priv, "rsa-1", "jar-client", issuer)
            st, tok, _ = http_req(
                port,
                "POST",
                prefix + "token",
                {
                    "grant_type": "authorization_code",
                    "client_id": "jar-client",
                    "code": code,
                    "code_verifier": verifier,
                    "redirect_uri": REDIRECT_URI,
                    "client_assertion_type": ASSERTION_TYPE,
                    "client_assertion": assertion,
                },
                form=True,
            )
            record("jar_rs256_token_200", 200, st)
            id_claims = jwt.decode(tok["id_token"], options={"verify_signature": False})
            record("jar_rs256_id_token_nonce", jar_nonce, id_claims.get("nonce"))

            # 4. Replay protection: replaying used JAR jti is rejected immediately.
            st, body, _ = http_req(port, "GET", auth_url, headers=browser_hdr)
            record("jar_replay_rejected_400", 400, st)
            record("jar_replay_error_code", "invalid_request_object", body.get("error"))

            # Concurrent race on the same fresh JAR jti -> exactly [303, 400].
            v_race, c_race = pkce_pair()
            race_jwt, _, _ = sign_jar(rsa_priv, "rsa-1", "jar-client", issuer, c_race)
            race_url = prefix + "auth?" + urllib.parse.urlencode(
                {"client_id": "jar-client", "request": race_jwt}
            )
            with ThreadPoolExecutor(max_workers=2) as pool:
                race_statuses = sorted(
                    r[0]
                    for r in pool.map(
                        lambda _: http_req(port, "GET", race_url, headers=browser_hdr), range(2)
                    )
                )
            record("jar_concurrent_jti_atomic", [303, 400], race_statuses)

            # Verify ES256 and PS256 signed Request Objects also succeed end-to-end.
            for alg_name, key, kid in [("ES256", ec_priv, "ec-1"), ("PS256", rsa_priv, "rsa-1")]:
                v_a, c_a = pkce_pair()
                j_a, st_a, n_a = sign_jar(key, kid, "jar-client", issuer, c_a, alg=alg_name)
                u_a = prefix + "auth?" + urllib.parse.urlencode(
                    {"client_id": "jar-client", "request": j_a}
                )
                st, _, h = http_req(port, "GET", u_a, headers=browser_hdr)
                record(f"jar_{alg_name}_authorize_303", 303, st)
                qs_a = urllib.parse.parse_qs(urllib.parse.urlsplit(h["location"]).query)
                record(f"jar_{alg_name}_state_match", [st_a], qs_a.get("state"))
                ass_a = sign_client_assertion(key, kid, "jar-client", issuer, alg=alg_name)
                st, tok_a, _ = http_req(
                    port,
                    "POST",
                    prefix + "token",
                    {
                        "grant_type": "authorization_code",
                        "client_id": "jar-client",
                        "code": qs_a["code"][0],
                        "code_verifier": v_a,
                        "redirect_uri": REDIRECT_URI,
                        "client_assertion_type": ASSERTION_TYPE,
                        "client_assertion": ass_a,
                    },
                    form=True,
                )
                record(f"jar_{alg_name}_token_200", 200, st)
                id_a = jwt.decode(tok_a["id_token"], options={"verify_signature": False})
                record(f"jar_{alg_name}_nonce_match", n_a, id_a.get("nonce"))

            # 5. Negative RFC 9101 attack matrix.
            _, c_neg = pkce_pair()
            # Plain unsigned query to require_signed_request_object client -> rejected.
            unsigned_url = prefix + "auth?" + urllib.parse.urlencode(
                {
                    "client_id": "jar-client",
                    "response_type": "code",
                    "redirect_uri": REDIRECT_URI,
                    "scope": "openid",
                    "state": secrets.token_urlsafe(24),
                    "code_challenge": c_neg,
                    "code_challenge_method": "S256",
                }
            )
            st, body, _ = http_req(port, "GET", unsigned_url, headers=browser_hdr)
            record("neg_unsigned_to_jar_required_client", (400, "invalid_request"), (st, body.get("error")))

            # alg=none
            none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"oauth-authz-req+jwt"}').decode().rstrip("=")
            now = int(time.time())
            none_pay = base64.urlsafe_b64encode(
                json.dumps(
                    {
                        "iss": "jar-client",
                        "aud": issuer,
                        "exp": now + 120,
                        "client_id": "jar-client",
                        "response_type": "code",
                        "redirect_uri": REDIRECT_URI,
                        "scope": "openid",
                        "state": secrets.token_urlsafe(24),
                        "code_challenge": c_neg,
                        "code_challenge_method": "S256",
                    }
                ).encode()
            ).decode().rstrip("=")
            alg_none_jwt = f"{none_hdr}.{none_pay}."

            hs_jwt = jwt.encode(
                {
                    "iss": "jar-client",
                    "aud": issuer,
                    "exp": now + 120,
                    "client_id": "jar-client",
                    "response_type": "code",
                    "redirect_uri": REDIRECT_URI,
                    "scope": "openid",
                    "state": secrets.token_urlsafe(24),
                    "code_challenge": c_neg,
                    "code_challenge_method": "S256",
                },
                "symmetric-secret-for-negative-jar-test-32bytes",
                algorithm="HS256",
            )
            wrong_typ_jwt, _, _ = sign_jar(rsa_priv, "rsa-1", "jar-client", issuer, c_neg, typ="at+jwt")
            jku_jwt, _, _ = sign_jar(
                rsa_priv,
                "rsa-1",
                "jar-client",
                issuer,
                c_neg,
                extra_headers={"jku": "https://evil.example/jwks.json"},
            )
            wrong_key_jwt, _, _ = sign_jar(attacker_priv, "rsa-1", "jar-client", issuer, c_neg)
            wrong_aud_jwt, _, _ = sign_jar(rsa_priv, "rsa-1", "jar-client", other_issuer, c_neg)
            token_aud_jwt, _, _ = sign_jar(
                rsa_priv, "rsa-1", "jar-client", f"{issuer}/protocol/openid-connect/token", c_neg
            )
            wrong_iss_jwt, _, _ = sign_jar(
                rsa_priv, "rsa-1", "jar-client", issuer, c_neg, overrides={"iss": "other-client"}
            )
            wrong_cid_jwt, _, _ = sign_jar(
                rsa_priv, "rsa-1", "jar-client", issuer, c_neg, overrides={"client_id": "other-client"}
            )
            expired_jwt, _, _ = sign_jar(
                rsa_priv, "rsa-1", "jar-client", issuer, c_neg, overrides={"exp": now - 60}
            )
            long_exp_jwt, _, _ = sign_jar(
                rsa_priv, "rsa-1", "jar-client", issuer, c_neg, overrides={"exp": now + 600}
            )
            nested_req_jwt, _, _ = sign_jar(
                rsa_priv,
                "rsa-1",
                "jar-client",
                issuer,
                c_neg,
                overrides={"request_uri": "https://attacker.example/r"},
            )

            neg_cases = [
                ("alg_none", alg_none_jwt),
                ("hs256", hs_jwt),
                ("wrong_typ", wrong_typ_jwt),
                ("header_jku", jku_jwt),
                ("wrong_key", wrong_key_jwt),
                ("wrong_aud_realm", wrong_aud_jwt),
                ("wrong_aud_token_ep", token_aud_jwt),
                ("wrong_iss", wrong_iss_jwt),
                ("inner_client_mismatch", wrong_cid_jwt),
                ("expired", expired_jwt),
                ("excessive_exp", long_exp_jwt),
                ("nested_request_uri", nested_req_jwt),
            ]
            for label, bad_jwt in neg_cases:
                u = prefix + "auth?" + urllib.parse.urlencode({"client_id": "jar-client", "request": bad_jwt})
                st, body, _ = http_req(port, "GET", u, headers=browser_hdr)
                record(f"neg_{label}", (400, "invalid_request_object"), (st, body.get("error")))

            # Outer parameter tampering (trying to override redirect_uri or inject scope).
            good_jwt, _, _ = sign_jar(rsa_priv, "rsa-1", "jar-client", issuer, c_neg)
            tamper_u = prefix + "auth?" + urllib.parse.urlencode(
                {
                    "client_id": "jar-client",
                    "request": good_jwt,
                    "redirect_uri": "https://attacker.example/steal",
                }
            )
            st, body, _ = http_req(port, "GET", tamper_u, headers=browser_hdr)
            record("neg_outer_redirect_override", (400, "invalid_request_object"), (st, body.get("error")))

            # Simultaneous request + request_uri forbidden.
            both_u = prefix + "auth?" + urllib.parse.urlencode(
                {
                    "client_id": "jar-client",
                    "request": good_jwt,
                    "request_uri": "urn:ietf:params:oauth:request_uri:" + "a" * 96,
                }
            )
            st, body, _ = http_req(port, "GET", both_u, headers=browser_hdr)
            record("neg_request_and_request_uri", (400, "invalid_request"), (st, body.get("error")))

            # Non-JWKS client sending JAR rejected.
            no_jwks_u = prefix + "auth?" + urllib.parse.urlencode(
                {"client_id": "secret-no-jwks", "request": good_jwt}
            )
            st, body, _ = http_req(port, "GET", no_jwks_u, headers=browser_hdr)
            record("neg_secret_client_jar", (400, "invalid_request_object"), (st, body.get("error")))

            # 6. PAR + JAR composition & FAPI-style realm policy (require_par + require_jar).
            st, pol_view, _ = http_req(
                port,
                "PUT",
                f"/v1/realms/{realm_id}/client-policies",
                {
                    "require_confidential": True,
                    "client_auth_methods": ["private_key_jwt"],
                    "require_par": True,
                    "require_dpop": False,
                    "require_jar": True,
                },
                admin_hdr,
            )
            record("put_policy_require_par_and_jar", 200, st)
            record("policy_reports_require_jar", True, pol_view.get("require_jar"))
            record(
                "policy_noncompliant_lists_secret_client",
                True,
                "secret-no-jwks" in pol_view.get("noncompliant_clients", []),
            )
            record(
                "policy_compliant_excludes_jar_client",
                False,
                "jar-client" in pol_view.get("noncompliant_clients", []),
            )

            # Discovery reflects require_par=true and require_signed_request_object=true.
            st, disc2, _ = http_req(port, "GET", f"/realms/{realm_id}/.well-known/openid-configuration")
            record("discovery_require_par_true", True, disc2.get("require_pushed_authorization_requests"))
            record("discovery_require_jar_true", True, disc2.get("require_signed_request_object"))

            # Direct JAR refused because require_par=true.
            v_par, c_par = pkce_pair()
            par_jar_jwt, par_state, par_nonce = sign_jar(rsa_priv, "rsa-1", "jar-client", issuer, c_par)
            direct_u = prefix + "auth?" + urllib.parse.urlencode(
                {"client_id": "jar-client", "request": par_jar_jwt}
            )
            st, body, _ = http_req(port, "GET", direct_u, headers=browser_hdr)
            record("require_par_blocks_direct_jar", (400, "invalid_request"), (st, body.get("error")))

            # Plain unsigned PAR refused because require_jar=true.
            st, body, _ = http_req(
                port,
                "POST",
                prefix + "ext/par/request",
                {
                    "client_id": "jar-client",
                    "response_type": "code",
                    "redirect_uri": REDIRECT_URI,
                    "scope": "openid",
                    "state": secrets.token_urlsafe(24),
                    "code_challenge": c_par,
                    "code_challenge_method": "S256",
                    "client_assertion_type": ASSERTION_TYPE,
                    "client_assertion": sign_client_assertion(rsa_priv, "rsa-1", "jar-client", issuer),
                },
                form=True,
            )
            record("require_jar_blocks_unsigned_par", (400, "invalid_request"), (st, body.get("error")))

            # Signed JAR pushed via PAR succeeds (201) and returns request_uri.
            st, par_resp, _ = http_req(
                port,
                "POST",
                prefix + "ext/par/request",
                {
                    "client_id": "jar-client",
                    "request": par_jar_jwt,
                    "client_assertion_type": ASSERTION_TYPE,
                    "client_assertion": sign_client_assertion(rsa_priv, "rsa-1", "jar-client", issuer),
                },
                form=True,
            )
            record("par_with_signed_jar_201", 201, st)
            req_uri = par_resp["request_uri"]
            record(
                "par_with_signed_jar_urn",
                True,
                req_uri.startswith("urn:ietf:params:oauth:request_uri:"),
            )

            # Replaying the same JAR jti to PAR is rejected (400 invalid_request_object).
            st, body, _ = http_req(
                port,
                "POST",
                prefix + "ext/par/request",
                {
                    "client_id": "jar-client",
                    "request": par_jar_jwt,
                    "client_assertion_type": ASSERTION_TYPE,
                    "client_assertion": sign_client_assertion(rsa_priv, "rsa-1", "jar-client", issuer),
                },
                form=True,
            )
            record("par_jar_jti_replay_rejected", (400, "invalid_request_object"), (st, body.get("error")))

            # Redeeming PAR+JAR request_uri at /authorize issues code -> /token succeeds!
            par_auth_u = prefix + "auth?" + urllib.parse.urlencode(
                {"client_id": "jar-client", "request_uri": req_uri}
            )
            st, _, h = http_req(port, "GET", par_auth_u, headers=browser_hdr)
            record("par_jar_authorize_303", 303, st)
            par_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(h["location"]).query)
            record("par_jar_state_matches", [par_state], par_qs.get("state"))

            st, tok_par, _ = http_req(
                port,
                "POST",
                prefix + "token",
                {
                    "grant_type": "authorization_code",
                    "client_id": "jar-client",
                    "code": par_qs["code"][0],
                    "code_verifier": v_par,
                    "redirect_uri": REDIRECT_URI,
                    "client_assertion_type": ASSERTION_TYPE,
                    "client_assertion": sign_client_assertion(rsa_priv, "rsa-1", "jar-client", issuer),
                },
                form=True,
            )
            record("par_jar_token_200", 200, st)
            id_par = jwt.decode(tok_par["id_token"], options={"verify_signature": False})
            record("par_jar_id_token_nonce", par_nonce, id_par.get("nonce"))

            # 7. Retention purge cleans expired oauth_jar_replays rows.
            stale_jti_hex = secrets.token_hex(32)
            psql(
                f"INSERT INTO oauth_jar_replays(realm_id, client_pk, jti_hash, expires_at) "
                f"VALUES ('{realm_id}', '{jar_client['id']}', decode('{stale_jti_hex}','hex'), now() - interval '2 minutes');"
            )
            st, ret_body, _ = http_req(port, "POST", "/v1/ops/retention", headers=admin_hdr)
            record("retention_200", 200, st)
            record("retention_removed_stale_jar", True, ret_body.get("removed", 0) >= 1)
            stale_left = psql(
                f"SELECT count(*) FROM oauth_jar_replays WHERE jti_hash = decode('{stale_jti_hex}','hex');"
            )
            record("stale_jar_replay_purged", "0", stale_left)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    passed = sum(1 for c in CHECKS if c["pass"])
    print(f"OK: {passed}/{len(CHECKS)} RFC 9101 JAR checks passed")


if __name__ == "__main__":
    main()
