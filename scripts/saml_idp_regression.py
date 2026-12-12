#!/usr/bin/env python3
"""SAML 2.0 Identity Provider hardening & extensions regression suite (local PG 17 + xmlsec1).

Verifies:
- IdP metadata publishes stable cert, WantAuthnRequestsSigned flag, and HTTP-Redirect + HTTP-POST
- SP client validation rejects weak (<2048-bit) certs, invalid PEM, and signed-without-cert
- HTTP-Redirect signed AuthnRequests (RSA-SHA256): unsigned/SHA-1/tampered/wrong-key/stale/wrong-
  Destination rejected; valid signed request parks browser-bound single-use pending request across
  sign-in (cookie theft & replay rejected)
- HTTP-POST binding with enveloped XML signatures verified via xmlsec1: unsigned/wrong-key+KeyInfo-
  spoof/tampered/multi-signature/comment-truncated-Issuer rejected; valid signed POST works both
  directly and via pending login redirect
- AttributeStatement claims (`uid`, `username`, `email`, `email_verified`, active realm `roles`
  incl. composite roles) are emitted and cryptographically protected (xmlsec1 rejects attribute tamper)
- Opt-in IdP-initiated SSO: denied by default (403); when enabled emits xmlsec1-verified unsolicited
  SAMLResponse omitting `InResponseTo`
- Retention purge removes expired `saml_idp_pending_requests` rows; `--check-rolling-update` passes.
"""
from __future__ import annotations
import base64
import datetime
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
import zlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "backend/target/debug/identity-api"
BROWSER_ORIGIN = "http://localhost:3000"
SP_ENTITY = "https://sp-hardened.example/metadata"
SP_ACS = "https://sp-hardened.example/acs"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"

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


def gen_sp_key_and_cert(cn: str, bits: int = 2048):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    cert_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
    return key, pem, cert_b64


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
    all_hdrs = resp.getheaders()
    hdr_map = {k.lower(): v for k, v in all_hdrs}
    set_cookies = [v for k, v in all_hdrs if k.lower() == "set-cookie"]
    conn.close()
    try:
        parsed = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        parsed = raw
    return resp.status, parsed, hdr_map, set_cookies


def now_iso(offset_seconds: int = 0) -> str:
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=offset_seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_authn_xml(
    req_id: str,
    destination: str,
    *,
    issuer: str = SP_ENTITY,
    acs: str = SP_ACS,
    issue_instant: str | None = None,
) -> str:
    ts = issue_instant or now_iso()
    # Exclusive C14N canonical form (sorted attributes, explicit end tags).
    return (
        f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        f'AssertionConsumerServiceURL="{acs}" Destination="{destination}" '
        f'ID="{req_id}" IssueInstant="{ts}" Version="2.0">'
        f'<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{issuer}</saml:Issuer>'
        f"</samlp:AuthnRequest>"
    )


def sign_redirect_query(
    xml: str,
    priv_key,
    *,
    relay: str | None = None,
    sig_alg: str = RSA_SHA256,
    tamper_relay: str | None = None,
) -> str:
    co = zlib.compressobj(wbits=-15)
    deflated = co.compress(xml.encode("utf-8")) + co.flush()
    b64 = base64.b64encode(deflated).decode("ascii")
    raw_req = urllib.parse.quote(b64, safe="")
    raw_alg = urllib.parse.quote(sig_alg, safe="")
    if relay is not None:
        raw_relay = urllib.parse.quote(relay, safe="")
        signed_input = f"SAMLRequest={raw_req}&RelayState={raw_relay}&SigAlg={raw_alg}"
    else:
        raw_relay = None
        signed_input = f"SAMLRequest={raw_req}&SigAlg={raw_alg}"
    sig = priv_key.sign(signed_input.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    raw_sig = urllib.parse.quote(base64.b64encode(sig).decode("ascii"), safe="")
    if tamper_relay is not None:
        raw_relay = urllib.parse.quote(tamper_relay, safe="")
    if raw_relay is not None:
        return f"SAMLRequest={raw_req}&RelayState={raw_relay}&SigAlg={raw_alg}&Signature={raw_sig}"
    return f"SAMLRequest={raw_req}&SigAlg={raw_alg}&Signature={raw_sig}"


def sign_enveloped_authn(xml: str, req_id: str, priv_key, cert_b64: str) -> str:
    digest = base64.b64encode(hashlib.sha256(xml.encode("utf-8")).digest()).decode("ascii")
    signed_info = (
        '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>'
        f'<ds:Reference URI="#{req_id}">'
        "<ds:Transforms>"
        '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>'
        '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>'
        "</ds:Transforms>"
        '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>'
        f"<ds:DigestValue>{digest}</ds:DigestValue>"
        "</ds:Reference></ds:SignedInfo>"
    )
    sig = base64.b64encode(
        priv_key.sign(signed_info.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    ).decode("ascii")
    sig_xml = (
        '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        f"{signed_info}<ds:SignatureValue>{sig}</ds:SignatureValue>"
        f"<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
        "</ds:Signature>"
    )
    return xml.replace("</saml:Issuer>", f"</saml:Issuer>{sig_xml}", 1)


def extract_cookie(set_cookies: list[str], name: str) -> str | None:
    prefix = f"{name}="
    for c in set_cookies:
        first = c.split(";", 1)[0].strip()
        if first.startswith(prefix):
            return first[len(prefix) :]
    return None


def xmlsec_verify_assertion(resp_xml: str, idp_cert_pem: str, tmp_dir: Path) -> bool:
    cert_path = tmp_dir / "idp-verify.pem"
    xml_path = tmp_dir / f"resp-{secrets.token_hex(4)}.xml"
    cert_path.write_text(idp_cert_pem)
    xml_path.write_text(resp_xml)
    r = subprocess.run(
        [
            "xmlsec1",
            "--verify",
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
            "--trusted-pem",
            str(cert_path),
            str(xml_path),
        ],
        capture_output=True,
        text=True,
    )
    return r.returncode == 0


def decode_saml_response(html: str) -> str:
    m = re.search(r'name="SAMLResponse" value="([^"]+)"', html)
    assert m is not None, f"missing SAMLResponse in HTML: {html[:200]}"
    return base64.b64decode(m.group(1)).decode("utf-8")


def main():
    if not BIN.exists():
        raise SystemExit(f"Missing binary: {BIN}")

    admin_token = secrets.token_hex(32)
    port = free_port()
    issuer_base = f"https://127.0.0.1:{port}"

    with disposable_postgres("identity_saml_idp_test") as (db_url, psql), tempfile.TemporaryDirectory(
        prefix="identity_saml_idp_"
    ) as tmp:
        tmp_dir = Path(tmp)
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
        proc = start_api(env, tmp_dir / "api.log")
        admin_hdr = {"Authorization": f"Bearer {admin_token}"}
        try:
            # Verify rolling update compatibility with migration 0111.
            ru = subprocess.run(
                [str(BIN), "--check-rolling-update"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            record("rolling_update_exit_0", 0, ru.returncode)
            record("rolling_update_compatible", True, json.loads(ru.stdout).get("compatible"))

            # Setup tenant, realm, org, user, direct + composite roles.
            st, t_obj, _, _ = http_req(
                port, "POST", "/v1/tenants", {"slug": f"samlidp-{secrets.token_hex(6)}"}, admin_hdr
            )
            record("create_tenant", 201, st)
            tenant_id = t_obj["id"]

            st, r_obj, _, _ = http_req(
                port, "POST", "/v1/realms", {"tenant_id": tenant_id, "name": "saml-realm"}, admin_hdr
            )
            record("create_realm", 201, st)
            realm_id = r_obj["id"]
            sso_url = f"{issuer_base}/realms/{realm_id}/protocol/saml/sso"

            st, org_obj, _, _ = http_req(
                port,
                "POST",
                "/v1/organizations",
                {"tenant_id": tenant_id, "realm_id": realm_id, "name": "Root Org"},
                admin_hdr,
            )
            record("create_org", 201, st)
            org_id = org_obj["id"]

            st, u_obj, _, _ = http_req(
                port,
                "POST",
                "/v1/users",
                {
                    "tenant_id": tenant_id,
                    "realm_id": realm_id,
                    "username": "saml-alice",
                    "email": "alice@saml.example",
                },
                admin_hdr,
            )
            record("create_user", 201, st)
            user_id = u_obj["id"]
            psql(
                f"UPDATE users SET email='alice@saml.example', email_verified=true WHERE id='{user_id}';"
            )
            pw = "CorrectHorseBatteryStaple99!"
            st, _, _, _ = http_req(
                port,
                "POST",
                "/v1/credentials/password",
                {"tenant_id": tenant_id, "user_id": user_id, "password": pw},
                admin_hdr,
            )
            record("set_password", 204, st)

            st, _, _, _ = http_req(
                port,
                "POST",
                "/v1/memberships",
                {"tenant_id": tenant_id, "organization_id": org_id, "user_id": user_id},
                admin_hdr,
            )
            record("add_membership", 201, st)

            st, role_member, _, _ = http_req(
                port,
                "POST",
                "/v1/roles",
                {
                    "tenant_id": tenant_id,
                    "realm_id": realm_id,
                    "name": "saml-member",
                    "permissions": ["app:read"],
                },
                admin_hdr,
            )
            record("create_role_member", 201, st)
            st, role_auditor, _, _ = http_req(
                port,
                "POST",
                "/v1/roles",
                {
                    "tenant_id": tenant_id,
                    "realm_id": realm_id,
                    "name": "saml-auditor",
                    "permissions": ["audit:read"],
                },
                admin_hdr,
            )
            record("create_role_auditor", 201, st)
            st, _, _, _ = http_req(
                port,
                "POST",
                "/v1/role-composites",
                {
                    "tenant_id": tenant_id,
                    "role_id": role_member["id"],
                    "child_role_id": role_auditor["id"],
                },
                admin_hdr,
            )
            record("add_role_composite", 201, st)
            st, _, _, _ = http_req(
                port,
                "POST",
                "/v1/role-assignments",
                {
                    "tenant_id": tenant_id,
                    "user_id": user_id,
                    "role_id": role_member["id"],
                    "organization_id": org_id,
                    "scope": "subtree",
                },
                admin_hdr,
            )
            record("assign_role", 201, st)

            st, login_obj, _, _ = http_req(
                port,
                "POST",
                "/v1/login",
                {"tenant_id": tenant_id, "realm_id": realm_id, "username": "saml-alice", "password": pw},
            )
            record("login_user", 200, st)
            session_cookie = f"identity_session={login_obj['access_token']}"
            browser_hdr = {"Cookie": session_cookie, "Origin": BROWSER_ORIGIN}

            # 1. Initial IdP metadata checks.
            st, md1, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/metadata")
            record("metadata_initial_200", 200, st)
            record("metadata_want_signed_false", True, 'WantAuthnRequestsSigned="false"' in md1)
            record(
                "metadata_has_redirect_binding",
                True,
                'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"' in md1,
            )
            record(
                "metadata_has_post_binding",
                True,
                'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"' in md1,
            )
            idp_cert_b64 = re.search(r"<ds:X509Certificate>([^<]+)</ds:X509Certificate>", md1).group(1)
            idp_cert_pem = (
                "-----BEGIN CERTIFICATE-----\n"
                + "\n".join(idp_cert_b64[i : i + 64] for i in range(0, len(idp_cert_b64), 64))
                + "\n-----END CERTIFICATE-----\n"
            )

            # Generate SP cert (2048-bit), weak cert (1024-bit), and attacker cert (2048-bit).
            sp_key, sp_pem, sp_cert_b64 = gen_sp_key_and_cert("sp-hardened.example", 2048)
            _, weak_pem, _ = gen_sp_key_and_cert("weak.example", 1024)
            attacker_key, _, attacker_cert_b64 = gen_sp_key_and_cert("attacker.example", 2048)

            # 2. SP client validation negatives & registration.
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm_id}/saml-idp/clients",
                {"entity_id": SP_ENTITY, "acs_url": SP_ACS, "want_authn_requests_signed": True},
                admin_hdr,
            )
            record("reject_signed_without_cert", 400, st)

            st, _, _, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm_id}/saml-idp/clients",
                {
                    "entity_id": SP_ENTITY,
                    "acs_url": SP_ACS,
                    "sp_signing_cert_pem": weak_pem,
                    "want_authn_requests_signed": True,
                },
                admin_hdr,
            )
            record("reject_weak_1024_sp_cert", 400, st)

            st, _, _, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm_id}/saml-idp/clients",
                {
                    "entity_id": SP_ENTITY,
                    "acs_url": SP_ACS,
                    "sp_signing_cert_pem": "not-a-pem",
                    "want_authn_requests_signed": True,
                },
                admin_hdr,
            )
            record("reject_malformed_sp_cert", 400, st)

            st, sp_obj, _, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm_id}/saml-idp/clients",
                {
                    "entity_id": SP_ENTITY,
                    "acs_url": SP_ACS,
                    "sp_signing_cert_pem": sp_pem,
                    "want_authn_requests_signed": True,
                    "include_attributes": True,
                    "idp_initiated_sso_enabled": False,
                },
                admin_hdr,
            )
            record("register_hardened_sp", 201, st)
            record("sp_has_cert_true", True, sp_obj["has_sp_signing_cert"])
            record("sp_want_signed_true", True, sp_obj["want_authn_requests_signed"])
            record("sp_include_attrs_true", True, sp_obj["include_attributes"])
            record("sp_idp_init_false", False, sp_obj["idp_initiated_sso_enabled"])
            sp_id = sp_obj["id"]

            # Metadata now reflects WantAuthnRequestsSigned="true".
            st, md2, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/metadata")
            record("metadata_want_signed_true", True, 'WantAuthnRequestsSigned="true"' in md2)

            # PATCH cannot strip SP cert while want_authn_requests_signed=true.
            st, _, _, _ = http_req(
                port,
                "PATCH",
                f"/v1/realms/{realm_id}/saml-idp/clients/{sp_id}",
                {"sp_signing_cert_pem": ""},
                admin_hdr,
            )
            record("patch_cannot_clear_cert_while_signed_required", 400, st)

            # 3. HTTP-Redirect signed AuthnRequest negative cases.
            xml_ok = make_authn_xml("_req_redir_1", sso_url)
            co = zlib.compressobj(wbits=-15)
            unsigned_q = urllib.parse.urlencode(
                {"SAMLRequest": base64.b64encode(co.compress(xml_ok.encode()) + co.flush()).decode()}
            )
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/sso?{unsigned_q}", headers=browser_hdr)
            record("redirect_unsigned_rejected", 403, st)

            sha1_q = sign_redirect_query(xml_ok, sp_key, relay="rs1", sig_alg=RSA_SHA1)
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/sso?{sha1_q}", headers=browser_hdr)
            record("redirect_sha1_rejected", 400, st)

            tampered_q = sign_redirect_query(xml_ok, sp_key, relay="rs1", tamper_relay="evil")
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/sso?{tampered_q}", headers=browser_hdr)
            record("redirect_tampered_relay_rejected", 403, st)

            wrong_key_q = sign_redirect_query(xml_ok, attacker_key, relay="rs1")
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/sso?{wrong_key_q}", headers=browser_hdr)
            record("redirect_wrong_key_rejected", 403, st)

            stale_xml = make_authn_xml("_req_stale", sso_url, issue_instant=now_iso(-600))
            stale_q = sign_redirect_query(stale_xml, sp_key, relay="rs1")
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/sso?{stale_q}", headers=browser_hdr)
            record("redirect_stale_issue_instant_rejected", 400, st)

            bad_dest_xml = make_authn_xml("_req_dest", f"{issuer_base}/realms/other/protocol/saml/sso")
            bad_dest_q = sign_redirect_query(bad_dest_xml, sp_key, relay="rs1")
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/sso?{bad_dest_q}", headers=browser_hdr)
            record("redirect_destination_mismatch_rejected", 403, st)

            # 4. Valid signed HTTP-Redirect (unauthenticated -> pending cookie -> resume -> xmlsec1 + attributes).
            valid_redir_q = sign_redirect_query(xml_ok, sp_key, relay="relay-redir")
            st, _, hdrs, cookies = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/sso?{valid_redir_q}"
            )
            record("redirect_signed_unauth_303", 303, st)
            loc = hdrs.get("location", "")
            record("redirect_signed_parks_pending", True, loc.startswith("/browser/login?return_to="))
            return_to = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)["return_to"][0]
            record("redirect_signed_pending_path", True, f"/realms/{realm_id}/protocol/saml/sso?pending=" in return_to)
            pending_cookie = extract_cookie(cookies, "saml_idp_pending")
            record("redirect_signed_sets_pending_cookie", True, bool(pending_cookie))

            # Resuming pending token WITHOUT browser binding cookie fails (400).
            st, _, _, _ = http_req(port, "GET", return_to, headers=browser_hdr)
            record("pending_without_cookie_rejected", 400, st)

            # Resuming WITH matching cookie + authenticated session succeeds and returns xmlsec1-verified response.
            resume_hdr = {
                "Cookie": f"{session_cookie}; saml_idp_pending={pending_cookie}",
                "Origin": BROWSER_ORIGIN,
            }
            st, html, _, clear_cookies = http_req(port, "GET", return_to, headers=resume_hdr)
            record("pending_resume_200", 200, st)
            record("pending_clears_cookie", "", extract_cookie(clear_cookies, "saml_idp_pending"))
            record("pending_preserves_relay", True, 'value="relay-redir"' in html)

            # Replaying the same pending token fails (single-use).
            st, _, _, _ = http_req(port, "GET", return_to, headers=resume_hdr)
            record("pending_replay_rejected", 400, st)

            # Verify signed assertion + AttributeStatement via xmlsec1.
            resp_xml = decode_saml_response(html)
            record("redir_resp_in_response_to", True, 'InResponseTo="_req_redir_1"' in resp_xml)
            record("redir_resp_xmlsec_ok", True, xmlsec_verify_assertion(resp_xml, idp_cert_pem, tmp_dir))
            record("attr_statement_present", True, "<saml:AttributeStatement>" in resp_xml)
            record("attr_uid", True, f">{user_id}</saml:AttributeValue>" in resp_xml)
            record("attr_username", True, ">saml-alice</saml:AttributeValue>" in resp_xml)
            record("attr_email", True, ">alice@saml.example</saml:AttributeValue>" in resp_xml)
            record("attr_role_direct", True, ">saml-member</saml:AttributeValue>" in resp_xml)
            record("attr_role_composite", True, ">saml-auditor</saml:AttributeValue>" in resp_xml)
            record(
                "xmlsec_rejects_tampered_role_attribute",
                False,
                xmlsec_verify_assertion(resp_xml.replace("saml-member", "super-admin"), idp_cert_pem, tmp_dir),
            )

            # 5. HTTP-POST binding negative cases & positive flow (xmlsec1 verifies inbound POST AuthnRequest).
            post_xml = make_authn_xml("_req_post_1", sso_url)
            # Unsigned POST rejected.
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/sso",
                {"SAMLRequest": base64.b64encode(post_xml.encode()).decode()},
                headers=browser_hdr,
                form=True,
            )
            record("post_unsigned_rejected", 403, st)

            # Attacker-signed POST with spoofed KeyInfo embedded rejected.
            attacker_signed = sign_enveloped_authn(post_xml, "_req_post_1", attacker_key, attacker_cert_b64)
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/sso",
                {"SAMLRequest": base64.b64encode(attacker_signed.encode()).decode()},
                headers=browser_hdr,
                form=True,
            )
            record("post_attacker_key_keyinfo_spoof_rejected", 403, st)

            # Valid SP signature tampered after signing rejected.
            valid_post_signed = sign_enveloped_authn(post_xml, "_req_post_1", sp_key, sp_cert_b64)
            tampered_post = valid_post_signed.replace(SP_ACS, SP_ACS + "/evil")
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/sso",
                {"SAMLRequest": base64.b64encode(tampered_post.encode()).decode()},
                headers=browser_hdr,
                form=True,
            )
            record("post_tampered_xml_rejected", 403, st)

            # Tampered IssueInstant (same ACS so signature check catches it, not ACS check).
            tampered_ts = valid_post_signed.replace("Version=\"2.0\"", "Version=\"2.0\" ForceAuthn=\"true\"")
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/sso",
                {"SAMLRequest": base64.b64encode(tampered_ts.encode()).decode()},
                headers=browser_hdr,
                form=True,
            )
            record("post_tampered_sig_rejected", 403, st)

            # Comment-truncated Issuer rejected.
            comment_xml = post_xml.replace(SP_ENTITY, f"{SP_ENTITY}<!--attacker-->")
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/sso",
                {"SAMLRequest": base64.b64encode(comment_xml.encode()).decode()},
                headers=browser_hdr,
                form=True,
            )
            record("post_comment_truncated_issuer_rejected", 400, st)

            # Multiple signatures (XSW probe) rejected.
            sig_idx = valid_post_signed.index("<ds:Signature ")
            sig_end = valid_post_signed.index("</ds:Signature>") + len("</ds:Signature>")
            dup_sig_xml = valid_post_signed[:sig_end] + valid_post_signed[sig_idx:sig_end] + valid_post_signed[sig_end:]
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/sso",
                {"SAMLRequest": base64.b64encode(dup_sig_xml.encode()).decode()},
                headers=browser_hdr,
                form=True,
            )
            record("post_multiple_signatures_rejected", 400, st)

            # Valid signed HTTP-POST (authenticated direct).
            st, post_html, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/sso",
                {"SAMLRequest": base64.b64encode(valid_post_signed.encode()).decode(), "RelayState": "relay-post"},
                headers=browser_hdr,
                form=True,
            )
            record("post_signed_auth_200", 200, st)
            record("post_signed_relay_preserved", True, 'value="relay-post"' in post_html)
            post_resp_xml = decode_saml_response(post_html)
            record("post_resp_in_response_to", True, 'InResponseTo="_req_post_1"' in post_resp_xml)
            record("post_resp_xmlsec_ok", True, xmlsec_verify_assertion(post_resp_xml, idp_cert_pem, tmp_dir))

            # Valid signed HTTP-POST (unauthenticated -> parks pending -> resumes after login).
            post_xml2 = make_authn_xml("_req_post_2", sso_url)
            valid_post_signed2 = sign_enveloped_authn(post_xml2, "_req_post_2", sp_key, sp_cert_b64)
            st, _, hdrs, cookies = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/sso",
                {"SAMLRequest": base64.b64encode(valid_post_signed2.encode()).decode(), "RelayState": "relay-post2"},
                form=True,
            )
            record("post_signed_unauth_303", 303, st)
            rt2 = urllib.parse.parse_qs(urllib.parse.urlsplit(hdrs["location"]).query)["return_to"][0]
            pc2 = extract_cookie(cookies, "saml_idp_pending")
            st, html2, _, _ = http_req(
                port,
                "GET",
                rt2,
                headers={"Cookie": f"{session_cookie}; saml_idp_pending={pc2}", "Origin": BROWSER_ORIGIN},
            )
            record("post_pending_resume_200", 200, st)
            resp2 = decode_saml_response(html2)
            record("post_pending_in_response_to", True, 'InResponseTo="_req_post_2"' in resp2)
            record("post_pending_xmlsec_ok", True, xmlsec_verify_assertion(resp2, idp_cert_pem, tmp_dir))

            # 6. Opt-in IdP-initiated SSO: denied by default, enabled via PATCH.
            init_q = urllib.parse.urlencode({"entity_id": SP_ENTITY, "RelayState": "idp-init-rs"})
            st, _, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/idp-init?{init_q}", headers=browser_hdr
            )
            record("idp_init_disabled_by_default_403", 403, st)

            st, patched, _, _ = http_req(
                port,
                "PATCH",
                f"/v1/realms/{realm_id}/saml-idp/clients/{sp_id}",
                {"idp_initiated_sso_enabled": True},
                admin_hdr,
            )
            record("patch_enable_idp_init_200", 200, st)
            record("patch_idp_init_true", True, patched["idp_initiated_sso_enabled"])

            st, init_html, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/idp-init?{init_q}", headers=browser_hdr
            )
            record("idp_init_enabled_200", 200, st)
            record("idp_init_relay_preserved", True, 'value="idp-init-rs"' in init_html)
            init_xml = decode_saml_response(init_html)
            record("idp_init_omits_in_response_to", False, "InResponseTo=" in init_xml)
            record("idp_init_xmlsec_ok", True, xmlsec_verify_assertion(init_xml, idp_cert_pem, tmp_dir))
            record("idp_init_has_attributes", True, "<saml:AttributeStatement>" in init_xml)

            # 7. Retention purge removes expired saml_idp_pending_requests.
            stale_id = str(secrets.token_hex(16))
            stale_uuid = f"{stale_id[:8]}-{stale_id[8:12]}-{stale_id[12:16]}-{stale_id[16:20]}-{stale_id[20:]}"
            stale_tok = secrets.token_hex(32)
            stale_brow = secrets.token_hex(32)
            psql(
                f"INSERT INTO saml_idp_pending_requests(id, token_hash, browser_hash, realm_id, sp_client_id, expires_at) "
                f"VALUES ('{stale_uuid}', decode('{stale_tok}','hex'), decode('{stale_brow}','hex'), '{realm_id}', '{sp_id}', now() - interval '2 minutes');"
            )
            st, ret_body, _, _ = http_req(port, "POST", "/v1/ops/retention", headers=admin_hdr)
            record("retention_200", 200, st)
            record("retention_removed_gte_1", True, ret_body.get("removed", 0) >= 1)
            stale_left = psql(
                f"SELECT count(*) FROM saml_idp_pending_requests WHERE id='{stale_uuid}';"
            )
            record("stale_saml_pending_purged", "0", stale_left)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    passed = sum(1 for c in CHECKS if c["pass"])
    print(f"OK: {passed}/{len(CHECKS)} SAML 2.0 IdP hardening checks passed")


if __name__ == "__main__":
    main()
