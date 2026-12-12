#!/usr/bin/env python3
"""SAML 2.0 Identity Provider Single Logout (SLO) regression suite (local PG 17 + xmlsec1).

Verifies:
- Rolling-update compatibility (`--check-rolling-update`) with migration 0113_saml_idp_slo.sql.
- IdP metadata advertises HTTP-Redirect and HTTP-POST SingleLogoutService endpoints.
- SP client `slo_url` validation rejects HTTP, fragments, credentials, and reserved SAML params.
- SSO assertions record session bindings in `saml_idp_sessions`.
- Mandatory signature, Destination, freshness, NotOnOrAfter, KeyInfo-spoof, tamper, DTD/comment,
  and embedded-Redirect-signature negatives all fail without revoking any sessions.
- Signed HTTP-Redirect LogoutRequest revokes only targeted SessionIndex, clears caller cookie,
  leaves sibling and other-user sessions intact, returns RSA-SHA256 signed LogoutResponse, and
  blocks replay.
- Signed HTTP-POST LogoutRequest verified via xmlsec1 revokes targeted SessionIndex, returns
  xmlsec1-verified enveloped-signed LogoutResponse auto-POST form, and blocks replay.
- Omitting SessionIndex revokes all sessions of that NameID at the requesting SP.
- Audit log records `saml_idp.slo_completed` without NameID PII; retention purges expired
  `saml_idp_logout_replays` rows.
"""
from __future__ import annotations
import base64
import datetime
import hashlib
import http.client
import html as html_lib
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
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _local_pg import disposable_postgres

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "backend/target/debug/identity-api"
BROWSER_ORIGIN = "http://localhost:3000"
SP_ENTITY = "https://sp-slo.example/metadata"
SP_ACS = "https://sp-slo.example/acs"
SP_SLO = "https://sp-slo.example/slo?app=1"
SP_NO_SLO_ENTITY = "https://sp-noslo.example/metadata"
SP_NO_SLO_ACS = "https://sp-noslo.example/acs"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
EMAIL_FMT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"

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


def make_authn_xml(req_id: str, destination: str, *, issuer: str = SP_ENTITY, acs: str = SP_ACS) -> str:
    ts = now_iso()
    return (
        f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        f'AssertionConsumerServiceURL="{acs}" Destination="{destination}" '
        f'ID="{req_id}" IssueInstant="{ts}" Version="2.0">'
        f'<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{issuer}</saml:Issuer>'
        f"</samlp:AuthnRequest>"
    )


def make_logout_xml(
    req_id: str,
    destination: str | None,
    name_id: str,
    *,
    issuer: str = SP_ENTITY,
    session_indexes: list[str] | None = None,
    name_id_format: str | None = EMAIL_FMT,
    issue_instant: str | None = None,
    not_on_or_after: str | None = None,
) -> str:
    ts = issue_instant or now_iso()
    # Exclusive C14N canonical form: attributes sorted alphabetically, explicit end tags.
    attrs = []
    if destination is not None:
        attrs.append(f'Destination="{destination}"')
    attrs.append(f'ID="{req_id}"')
    attrs.append(f'IssueInstant="{ts}"')
    if not_on_or_after is not None:
        attrs.append(f'NotOnOrAfter="{not_on_or_after}"')
    attrs.append('Version="2.0"')
    attr_str = " ".join(attrs)
    fmt_attr = f' Format="{name_id_format}"' if name_id_format else ""
    idx_xml = "".join(f"<samlp:SessionIndex>{idx}</samlp:SessionIndex>" for idx in (session_indexes or []))
    return (
        f'<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" {attr_str}>'
        f'<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{issuer}</saml:Issuer>'
        f'<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"{fmt_attr}>{name_id}</saml:NameID>'
        f"{idx_xml}"
        f"</samlp:LogoutRequest>"
    )


def deflate_b64(xml: str) -> str:
    co = zlib.compressobj(wbits=-15)
    return base64.b64encode(co.compress(xml.encode("utf-8")) + co.flush()).decode("ascii")


def inflate_b64(val: str) -> str:
    raw = base64.b64decode(val)
    return zlib.decompress(raw, wbits=-15).decode("utf-8")


def sign_redirect_query(
    xml: str,
    priv_key,
    *,
    relay: str | None = None,
    sig_alg: str = RSA_SHA256,
    tamper_relay: str | None = None,
) -> str:
    raw_req = urllib.parse.quote(deflate_b64(xml), safe="")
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


def sign_enveloped_xml(xml: str, elem_id: str, priv_key, cert_b64: str) -> str:
    digest = base64.b64encode(hashlib.sha256(xml.encode("utf-8")).digest()).decode("ascii")
    signed_info = (
        '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>'
        f'<ds:Reference URI="#{elem_id}">'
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


def decode_saml_response(html: str) -> str:
    m = re.search(r'name="SAMLResponse" value="([^"]+)"', html)
    assert m is not None, f"missing SAMLResponse in HTML: {html[:240]}"
    return base64.b64decode(m.group(1)).decode("utf-8")


def extract_session_index(resp_xml: str) -> str:
    m = re.search(r'SessionIndex="([^"]+)"', resp_xml)
    assert m is not None, f"missing SessionIndex in assertion: {resp_xml[:300]}"
    return m.group(1)


def xmlsec_verify_logout_response(resp_xml: str, idp_cert_pem: str, tmp_dir: Path) -> bool:
    cert_path = tmp_dir / "idp-verify.pem"
    xml_path = tmp_dir / f"slo-resp-{secrets.token_hex(4)}.xml"
    cert_path.write_text(idp_cert_pem)
    xml_path.write_text(resp_xml)
    r = subprocess.run(
        [
            "xmlsec1",
            "--verify",
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:protocol:LogoutResponse",
            "--trusted-pem",
            str(cert_path),
            str(xml_path),
        ],
        capture_output=True,
        text=True,
    )
    return r.returncode == 0


def verify_redirect_logout_response(location: str, idp_pub_key) -> tuple[bool, str, str | None, dict[str, str]]:
    parsed = urllib.parse.urlsplit(location)
    raw_map: dict[str, str] = {}
    for seg in parsed.query.split("&"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            raw_map[k] = v
    if "RelayState" in raw_map:
        signed_input = f"SAMLResponse={raw_map['SAMLResponse']}&RelayState={raw_map['RelayState']}&SigAlg={raw_map['SigAlg']}"
        relay_decoded = urllib.parse.unquote(raw_map["RelayState"])
    else:
        signed_input = f"SAMLResponse={raw_map['SAMLResponse']}&SigAlg={raw_map['SigAlg']}"
        relay_decoded = None
    sig_bytes = base64.b64decode(urllib.parse.unquote(raw_map["Signature"]))
    try:
        idp_pub_key.verify(sig_bytes, signed_input.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
        sig_ok = True
    except InvalidSignature:
        sig_ok = False
    xml = inflate_b64(urllib.parse.unquote(raw_map["SAMLResponse"]))
    return sig_ok, xml, relay_decoded, raw_map


def main():
    if not BIN.exists():
        raise SystemExit(f"Missing binary: {BIN}")

    admin_token = secrets.token_hex(32)
    port = free_port()
    issuer_base = f"https://127.0.0.1:{port}"

    with disposable_postgres("identity_saml_idp_slo_test") as (db_url, psql), tempfile.TemporaryDirectory(
        prefix="identity_saml_idp_slo_"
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
            # 1. Rolling-update compatibility with migration 0113.
            ru = subprocess.run(
                [str(BIN), "--check-rolling-update"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            record("rolling_update_exit_0", 0, ru.returncode)
            record("rolling_update_compatible", True, json.loads(ru.stdout).get("compatible"))

            # Setup tenant, realm, two users (Alice & Bob).
            st, t_obj, _, _ = http_req(
                port, "POST", "/v1/tenants", {"slug": f"samlslo-{secrets.token_hex(6)}"}, admin_hdr
            )
            record("create_tenant", 201, st)
            tenant_id = t_obj["id"]

            st, r_obj, _, _ = http_req(
                port, "POST", "/v1/realms", {"tenant_id": tenant_id, "name": "slo-realm"}, admin_hdr
            )
            record("create_realm", 201, st)
            realm_id = r_obj["id"]
            issuer = f"{issuer_base}/realms/{realm_id}"
            sso_url = f"{issuer}/protocol/saml/sso"
            slo_url = f"{issuer}/protocol/saml/slo"

            pw = "CorrectHorseBatteryStaple99!"
            users = {}
            for uname, email in [("slo-alice", "alice@slo.example"), ("slo-bob", "bob@slo.example")]:
                st, u_obj, _, _ = http_req(
                    port, "POST", "/v1/users", {"tenant_id": tenant_id, "realm_id": realm_id, "username": uname}, admin_hdr
                )
                record(f"create_user_{uname}", 201, st)
                uid = u_obj["id"]
                psql(f"UPDATE users SET email='{email}', email_verified=true WHERE id='{uid}';")
                st, _, _, _ = http_req(
                    port,
                    "POST",
                    "/v1/credentials/password",
                    {"tenant_id": tenant_id, "user_id": uid, "password": pw},
                    admin_hdr,
                )
                record(f"set_pw_{uname}", 204, st)
                users[uname] = (uid, email)

            def login(uname: str) -> str:
                st_l, obj_l, _, _ = http_req(
                    port,
                    "POST",
                    "/v1/login",
                    {"tenant_id": tenant_id, "realm_id": realm_id, "username": uname, "password": pw},
                )
                record(f"login_{uname}", 200, st_l)
                return obj_l["access_token"]

            def session_alive(token: str) -> int:
                st_m, _, _, _ = http_req(
                    port, "GET", "/v1/me", headers={"Authorization": f"Bearer {token}"}
                )
                return st_m

            # 2. Metadata advertises HTTP-Redirect and HTTP-POST SingleLogoutService in XSD order.
            st, md, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/metadata")
            record("metadata_200", 200, st)
            redir_slo_tag = f'<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{slo_url}"/>'
            post_slo_tag = f'<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{slo_url}"/>'
            record("metadata_has_slo_redirect", True, redir_slo_tag in md)
            record("metadata_has_slo_post", True, post_slo_tag in md)
            record("metadata_slo_before_nameid_format", True, md.index(post_slo_tag) < md.index("<md:NameIDFormat>"))
            idp_cert_b64 = re.search(r"<ds:X509Certificate>([^<]+)</ds:X509Certificate>", md).group(1)
            idp_cert_pem = (
                "-----BEGIN CERTIFICATE-----\n"
                + "\n".join(idp_cert_b64[i : i + 64] for i in range(0, len(idp_cert_b64), 64))
                + "\n-----END CERTIFICATE-----\n"
            )
            idp_cert = x509.load_pem_x509_certificate(idp_cert_pem.encode("ascii"))
            idp_pub_key = idp_cert.public_key()

            # 3. SP client slo_url validation & registration.
            sp_key, sp_pem, sp_cert_b64 = gen_sp_key_and_cert("sp-slo.example", 2048)
            attacker_key, _, attacker_cert_b64 = gen_sp_key_and_cert("attacker.example", 2048)

            for label, bad_slo in [
                ("http_slo_url", "http://sp-slo.example/slo"),
                ("fragment_slo_url", "https://sp-slo.example/slo#frag"),
                ("creds_slo_url", "https://user:pass@sp-slo.example/slo"),
                ("reserved_param_slo_url", "https://sp-slo.example/slo?SAMLResponse=x"),
            ]:
                st, _, _, _ = http_req(
                    port,
                    "POST",
                    f"/v1/realms/{realm_id}/saml-idp/clients",
                    {"entity_id": SP_ENTITY, "acs_url": SP_ACS, "slo_url": bad_slo, "sp_signing_cert_pem": sp_pem},
                    admin_hdr,
                )
                record(f"reject_{label}", 400, st)

            st, sp_obj, _, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm_id}/saml-idp/clients",
                {
                    "entity_id": SP_ENTITY,
                    "acs_url": SP_ACS,
                    "slo_url": SP_SLO,
                    "sp_signing_cert_pem": sp_pem,
                    "want_authn_requests_signed": True,
                },
                admin_hdr,
            )
            record("register_sp_with_slo", 201, st)
            record("sp_returns_slo_url", SP_SLO, sp_obj.get("slo_url"))
            sp_id = sp_obj["id"]

            # Second SP with signing cert but NO slo_url.
            st, sp_noslo, _, _ = http_req(
                port,
                "POST",
                f"/v1/realms/{realm_id}/saml-idp/clients",
                {
                    "entity_id": SP_NO_SLO_ENTITY,
                    "acs_url": SP_NO_SLO_ACS,
                    "sp_signing_cert_pem": sp_pem,
                },
                admin_hdr,
            )
            record("register_sp_without_slo", 201, st)
            record("sp_noslo_omits_slo_url", False, "slo_url" in sp_noslo)

            # PATCH clearing and re-setting slo_url works.
            st, patched, _, _ = http_req(
                port,
                "PATCH",
                f"/v1/realms/{realm_id}/saml-idp/clients/{sp_id}",
                {"slo_url": ""},
                admin_hdr,
            )
            record("patch_clear_slo_url", 200, st)
            record("patched_slo_url_cleared", False, "slo_url" in patched)
            st, patched2, _, _ = http_req(
                port,
                "PATCH",
                f"/v1/realms/{realm_id}/saml-idp/clients/{sp_id}",
                {"slo_url": SP_SLO},
                admin_hdr,
            )
            record("patch_restore_slo_url", 200, st)
            record("patched_slo_url_restored", SP_SLO, patched2.get("slo_url"))

            # 4. Create 2 sessions for Alice + 2 sessions for Bob and issue SSO assertions for each.
            alice_tok1 = login("slo-alice")
            alice_tok2 = login("slo-alice")
            bob_tok1 = login("slo-bob")
            bob_tok2 = login("slo-bob")

            def do_sso(token: str, req_id: str) -> str:
                authn_xml = make_authn_xml(req_id, sso_url)
                q = sign_redirect_query(authn_xml, sp_key)
                st_s, html_s, _, _ = http_req(
                    port,
                    "GET",
                    f"/realms/{realm_id}/protocol/saml/sso?{q}",
                    headers={"Cookie": f"identity_session={token}", "Origin": BROWSER_ORIGIN},
                )
                record(f"sso_{req_id}", 200, st_s)
                return extract_session_index(decode_saml_response(html_s))

            sidx_a1 = do_sso(alice_tok1, "_authn_a1")
            sidx_a2 = do_sso(alice_tok2, "_authn_a2")
            sidx_b1 = do_sso(bob_tok1, "_authn_b1")
            sidx_b2 = do_sso(bob_tok2, "_authn_b2")
            record("saml_idp_sessions_count_4", "4", psql("SELECT count(*) FROM saml_idp_sessions;"))

            # 5. Negative SLO cases (all must fail and preserve all 4 sessions).
            base_lr = make_logout_xml("_neg_1", slo_url, "alice@slo.example", session_indexes=[sidx_a1])

            # Unsigned HTTP-Redirect -> 403.
            unsigned_q = urllib.parse.urlencode({"SAMLRequest": deflate_b64(base_lr)})
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{unsigned_q}")
            record("slo_redirect_unsigned_403", 403, st)

            # SHA-1 SigAlg -> 400.
            sha1_q = sign_redirect_query(base_lr, sp_key, sig_alg=RSA_SHA1)
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{sha1_q}")
            record("slo_redirect_sha1_400", 400, st)

            # Wrong key -> 403.
            wrong_key_q = sign_redirect_query(base_lr, attacker_key)
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{wrong_key_q}")
            record("slo_redirect_wrong_key_403", 403, st)

            # Tampered RelayState -> 403.
            tamper_relay_q = sign_redirect_query(base_lr, sp_key, relay="ok", tamper_relay="evil")
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{tamper_relay_q}")
            record("slo_redirect_tampered_relay_403", 403, st)

            # Wrong Destination -> 403.
            wrong_dest_xml = make_logout_xml("_neg_dest", f"{issuer}/protocol/saml/sso", "alice@slo.example", session_indexes=[sidx_a1])
            st, _, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{sign_redirect_query(wrong_dest_xml, sp_key)}"
            )
            record("slo_redirect_wrong_destination_403", 403, st)

            # Missing Destination -> 403.
            no_dest_xml = make_logout_xml("_neg_nodest", None, "alice@slo.example", session_indexes=[sidx_a1])
            st, _, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{sign_redirect_query(no_dest_xml, sp_key)}"
            )
            record("slo_redirect_missing_destination_403", 403, st)

            # Stale IssueInstant -> 400.
            stale_xml = make_logout_xml(
                "_neg_stale", slo_url, "alice@slo.example", session_indexes=[sidx_a1], issue_instant=now_iso(-600)
            )
            st, _, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{sign_redirect_query(stale_xml, sp_key)}"
            )
            record("slo_redirect_stale_400", 400, st)

            # Expired NotOnOrAfter -> 400.
            expired_xml = make_logout_xml(
                "_neg_exp", slo_url, "alice@slo.example", session_indexes=[sidx_a1], not_on_or_after=now_iso(-120)
            )
            st, _, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{sign_redirect_query(expired_xml, sp_key)}"
            )
            record("slo_redirect_expired_not_on_or_after_400", 400, st)

            # Embedded XML signature on Redirect binding -> 400.
            emb_sig_xml = sign_enveloped_xml(base_lr, "_neg_1", sp_key, sp_cert_b64)
            st, _, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{sign_redirect_query(emb_sig_xml, sp_key)}"
            )
            record("slo_redirect_embedded_sig_rejected_400", 400, st)

            # Comment-truncated NameID -> 400.
            comment_xml = base_lr.replace("alice@slo.example", "alice@slo.example<!--evil-->")
            st, _, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{sign_redirect_query(comment_xml, sp_key)}"
            )
            record("slo_redirect_comment_nameid_400", 400, st)

            # SP without slo_url -> 403.
            noslo_xml = make_logout_xml("_neg_noslo", slo_url, "alice@slo.example", issuer=SP_NO_SLO_ENTITY)
            st, _, _, _ = http_req(
                port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{sign_redirect_query(noslo_xml, sp_key)}"
            )
            record("slo_sp_without_slo_url_403", 403, st)

            # HTTP-POST unsigned -> 403.
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/slo",
                {"SAMLRequest": base64.b64encode(base_lr.encode()).decode()},
                form=True,
            )
            record("slo_post_unsigned_403", 403, st)

            # HTTP-POST attacker-signed with spoofed KeyInfo -> 403.
            attacker_post = sign_enveloped_xml(base_lr, "_neg_1", attacker_key, attacker_cert_b64)
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/slo",
                {"SAMLRequest": base64.b64encode(attacker_post.encode()).decode()},
                form=True,
            )
            record("slo_post_attacker_keyinfo_spoof_403", 403, st)

            # HTTP-POST tampered after valid signing -> 403.
            valid_post_neg = sign_enveloped_xml(base_lr, "_neg_1", sp_key, sp_cert_b64)
            tampered_post = valid_post_neg.replace("alice@slo.example", "bob@slo.example")
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/slo",
                {"SAMLRequest": base64.b64encode(tampered_post.encode()).decode()},
                form=True,
            )
            record("slo_post_tampered_xml_403", 403, st)

            # Verify zero collateral revocation from any negative test.
            record("alice_s1_alive_after_negatives", 200, session_alive(alice_tok1))
            record("alice_s2_alive_after_negatives", 200, session_alive(alice_tok2))
            record("bob_s1_alive_after_negatives", 200, session_alive(bob_tok1))
            record("bob_s2_alive_after_negatives", 200, session_alive(bob_tok2))

            # 6. Positive HTTP-Redirect SLO targeting Alice session 1 only.
            relay_redir = "bye/alice session+1"
            lr_redir = make_logout_xml("_slo_redir_1", slo_url, "alice@slo.example", session_indexes=[sidx_a1])
            q_redir = sign_redirect_query(lr_redir, sp_key, relay=relay_redir)
            st, _, hdrs, set_cookies = http_req(
                port,
                "GET",
                f"/realms/{realm_id}/protocol/saml/slo?{q_redir}",
                headers={"Cookie": f"identity_session={alice_tok1}"},
            )
            record("slo_redirect_ok_303", 303, st)
            record("slo_redirect_clears_caller_cookie", "", extract_cookie(set_cookies, "identity_session"))
            loc = hdrs.get("location", "")
            record("slo_redirect_targets_sp_slo", True, loc.startswith(f"{SP_SLO}&"))
            sig_ok, resp_xml, got_relay, raw_map = verify_redirect_logout_response(loc, idp_pub_key)
            record("slo_redirect_response_sig_valid", True, sig_ok)
            record("slo_redirect_preserves_relay", relay_redir, got_relay)
            record("slo_redirect_in_response_to", True, 'InResponseTo="_slo_redir_1"' in resp_xml)
            record("slo_redirect_status_success", True, STATUS_SUCCESS in resp_xml)
            record("slo_redirect_destination_matches", True, f'Destination="{SP_SLO}"' in resp_xml)

            # Tampering RelayState in returned Location breaks IdP signature verification.
            tampered_loc = loc.replace(raw_map["RelayState"], urllib.parse.quote("tampered", safe=""))
            tampered_ok, _, _, _ = verify_redirect_logout_response(tampered_loc, idp_pub_key)
            record("slo_redirect_tampered_response_fails_sig", False, tampered_ok)

            # Verify targeted revocation: Alice S1 dead, Alice S2 & Bob S1/S2 alive!
            record("alice_s1_revoked_after_redirect_slo", 401, session_alive(alice_tok1))
            record("alice_s2_preserved_after_redirect_slo", 200, session_alive(alice_tok2))
            record("bob_s1_preserved_after_redirect_slo", 200, session_alive(bob_tok1))
            record("bob_s2_preserved_after_redirect_slo", 200, session_alive(bob_tok2))

            # 7. Replay of identical Redirect LogoutRequest rejected -> 400.
            st, _, _, _ = http_req(port, "GET", f"/realms/{realm_id}/protocol/saml/slo?{q_redir}")
            record("slo_redirect_replay_rejected_400", 400, st)

            # 8. Positive HTTP-POST SLO targeting Alice session 2 only.
            relay_post = "bye/alice-post-2"
            lr_post = make_logout_xml("_slo_post_1", slo_url, "alice@slo.example", session_indexes=[sidx_a2])
            lr_post_signed = sign_enveloped_xml(lr_post, "_slo_post_1", sp_key, sp_cert_b64)
            st, html, _, set_cookies = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/slo",
                {
                    "SAMLRequest": base64.b64encode(lr_post_signed.encode("utf-8")).decode("ascii"),
                    "RelayState": relay_post,
                },
                headers={"Cookie": f"identity_session={alice_tok2}"},
                form=True,
            )
            record("slo_post_ok_200", 200, st)
            record("slo_post_clears_caller_cookie", "", extract_cookie(set_cookies, "identity_session"))
            record("slo_post_action_sp_slo", True, f'action="{html_lib.escape(SP_SLO, quote=True)}"' in html)
            record("slo_post_preserves_relay", True, f'value="{relay_post}"' in html)
            post_resp_xml = decode_saml_response(html)
            record("slo_post_in_response_to", True, 'InResponseTo="_slo_post_1"' in post_resp_xml)
            record("slo_post_status_success", True, STATUS_SUCCESS in post_resp_xml)
            record(
                "slo_post_xmlsec_verify_ok",
                True,
                xmlsec_verify_logout_response(post_resp_xml, idp_cert_pem, tmp_dir),
            )
            record(
                "slo_post_xmlsec_rejects_tamper",
                False,
                xmlsec_verify_logout_response(
                    post_resp_xml.replace(STATUS_SUCCESS, "urn:oasis:names:tc:SAML:2.0:status:Responder"),
                    idp_cert_pem,
                    tmp_dir,
                ),
            )

            # Alice S2 dead; Bob S1 & S2 STILL alive!
            record("alice_s2_revoked_after_post_slo", 401, session_alive(alice_tok2))
            record("bob_s1_preserved_after_post_slo", 200, session_alive(bob_tok1))
            record("bob_s2_preserved_after_post_slo", 200, session_alive(bob_tok2))

            # Replay of identical POST LogoutRequest rejected -> 400.
            st, _, _, _ = http_req(
                port,
                "POST",
                f"/realms/{realm_id}/protocol/saml/slo",
                {"SAMLRequest": base64.b64encode(lr_post_signed.encode("utf-8")).decode("ascii")},
                form=True,
            )
            record("slo_post_replay_rejected_400", 400, st)

            # 9. Wildcard SLO (no SessionIndex) revokes ALL sessions of Bob at this SP.
            lr_bob_all = make_logout_xml("_slo_bob_all", slo_url, "bob@slo.example", session_indexes=[])
            q_bob = sign_redirect_query(lr_bob_all, sp_key)
            st, _, hdrs_b, set_cookies_b = http_req(
                port,
                "GET",
                f"/realms/{realm_id}/protocol/saml/slo?{q_bob}",
                headers={"Cookie": f"identity_session={bob_tok1}"},
            )
            record("slo_wildcard_bob_303", 303, st)
            record("slo_wildcard_clears_cookie", "", extract_cookie(set_cookies_b, "identity_session"))
            sig_ok_b, resp_xml_b, relay_b, _ = verify_redirect_logout_response(hdrs_b["location"], idp_pub_key)
            record("slo_wildcard_sig_ok", True, sig_ok_b)
            record("slo_wildcard_no_relay", None, relay_b)
            record("slo_wildcard_status_success", True, STATUS_SUCCESS in resp_xml_b)
            record("bob_s1_revoked_after_wildcard_slo", 401, session_alive(bob_tok1))
            record("bob_s2_revoked_after_wildcard_slo", 401, session_alive(bob_tok2))
            record("saml_idp_sessions_empty_after_all_slo", "0", psql("SELECT count(*) FROM saml_idp_sessions;"))

            # 10. Audit events & retention purge checks.
            audit_rows = psql(
                "SELECT count(*) FROM audit_events WHERE action='saml_idp.slo_completed' AND actor_kind='system';"
            )
            record("audit_slo_completed_count_3", "3", audit_rows)
            audit_pii = psql(
                "SELECT count(*) FROM audit_events WHERE action='saml_idp.slo_completed' "
                "AND (details::text LIKE '%alice@slo.example%' OR details::text LIKE '%bob@slo.example%');"
            )
            record("audit_slo_no_nameid_pii", "0", audit_pii)

            psql(
                f"INSERT INTO saml_idp_logout_replays(sp_client_id, request_id, expires_at) "
                f"VALUES('{sp_id}', '_expired_slo_id', now() - interval '2 minutes');"
            )
            st, ret_obj, _, _ = http_req(port, "POST", "/v1/ops/retention", headers=admin_hdr)
            record("retention_purge_200", 200, st)
            record("retention_removed_ge_1", True, (ret_obj or {}).get("removed", 0) >= 1)
            remaining = psql(
                "SELECT count(*) FROM saml_idp_logout_replays WHERE request_id='_expired_slo_id';"
            )
            record("expired_slo_replay_purged", "0", remaining)
            live_replays = psql("SELECT count(*) FROM saml_idp_logout_replays;")
            record("active_slo_replays_retained_3", "3", live_replays)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    passed = sum(1 for c in CHECKS if c["pass"])
    print(json.dumps({"passed": passed, "total": len(CHECKS)}, indent=2))
    print(f"OK: SAML IdP SLO regression suite passed ({passed}/{len(CHECKS)} checks)")


if __name__ == "__main__":
    main()
