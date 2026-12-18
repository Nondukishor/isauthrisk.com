#!/usr/bin/env python3
"""Run real API with an isolated database; verify SeaORM migration tracking/restart.
Development .env is read privately. No credentials or response tokens are logged.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request
from urllib.parse import urlsplit, urlunsplit
import uuid

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/'evidence/BASE-03'
PREFIX = ['docker','compose','exec','-T','postgres','psql','-X','-U','identity','-v','ON_ERROR_STOP=1']

def main():
    global OUT
    parser=argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=8080, help='loopback API port for the disposable test process')
    parser.add_argument('--smoke', action='store_true')
    parser.add_argument('--oauth', action='store_true')
    parser.add_argument('--oidc', action='store_true')
    parser.add_argument('--tokens', action='store_true')
    parser.add_argument('--mfa', action='store_true')
    parser.add_argument('--security', action='store_true')
    parser.add_argument('--authz', action='store_true')
    parser.add_argument('--fed', action='store_true')
    parser.add_argument('--ldap', action='store_true')
    parser.add_argument('--saml', action='store_true')
    parser.add_argument('--flows', action='store_true')
    parser.add_argument('--console', action='store_true')
    parser.add_argument('--kerberos', action='store_true')
    parser.add_argument('--clients', action='store_true')
    parser.add_argument('--session', action='store_true')
    parser.add_argument('--recovery-codes', action='store_true')
    parser.add_argument('--email-mfa', action='store_true')
    parser.add_argument('--scim', action='store_true')
    parser.add_argument('--ext', action='store_true')
    parser.add_argument('--forms', action='store_true')
    parser.add_argument('--keycloak-gaps', action='store_true')
    parser.add_argument('--pkjwt', action='store_true')
    parser.add_argument('--telemetry', action='store_true')
    parser.add_argument('--dynamic-scopes', action='store_true')
    parser.add_argument('--external-exchange', action='store_true')
    parser.add_argument('--account-console', action='store_true', help='Account Console v3 in a real browser through the Next.js dashboard')
    parser.add_argument('--login-v2', action='store_true', help='Login Theme v2 across all 10 page types in a real browser through Next.js')
    parser.add_argument('--quick-theme', action='store_true', help='Quick Theme WYSIWYG editor end-to-end in a real browser through Next.js')
    parser.add_argument('--federated-client-auth', action='store_true', help='Federated IdP JWT client authentication checks')
    parser.add_argument('--spiffe', action='store_true', help='SPIFFE JWT-SVID client authentication with disposable SPIRE server')
    parser.add_argument('--kubernetes', action='store_true', help='Kubernetes service-account JWT client authentication with disposable kind cluster')
    parser.add_argument('--transient-users', action='store_true', help='Transient brokered users (OIDC + SAML) session-only checks')
    parser.add_argument('--client-types', action='store_true', help='Named client types defaults and locked settings checks')
    parser.add_argument('--oid4vci', action='store_true', help='OpenID4VCI SD-JWT VC issuance and holder key-binding checks')
    parser.add_argument('--workflows', action='store_true', help='Configurable lifecycle workflows, scheduler, audit, and safe-failure checks')
    args=parser.parse_args()
    test_origin=f'http://localhost:{args.port}'
    if args.account_console or args.login_v2 or args.quick_theme:
        # The dashboard serves the browser pages and proxies the API, so it is the browser origin.
        import socket
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0));web_port=probe.getsockname()[1]
        test_origin=f'http://127.0.0.1:{web_port}'
    os.environ['IDENTITY_TEST_ORIGIN']=f'http://127.0.0.1:{args.port}'
    os.environ['BROWSER_ORIGIN']=test_origin
    if args.saml: OUT=ROOT/'evidence/SAML-01'
    if args.flows: OUT=ROOT/'evidence/FLOWS-01'
    if args.forms: OUT=ROOT/'evidence/SAAS-01/forms'
    if args.console: OUT=ROOT/'evidence/ADMIN-01'
    if args.ldap: OUT=ROOT/'evidence/LDAP-01'
    if args.kerberos: OUT=ROOT/'evidence/KERB-01'
    if args.clients: OUT=ROOT/'evidence/CLIENTS-01'
    if args.dynamic_scopes: OUT=ROOT/'evidence/KC-DYNAMIC-SCOPES'
    if args.external_exchange: OUT=ROOT/'evidence/KC-TOKEN-EXCHANGE-EXTERNAL-INTERNAL-V2'
    if args.scim: OUT=ROOT/'evidence/SCIM-01'
    if args.ext: OUT=ROOT/'evidence/EXT-01'
    if args.authz: OUT=ROOT/'evidence/AUTHZ-01'
    if args.fed: OUT=ROOT/'evidence/FED-OIDC'
    if args.mfa: OUT=ROOT/'evidence/MFA-01'
    if args.security: OUT=ROOT/'evidence/SEC-01'
    if args.smoke: OUT=ROOT/'evidence/BASE-04'
    if args.oauth: OUT=ROOT/'evidence/OAUTH-01'
    if args.oidc: OUT=ROOT/'evidence/OIDC-01'
    if args.tokens: OUT=ROOT/'evidence/TOKENS-01'
    if args.keycloak_gaps: OUT=ROOT/'evidence/KC-GAPS'
    if args.pkjwt: OUT=ROOT/'evidence/GAP-PKJWT'
    if args.telemetry: OUT=ROOT/'evidence/OBS-OTEL'
    if args.account_console: OUT=ROOT/'evidence/KC-ACCOUNT-V3'
    if args.login_v2: OUT=ROOT/'evidence/KC-LOGIN-V2'
    if args.quick_theme: OUT=ROOT/'evidence/KC-QUICK-THEME'
    if args.federated_client_auth: OUT=ROOT/'evidence/KC-CLIENT-AUTH-FEDERATED'
    if args.spiffe: OUT=ROOT/'evidence/KC-SPIFFE'
    if args.kubernetes: OUT=ROOT/'evidence/KC-KUBERNETES-SERVICE-ACCOUNTS'
    if args.transient_users: OUT=ROOT/'evidence/KC-TRANSIENT-USERS'
    if args.client_types: OUT=ROOT/'evidence/KC-CLIENT-TYPES'
    if args.oid4vci: OUT=ROOT/'evidence/KC-OID4VC-VCI'
    if args.workflows: OUT=ROOT/'evidence/KC-WORKFLOWS'
    OUT.mkdir(parents=True,exist_ok=True)
    env=os.environ.copy()
    for line in (ROOT/'.env').read_text().splitlines():
        if line and not line.startswith('#') and '=' in line:
            key,value=line.split('=',1)
            env[key]=value
    db='identity_runtime_'+uuid.uuid4().hex[:16]
    url=urlsplit(env['DATABASE_URL']);env['DATABASE_URL']=urlunsplit(url._replace(path='/'+db))
    if args.oidc:env['VERIFY_OIDC']='1'
    # The WebAuthn origin follows the browser origin so suites can run on any free port.
    env.update(BROWSER_ORIGIN=test_origin,WEBAUTHN_ORIGIN=test_origin,LISTEN_ADDR=f'127.0.0.1:{args.port}',ALLOW_INSECURE_BROWSER_COOKIES='true')
    if args.fed or args.external_exchange:
        sys.path.insert(0,str(ROOT/'scripts'))
        import fed_oidc_regression
        env.update(fed_oidc_regression.prepare())
    if args.keycloak_gaps:
        # Hostname v2 track: the regression client is the trusted loopback proxy.
        env.update(HOSTNAME_BACKCHANNEL_DYNAMIC='true',PROXY_HEADERS='xforwarded',PROXY_TRUSTED_ADDRESSES='127.0.0.1',
                   HOSTNAME_ADMIN='https://admin.identity.test',ADMIN_ORIGIN='https://admin.identity.test')
    if args.telemetry:
        import socket
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0));otel_port=probe.getsockname()[1]
        env.update(OTEL_EXPORTER_OTLP_ENDPOINT=f'http://127.0.0.1:{otel_port}',OTEL_TEST_PORT=str(otel_port),OTEL_SAMPLING_RATIO='1.0')
    if args.pkjwt or args.federated_client_auth or args.spiffe or args.kubernetes or args.transient_users or args.workflows:
        sys.path.insert(0,str(ROOT/'scripts'))
        import fed_oidc_regression
        env.update(fed_oidc_regression.prepare())
    if args.transient_users:
        env.update(FEDERATION_OIDC_SECRET_TRANSIENT_OIDC='transient-oidc-test-secret-0123456789')
    if args.saml:
        sys.path.insert(0,str(ROOT/'scripts'))
        import saml_regression
        env.update(saml_regression.prepare())
    if args.flows or args.email_mfa:
        sys.path.insert(0,str(ROOT/'scripts'))
        import flows_regression
        try:env.update(flows_regression.prepare())
        except BaseException:
            flows_regression.cleanup()
            raise
    if args.ldap:
        sys.path.insert(0,str(ROOT/'scripts'))
        import ldap_regression
        try:env.update(ldap_regression.prepare())
        except BaseException:
            ldap_regression.cleanup()
            raise
    if args.kerberos:
        sys.path.insert(0,str(ROOT/'scripts'))
        import kerberos_regression
        try:env.update(kerberos_regression.prepare())
        except BaseException:
            kerberos_regression.cleanup()
            raise
    process=None
    results=[]
    def sql(source):
        r=subprocess.run(PREFIX+['-d','postgres'],input=source,capture_output=True,text=True,cwd=ROOT)
        assert r.returncode==0, r.stderr
        return r.stdout
    try:
        sql(f'CREATE DATABASE {db};')
        legacy_realm=None
        for iteration in range(2):
            with (OUT/f'api-start-{iteration+1}.log').open('w') as log:
                process=subprocess.Popen([str(ROOT/'backend/target/debug/identity-api')],env=env,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
                for _ in range(100):
                    if process.poll() is not None:
                        raise AssertionError('API exited; inspect startup log')
                    try:
                        with urllib.request.urlopen(f'http://127.0.0.1:{args.port}/health',timeout=1) as response:
                            if response.status==200 and response.read()==b'ok':break
                    except (OSError,TimeoutError):pass
                    time.sleep(.2)
                else:raise AssertionError('health timeout')
                r=subprocess.run(PREFIX+['-d',db,'-At','-c','SELECT count(*) FROM seaql_migrations;'],capture_output=True,text=True,cwd=ROOT)
                expected=len(list((ROOT/'backend/migrations').glob('*.sql')))
                assert r.returncode==0 and r.stdout.strip()==str(expected), (
                    f"migration tracking mismatch: expected {expected} applied migrations in seaql_migrations, "
                    f"got {r.stdout.strip()!r}; stderr: {r.stderr.strip()}"
                )
                results.append(dict(command='API startup + GET /health + SeaORM migration count',iteration=iteration+1,exit_code=0,migrations=expected))
                if args.oidc and iteration == 0:
                    # Simulate an existing Ed25519 realm at the 0018 transition.
                    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                    from cryptography.hazmat.primitives import serialization
                    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                    import secrets
                    tenant=str(uuid.uuid4());legacy_realm=str(uuid.uuid4())
                    key=Ed25519PrivateKey.generate()
                    seed=key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
                    public=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
                    iv=secrets.token_bytes(12)
                    encrypted=iv+AESGCM(bytes.fromhex(env['OIDC_KEY_ENCRYPTION_KEY_HEX'])).encrypt(iv,seed,None)
                    source=f"INSERT INTO tenants(id,slug) VALUES ('{tenant}','legacy-{tenant}'); INSERT INTO realms(id,tenant_id,name) VALUES ('{legacy_realm}','{tenant}','legacy'); INSERT INTO realm_signing_keys(id,realm_id,kid,encrypted_seed,public_key,state) VALUES ('{uuid.uuid4()}','{legacy_realm}','legacy-test',decode('{encrypted.hex()}','hex'),decode('{public.hex()}','hex'),'active');"
                    r=subprocess.run(PREFIX+['-d',db],input=source,capture_output=True,text=True,cwd=ROOT)
                    assert r.returncode==0, 'legacy fixture insertion failed'
                if args.oidc and iteration == 1:
                    with urllib.request.urlopen(f'http://127.0.0.1:{args.port}/realms/{legacy_realm}/protocol/openid-connect/certs') as response:
                        keys=json.load(response)['keys']
                    assert sorted(k['alg'] for k in keys)==['EdDSA','RS256'], 'legacy verification key must overlap new RSA key'
                    results.append(dict(command='legacy Ed25519 to RS256 upgrade: JWKS overlap',exit_code=0))
                if (args.smoke or args.oauth or args.oidc or args.tokens or args.mfa or args.security or args.authz or args.fed or args.ldap or args.saml or args.flows or args.console or args.kerberos or args.clients or args.dynamic_scopes or args.external_exchange or args.scim or args.ext or args.session or args.recovery_codes or args.email_mfa or args.forms or args.keycloak_gaps or args.pkjwt or args.telemetry or args.account_console or args.login_v2 or args.quick_theme or args.federated_client_auth or args.spiffe or args.kubernetes or args.transient_users or args.client_types or args.oid4vci or args.workflows) and iteration == 1:

                    if args.account_console:scripts=[["pnpm","--dir","apps/dashboard","exec","playwright","test","e2e/account-console-live.spec.mjs"]]
                    elif args.login_v2:scripts=[["pnpm","--dir","apps/dashboard","exec","playwright","test","e2e/login-v2-live.spec.mjs"]]
                    elif args.quick_theme:scripts=[["pnpm","--dir","apps/dashboard","exec","playwright","test","e2e/quick-theme-live.spec.mjs"]]
                    elif args.federated_client_auth:scripts=["scripts/federated_client_auth_regression.py"]
                    elif args.spiffe:scripts=["scripts/spiffe_regression.py"]
                    elif args.kubernetes:scripts=["scripts/kubernetes_sa_regression.py"]
                    elif args.transient_users:scripts=["scripts/transient_users_regression.py"]
                    elif args.client_types:scripts=["scripts/client_types_regression.py"]
                    elif args.oid4vci:scripts=["scripts/oid4vci_regression.py"]
                    elif args.workflows:scripts=["scripts/workflows_regression.py"]
                    elif args.telemetry:scripts=["scripts/telemetry_regression.py"]
                    elif args.pkjwt:scripts=["scripts/private_key_jwt_regression.py"]
                    elif args.keycloak_gaps:scripts=["scripts/keycloak_gaps_regression.py"]
                    elif args.ext:scripts=["scripts/ext_regression.py","scripts/advanced_ext_regression.py"]
                    elif args.console:scripts=[["node_modules/.bin/playwright","test"]]
                    elif args.scim:scripts=["scripts/scim_regression.py"]
                    elif args.clients:scripts=["scripts/clients_regression.py"]
                    elif args.dynamic_scopes:scripts=["scripts/dynamic_scopes_regression.py"]
                    elif args.external_exchange:scripts=["scripts/external_exchange_regression.py"]
                    elif args.session:scripts=["scripts/session_refresh_regression.py"]
                    elif args.recovery_codes:scripts=["scripts/recovery_codes_regression.py"]
                    elif args.email_mfa:scripts=["scripts/email_mfa_regression.py"]
                    elif args.flows:scripts=["scripts/flows_regression.py"]
                    elif args.forms:scripts=["scripts/forms_regression.py"]
                    elif args.saml:scripts=["scripts/saml_regression.py"]
                    elif args.kerberos:scripts=["scripts/kerberos_regression.py"]
                    elif args.ldap:scripts=["scripts/ldap_regression.py"]
                    elif args.fed:scripts=["scripts/fed_oidc_regression.py"]
                    elif args.authz:scripts=["scripts/authz_regression.py"]
                    elif args.security:scripts=["scripts/security_regression.py"]
                    elif args.mfa:scripts=["scripts/mfa_regression.py","scripts/mfa_browser.py"]
                    elif args.tokens:scripts=["scripts/tokens_regression.py"]
                    elif args.oauth or args.oidc:scripts=["scripts/oauth_regression.py"]
                    else:scripts=["scripts/integration_smoke.py"]
                    log=''
                    for script in scripts:
                        command=script if isinstance(script,list) else [sys.executable,script]
                        script_env=dict(env, CONSOLE_ORIGIN=test_origin, API_URL=f'http://127.0.0.1:{args.port}')
                        if args.account_console:
                            script_env.update(WEB_TEST_PORT=str(web_port),IDENTITY_API_ORIGIN=f'http://127.0.0.1:{args.port}',ACCOUNT_CONSOLE_LIVE='1')
                        if args.login_v2:
                            script_env.update(WEB_TEST_PORT=str(web_port),IDENTITY_API_ORIGIN=f'http://127.0.0.1:{args.port}',LOGIN_V2_LIVE='1')
                        if args.quick_theme:
                            script_env.update(WEB_TEST_PORT=str(web_port),IDENTITY_API_ORIGIN=f'http://127.0.0.1:{args.port}',QUICK_THEME_LIVE='1')
                        r=subprocess.run(command,env=script_env,capture_output=True,text=True,cwd=ROOT)
                        log+=r.stdout+r.stderr
                        (OUT/'integration-smoke.log').write_text(log)
                        results.append(dict(command=' '.join(script) if isinstance(script,list) else 'python3 '+script,exit_code=r.returncode))
                        assert r.returncode==0, 'integration smoke failed; inspect log'
                process.terminate();process.wait(timeout=10);process=None
        print('PASS: API startup, all SeaORM migrations tracked, repeated startup applies no duplicate migrations')
    finally:
        if process is not None:process.terminate();process.wait(timeout=10)
        try:sql(f'DROP DATABASE {db};')
        finally:
            if args.ldap:ldap_regression.cleanup()
            if args.kerberos:kerberos_regression.cleanup()
            if args.flows or args.email_mfa:flows_regression.cleanup()
        (OUT/'runtime-results.json').write_text(json.dumps(results,indent=2)+'\n')

if __name__=='__main__':main()
