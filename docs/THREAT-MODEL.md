# Threat model and security review (SEC-01)

Scope: OAuth 2.0 / OIDC provider, browser session and consent, MFA (TOTP, passkeys), step-up,
session lifecycle, admin plane, and tenant/realm isolation. Initial review 2026-10-27; authentication-flow follow-up 2026-11-05. Reviewed against source and
verified by the runnable suites listed below. This is an internal review, not an independent audit
or certification. External OIDC, read-only LDAP federation, the SAML ACS (SAML-01), SAML Single Logout (SAML-02), SAML SP key rollover (SAML-03), authentication flows/required actions/email recovery/first-broker-login (FLOWS-01), the account/admin web consoles (ADMIN-01), Kerberos/SPNEGO sign-in (KERB-01), client scopes/protocol mappers (CLIENTS-01) and SCIM user provisioning (SCIM-01) are included by their later task reviews below.

## Assets
- User credentials: Argon2 password hashes, AES-GCM-sealed TOTP seeds, WebAuthn public keys.
- Realm signing keys: RSA-2048 private keys sealed with `OIDC_KEY_ENCRYPTION_KEY_HEX`.
- Bearer material: browser/API session tokens, OAuth codes, access and refresh tokens (stored only as SHA-256).
- Admin bootstrap secret (`ADMIN_API_TOKEN`), stored only as a SHA-256 hash in memory.
- Tenant data boundaries: users, organizations, roles, clients, consents per tenant/realm.

## Trust boundaries
1. Internet browser -> browser endpoints (`/browser/*`), guarded by cookies, Origin and CSRF tokens.
2. OAuth clients -> protocol endpoints (`/realms/{id}/protocol/openid-connect/*`), guarded by PKCE and client auth.
3. Operator -> admin API (`/v1/*` protected router), guarded by the bootstrap bearer secret.
4. Tenant A <-> tenant B and realm A <-> realm B, enforced in SQL predicates and composite foreign keys.
5. API process -> PostgreSQL (parameterized queries only; generic error responses).
6. API process -> operator-allowlisted LDAP server: verified LDAPS, explicit enterprise CA roots, no referrals, and directory-owned credentials.
7. API process -> a configured KDC, via MIT Kerberos GSSAPI. `KRB5_CONFIG` must disable DNS KDC and realm lookup. The keytab is a process-wide file, not a per-tenant secret in the database.

## Critical paths: threats, mitigations, evidence

| Path | Threat | Mitigation | Evidence |
|---|---|---|---|
| Authorization code | Interception / injection | S256 PKCE only, exact redirect match, single-use code, code bound to realm+client+tenant+redirect+session | OAUTH-01, SEC-01 cross-realm code |
| Signed Request Objects (JAR) | Parameter tampering, `alg=none`/HS256 confusion, cross-JWT confusion, header key injection, replay | Asymmetric `RS256`/`PS256`/`ES256` verified strictly against client `jwks`/`jwks_uri`; `jwk`/`jku`/`x5u`/`x5c` headers rejected; `typ` allowlist (`oauth-authz-req+jwt`/`jwt`); `iss`/`aud`/`exp<=300s`/`client_id` bound; nested `request`/`request_uri` and outer parameter overrides rejected; atomic `oauth_jar_replays` `jti` consumption on code issuance or PAR acceptance; optional per-client `require_signed_request_object` and realm `require_jar` | `jar` unit tests, `scripts/jar_regression.py` (live PG 17) |
| Dynamic Client Registration (RFC 7591 / 7592) | Uncontrolled client spam, open-redirect registration, IAT/RAT misuse or replay, dangling tokens after client deletion | Disabled by default per realm; SHA-256 hashed realm-scoped IATs atomically decremented (`uses < max_uses`), exact HTTPS redirects + optional `allowed_redirect_hosts` allowlist, realm `client_policy` enforcement, locked `max_clients` quota, `third_party=true` consent enforcement; per-client hashed RAT required on RFC 7592 `GET`/`PUT`/`DELETE` (rejecting IATs, access tokens, operator tokens, and static clients); `DELETE` atomically revokes tokens/codes/PAR and invalidates RAT | `dcr` unit tests, `scripts/dcr_regression.py` (live PG 17) |
| Token endpoint | Client impersonation | Argon2 secret verification, one auth method per request, public clients cannot send secrets | OAUTH-01 |
| Refresh tokens | Replay / theft | Rotation, replay revokes whole family, revocation endpoint | OAUTH-01 |
| Introspection | Cross-client metadata leak | Confidential callers only; scoped to tokens issued to the caller's client and realm | TOKENS-01, SEC-01 |
| ID tokens | Forgery / key misuse | RS256 with per-realm keys, kid rollover, bounded JWKS overlap, no private material published | OIDC-01, TOKENS-01 |
| Session-bound tokens | Use after logout | Access/refresh/userinfo require a live session (`EXISTS user_sessions`) | MFA-01 |
| Browser login/consent | CSRF, login CSRF | Strict `Origin` equality, SameSite=Lax HttpOnly cookies, session-bound single-use consent CSRF token | OAUTH-01, MFA-01 (real Chrome cross-site form) |
| Open redirect | Redirect to attacker | `valid_return` allows only relative `/realms/.../auth?` paths or the exact `/realms/{uuid}/console/{account,admin}` paths, and consent resumes authorize requests only; client redirects exact-match HTTPS | unit tests, OAUTH-01 |
| TOTP | Brute force / replay | 5-attempt lockout per challenge, monotonic counter, sealed seed, sessions revoked on enrollment | MFA-01 |
| Passkeys | Phishing / cloning / replay; stolen-session enrollment | webauthn-rs verifies origin and RP ID; enrollment requires loa:2 within five minutes and binds the single-use ceremony to that session and authentication epoch; signature counter must increase | MFA-01 (software + real Chrome) |
| Authentication / credential changes | Stale password verification or MFA/WebAuthn challenge after password rotation or account disable | Password changes and enabled-state transitions increment `auth_version`; session issuance locks the user row and checks its captured version, while MFA and WebAuthn challenges snapshot and recheck it | SEC-01 (deterministic password-rotation race + stale-challenge cases) |
| Step-up / ACR | Assurance spoofing | ACR/AMR read only from the server-side session; unknown ACR rejected; `max_age` enforced | MFA-01 |
| External OIDC broker | SSRF via discovery, login CSRF, token substitution, account takeover by email | Outbound fetches HTTPS-only, no redirects, 256 KiB cap, public IPs only (checked after DNS resolution); issuer exact-match; state bound to the initiating browser by an HttpOnly path-scoped cookie; PKCE S256 + nonce; RS256 with JWKS kid, iss/aud/azp/exp/iat/sub checks; explicit admin links only, never by email | FED-OIDC (malicious mock + Rust reference IdP) |
| SAML ACS | Signature wrapping, comment-truncation takeover, replay, login CSRF, forged or decrypted-only assertions | xmlsec1 strict verification against pinned IdP certificates only; exactly one assertion and signature, unique IDs, enveloped + exc-c14n transforms only; plain-text Issuer/Audience/NameID; audience, destination, recipient, InResponseTo, time and status checks; response/assertion replay table; RelayState bound to the initiating browser by an HttpOnly path-scoped cookie; GCM + RSA-OAEP only, assertion lifted from an exact decrypted shape and then signature-checked; explicit admin links only | SAML-01 (signed malicious fixtures + Rust reference IdP) |
| SAML Single Logout | Forced logout of other users (logout DoS), replayed or forged logout, session left alive after logout | Inbound LogoutRequest/Response must be signed by a pinned IdP key (detached Redirect signature, or one enveloped root signature on POST); exact Destination/Issuer, freshness, single-use request IDs and response transactions; IdP logout ends only sessions recorded with that NameID (+format) and SessionIndex; SP-initiated logout ends the local session before contacting the IdP; outbound messages SP-signed | SAML-02 (mock IdP, both bindings + Rust reference IdP front-channel chain) |
| SAML SP keys and metadata | Mismatched or expired keys published, old keys accepted forever, rollover outage | Key/certificate pairs, validity windows, RSA >= 2048 and distinct decryption keys checked on every use, failing closed with 503; only the active key signs; at most 3 retiring decryption keys, removed explicitly; only the active encryption certificate published; expired retiring certificates dropped; bounded validUntil | SAML-03 (unit tests + metadata rollover across 4 phases) |
| SAML IdP SSO | Forged/tampered AuthnRequest, KeyInfo spoofing, XML signature wrapping, comment-truncated Issuer, unsolicited SSO abuse, pending-request hijacking | Unique XML IDs, exact `Destination`/`ACS`, strict plain-text `<Issuer>`, pinned SP X.509 cert (RSA >= 2048 or P-256/P-384); HTTP-Redirect detached RSA-SHA256 and HTTP-POST enveloped `xmlsec1` verification ignoring embedded `KeyInfo`; ±5-minute `IssueInstant` freshness on signed requests; browser-bound single-use `saml_idp_pending_requests` cookies; opt-in `idp_initiated_sso_enabled` and signed `<AttributeStatement>` | `federation_saml_idp` unit tests, `scripts/saml_idp_regression.py` (`xmlsec1` + live PG 17) |
| SAML IdP SLO | Forged logout DoS against other users, replay, KeyInfo spoofing, open redirect via SLO URL, DTD/comment injection | Mandatory SP signature verification against pinned `sp_signing_cert_pem` (detached RSA-SHA256 on Redirect rejecting embedded XML signatures; `xmlsec1` enveloped verification on POST ignoring embedded `KeyInfo`), exact `Destination`, ±5-minute `IssueInstant` and `NotOnOrAfter` checks, strict plain-text `Issuer`/`NameID`/`SessionIndex` (max 16), per-SP `saml_idp_logout_replays` (15-minute TTL), targeted `user_sessions` deletion scoped by `(tenant_id, realm_id, sp_client_id, name_id[, format][, session_index])` with `identity.bcl_initiator = 'idp_logout'`, signed `LogoutResponse` to registered HTTPS `slo_url` only | `federation_saml_idp` unit tests, `scripts/saml_idp_slo_regression.py` (`xmlsec1` + live PG 17) |
| Required actions, conditional OTP, email recovery/verification, first-broker-login | Grant issued before a required action, OTP condition bypass on delegated administration, account takeover via reset or verification links, account enumeration, auto-linking an external identity to a local account, login CSRF on the link step | One gate (`flows::gate`) runs before consent/code issuance, both token grants, and bearer delegated role assignment across enabled tenant realms; API sessions get `interaction_required`; action forms use single-use, session- and action-bound CSRF tokens plus an Origin check; completion is recorded only by the verifying handler; role-conditional OTP resolves direct, ancestor-group and composite roles; email links are 256-bit, hashed at rest, single-use, 30-minute, bound to the recipient address and throttled per account; recovery responses are identical for unknown accounts and mail is sent off the request path; reset ends every session; SMTP requires TLS off loopback; unlinked identities are parked in a browser-bound, 10-minute context and linked only after the user proves a local account (password, plus TOTP when enrolled; 5 attempts) or creates a non-colliding one where the provider allows it; upstream email is stored unverified | FLOWS-01, SEC-01 |
| Groups / composite roles / delegated admin | Privilege escalation, cyclic grants | DB triggers reject group and composite cycles; tenant foreign keys on every mapping; delegated grants require `admin:roles:assign` at the org, may only include permissions the caller holds there (composites expanded), and need subtree reach for subtree scope | AUTHZ-01 (incl. mutation check) |
| LDAP import / authentication | Credential leakage, SSRF, identity linking, partial-snapshot deprovisioning | Verified LDAPS and explicit host/port allowlist; nonempty service/user binds; immutable entryUUID/objectGUID mappings with tenant/realm foreign keys; no username/email auto-link or local-password fallback; critical paging and atomic rollback; disable/delete/provider changes revoke sessions | LDAP-01 (disposable OpenLDAP TLS + positive/negative tests) |
| Kerberos / SPNEGO | NTLM downgrade, replay, service-principal sign-in, unlinked principal, ticket used as a password fallback | MIT GSSAPI accepts one leg only; NTLM-only tokens rejected before GSS; negotiated mechanism must be Kerberos with mutual and replay flags and a mutual token; client name must be `user@REALM`; explicit admin link only; negotiate endpoints never read a password; DNS KDC lookup must be off or the endpoint is 503; disabling the provider ends linked sessions | KERB-01 (disposable MIT KDC + mutation check) |
| Account and admin consoles | Global-admin shortcut into tenant views, cross-tenant access, delegated privilege escalation, CSRF, XSS, clickjacking | Browser session only (any `Authorization` header refused, so the bootstrap token never works); session tenant must own the realm; flow gate must be open; every admin call names an organization and needs an `admin:*` permission there, with reach limited to that organization plus descendants only for subtree grants; managing a user needs them fully inside reach (memberships and grants) and holding no permission the caller lacks, and never oneself; Origin check on every write; strict CSP with no inline script, all data rendered as text; `frame-ancestors 'none'`; no-store | ADMIN-01 (Playwright E2E in Chrome, mutation check) |
| Client scopes and protocol mappers | Scope widening, claim injection, role leakage across clients or tenants | A client with no assignments accepts only `openid`. Otherwise the grant is default scopes plus requested optional scopes, each consented separately; unknown scopes are `invalid_scope`. Mappers are fixed types and cannot overwrite protocol claims or carry extra fields. A claim is emitted only for a granted scope whose role policy still holds. Realm roles appear only when mapped on that client and held by the user, including through composites. Cross-realm scopes and cross-tenant roles are rejected | CLIENTS-01 (signed ID token and UserInfo, mutation check) |
| SCIM provisioning | Filter injection, email auto-link, a deprovisioned session left alive, cross-tenant reads | Filters are parsed and bound. `and` / `or` / `not`, unknown attributes and a password field are rejected, and the password is never stored. A repeated userName, email or externalId is a conflict and does not merge accounts. `active: false` and DELETE delete sessions and pending MFA. DELETE tombstones the user and frees userName, email and externalId. Another tenant's user id is not found. Groups are refused | SCIM-01 (runtime suite and a mutation that left the session row) |
| Admin plane | Privilege escalation | Separate bearer secret, constant-time compare, deny-by-default; user sessions and admin token are disjoint | integration smoke, SEC-01 |
| Tenant / realm isolation | Cross-tenant data or token access | Composite foreign keys, tenant/realm predicates on every query, DB triggers for hierarchy | BASE-03/04, SEC-01 |
| Login throttling | Online password guessing | Per-account lockout after repeated failures with a uniform 401 response | BASE-04 |
| HTTP rate limiting | Credential stuffing, token-endpoint abuse, noisy-neighbor exhaustion, IP-header spoofing | PostgreSQL-backed per-IP (IPv4 exact, IPv4-mapped IPv6 normalized, IPv6 `/64`) and global fixed-window caps across auth and general tiers; per-IP evaluated before global; `TRUSTED_CLIENT_IP_HEADER` accepted only from trusted proxy peers with single value (`X-Forwarded-For`/`Forwarded` rejected); HMAC-hashed keys; fail-closed on store/config error | `rate_limit` unit tests, `scripts/rate_limit_regression.py` (2-node live PG 17) |
| Audit log integrity | Post-hoc log tampering, row deletion, tail truncation, or full-chain rewrite by a privileged DB owner | Append-only DB triggers plus per-tenant gap-free SHA-256 hash chain (`chain_seq`, `prev_hash`, `entry_hash` over length-delimited canonical preimage), AES-256-GCM-sealed Ed25519 checkpoint signing keys with rotation, chained checkpoints emitted to SIEM streams, offline-verifiable export, and external-anchor verification (`/v1/ops/audit/*`, `/buyer-api/audit/*`, `--verify-audit`); secret-free protocol audit coverage across auth, OAuth, MFA, sessions, and signing keys | `audit_integrity` unit tests, `scripts/audit_tamper_regression.py` (109 checks, live PG 17 + offline Python verifier) |
| Database | SQL injection / error leakage | Parameterized queries only; generic error mapping (`db_error`) with no SQL detail | code review |
| Signing-key storage | Key disclosure | RSA private keys sealed with AES-256-GCM; only public keys leave the process | OIDC-01, code review |

## Residual risks and intentional limitations
- **The bootstrap admin token remains a platform-operator credential.** It still drives the `/v1/*`
  provisioning plane (tenants, realms, clients, providers, policies) for every tenant. Tenant views are
  separate: the account and admin consoles (ADMIN-01) accept only a browser session of the realm's
  tenant, explicitly refuse any `Authorization` header, and authorize every admin call by
  organization-scoped `admin:*` permissions. Tenant self-service for provisioning operations
  (realms, clients, providers, policies, organizations) is not built yet. Keep the `/v1/*` admin plane
  on a private operator network.
- **Broker logout is RP-initiated only.** Upstream-initiated OIDC back-channel/front-channel logout is
  not accepted, so a logout at the upstream IdP leaves the local session valid until its 1-hour TTL.
  The upstream ID token is stored with the federated session (deleted with it) for `id_token_hint`.
  `FEDERATION_ALLOW_PRIVATE_HOSTS` and `FEDERATION_CA_FILE` exist for disposable test IdPs and must
  stay unset in production.
- **Delegated admin checks are serialized per tenant.** Delegated grant/revoke (`authz.rs`), console user/membership/role mutations (`console_admin.rs`), impersonation (`impersonation.rs`), `kc_admin.rs` user/role/FGAP mutations, and `/v1` group/role/membership mutations acquire `authz::lock_tenant_authz` (`176`) ahead of hierarchy (`173`/`174`/`175`) and audit (`4109114`) locks and verify caller rights inside the mutating transaction. Group role mappings, composites, memberships and organizations are admin-plane only.
- **Browser step-up retires the lower-assurance session.** Since ADMIN-01, completing a browser step-up
  deletes the browser's previous session of the same user and moves its OIDC/SAML broker logout
  bindings to the new one. OAuth tokens bound to the old session stop working, so relying parties must
  obtain new tokens; with the SSO session at the higher level this needs no new credentials. A
  lower-assurance session from another browser or `/v1/login` is untouched until its 1-hour TTL.
- **An issued ID token keeps mapper claims until it expires.** UserInfo re-checks the granted scope and the scope's role policy on every call. There is no script mapper. Clients with no scope assignments remain openid-only.
- **SCIM provisioning is the operator bearer, not a per-realm client.** Realms in one tenant share the user directory. There is no Groups resource, one email, no password change, and SCIM cannot mark an address verified. Disabling a user does not write back to LDAP. Bulk operations commit one at a time and stop after `failOnErrors`. This is not an RFC 7644 certification.
- **Kerberos has no channel bindings and one process-wide keytab.** The suite is loopback HTTP, so GSS channel bindings are not checked. Keep ticket life short and terminate browsers at a TLS proxy. `KRB5_KTNAME` is one file for the process, not a per-tenant keytab. There is no cross-realm trust and no automatic provisioning. A domain-joined browser was not tested; the suite sends a probe token. Clock skew is whatever `krb5.conf` sets (the suite uses 15 seconds).
- **LDAP lifecycle depends on explicit synchronization.** Incremental sync reprocesses the inclusive timestamp boundary; only full sync detects deletions. There is no scheduler. Disabling is monotonic and requires deliberate administrator recovery to reactivate users. AD-shaped mappings are unit-tested; a live Windows AD installation is unverified.
- **SAML interop is narrow.** The positive IdP is the Rust reference IdP. Parameterized canonicalization (`InclusiveNamespaces`) is rejected. SP keys are deployment-wide files rotated by restart (no KMS, no per-realm keys, unsigned metadata). A single-certificate IdP must re-import metadata when the signing key is promoted, because the reference importer keeps the last signing certificate.
- **SAML logout is front-channel only.** Back-channel SOAP logout and logout across different upstream providers are not supported. Sessions created before migration 0023 cannot be ended by an IdP-initiated LogoutRequest and remain valid until their 1-hour TTL.
- **Authentication flows are policy-driven, not a flow editor.** Realm policy covers OTP (conditional/required/by role), verify-email, terms and recovery; there is no arbitrary configurable execution graph. Required actions are enforced at the OAuth authorization and token endpoints only; `/v1/login` API sessions and already-issued access tokens are not re-checked until the next grant or refresh. Enrolling an authenticator during a required action does not raise the session's assurance; the user must then step up with it. Recovery `reset_request` responses are padded to an 80 ms minimum floor (`recovery.rs`), though underlying DB timing is not fully constant-time. Pending TOTP enrollment (`CONFIGURE_TOTP` and `/v1/mfa/totp/confirm`) enforces a 5-attempt cap (`setup_attempts`, `0115_totp_enrollment_attempts.sql`) and deletes the pending secret upon lockout.
- **Application-layer rate limiting does not replace edge DDoS/bot defenses.** PostgreSQL-backed per-IP and global HTTP rate limits (`docs/RATE-LIMITING.md`) protect auth and general routes across stateless replicas, but volumetric L3/L4 DDoS mitigation, CAPTCHA/bot challenges, and adaptive risk throttling remain edge/future concerns.
- **No row-level security; external write-once sink deployment remains operational.** Isolation is enforced in query predicates, not RLS.
  `audit_events` rows are append-only, per-tenant SHA-256 hash-chained, and verifiable against Ed25519-signed checkpoints (including external SIEM anchors and offline verification; `docs/AUDIT-INTEGRITY.md`), with protocol audit coverage across login, lockout, OAuth, MFA, passkeys, sessions, and key rotation.
  Detecting a full-chain rewrite by a database owner requires shipping checkpoints to an independent write-once external sink. OpenBao Transit unwrap and the 60-second
  retention margin are exercised locally (OPER-01); a deployed external WORM audit sink,
  production HSM, and independent operations review remain open.
- **Local verification, not certification.** Evidence is from disposable local runs, not an external audit
  or the official OIDF/SAML conformance harnesses (RELEASE-01).

## Deny-by-default review checklist (verified)
- Admin API rejects missing, empty, malformed, forged and oversized bearers.
- Protocol endpoints return wire-format JSON errors with `Cache-Control: no-store` and never cache credentials.
- Access, refresh and UserInfo require a live backing session; logout and revoke-all invalidate them immediately.
- OAuth codes/tokens and introspection are bound to realm, client and tenant; cross-realm and cross-tenant attempts fail.
- Assurance context is written only by completed authentication ceremonies and read only from the server session.

## Verification
All suites run against a disposable PostgreSQL via `scripts/runtime_regression.py`:
- Build gate: `cargo fmt --check`, `cargo check`, `cargo clippy -D warnings`, `cargo test` (all exit 0).
- `scripts/database_regression.py` — migrations, constraints, hierarchy, rollback.
- `scripts/runtime_regression.py --smoke|--oauth|--oidc|--tokens|--mfa|--security|--authz|--fed|--ldap|--saml|--flows|--console|--kerberos|--clients|--scim`.
- `npm test` (same as `--console`) — Playwright in Google Chrome against the account and admin consoles.
- `scripts/mfa_browser.py` — real Google Chrome with the CDP virtual WebAuthn authenticator.
- `scripts/security_regression.py` — cross-realm/tenant isolation and admin/user plane separation.
- `scripts/authz_regression.py` — delegated role assignment flow gates, including the OTP-required negative case.
Evidence is captured under `evidence/SEC-01/` and the per-task evidence directories referenced above.
## EXT-01: PAR and device authorization

PAR authenticates confidential callers and retains protected authorization parameters
server-side. The request reference is hashed, client/realm-bound, expires after five
minutes and binds to the authenticated session at consent. Login, required actions,
assurance, registered redirect and scopes are rechecked. A transaction consumes the
reference with code issuance; denial also consumes it. Remote request URIs are
rejected, while RFC 9101 signed Request Objects (`request`) are verified on both
direct `/authorize` and PAR (`docs/OAUTH-EXTENSIONS.md`); browser parameters cannot
override a pushed or signed request. Duplicate parameters reject rather than resolving
differently across endpoints.

Device grants are opt-in per client. A 48-bit human code can be looked up only by an
authenticated browser, with a PostgreSQL limit of ten lookups per session/realm/minute.
Explicit approval shows the client, code, scopes and a phishing warning. Origin and
a single-use session-bound CSRF form protect the decision. The displayed scope is
frozen and rechecked at approval and redemption. Polling backoff is persisted;
redemption uses a row lock and can succeed once. Tokens inherit the approving
session's subject, authentication time and assurance, and cannot be redeemed after
that session is revoked or required actions are assigned. Browser GET never approves.

Evidence: `evidence/EXT-01/protocol-checks.json`, the Chrome completion screenshot,
and `evidence/EXT-01/regressions.json`. See `docs/OAUTH-EXTENSIONS.md` for the exact
profile, residual risks and proposed policies. There is no per-IP/global request
limit or expired-row cleanup yet. Valid device codes can still be phished. The owner approved CIBA password+TOTP browser approval and one-hop same-realm/tenant
confidential-pair exchange on 2026-10-30. Both are implemented and exercised below;
there is no parity or external certification claim.

DPoP accepts only ES256 public P-256 JWK proofs with exact method/configured URL,
short iat, shared jti replay tracking, and ath at the resource. Bound codes, refresh,
exchange and UserInfo enforce key continuity; Bearer fallback rejects. Remote key
URLs and private key parameters reject.

CIBA poll requests name an explicit subject and require a confidential opt-in client.
Only that user's inbox can confirm the client and binding message. Approval and
redemption recheck pwd+otp, current actions, scope and session validity. A discovered
step-up defect was repaired: browser step-up now derives its first factor from the
existing server session, retains Kerberos, and rejects passwordless contexts instead
of relabeling them as pwd. Negative tests simulate both contexts in a disposable DB.

Exchange needs an operator-approved same-realm confidential pair. Subject tokens
must be original live tokens of the authenticating source; scope cannot widen and
expiry cannot exceed its parent. No refresh, external tokens, impersonation or
chains. A source/target pair redeems once. Parent/permission revocation ends children.

RP logout verifies the local RS256 hint's issuer, audience, subject and exact derived
session sid. Redirect URIs have a separate exact allowlist. GET is confirmation only;
POST checks Origin and a one-use session-bound CSRF form, then ends the session and
its token families. Frames and credential-bearing referrers are blocked. The profile
requires an active matching browser; no OIDC front/back-channel fanout is provided.

### Authentication and credential-change concurrency finding — resolved

Migration 0036 adds an authentication version that changes when a password
credential is inserted or updated and when a user is enabled or disabled.
Password authentication carries its captured version into session issuance;
issuance locks the user row and refuses a disabled user or a changed version.
MFA and WebAuthn challenge creation snapshot the same version, and completion
rejects stale challenges. The deterministic regression rotates a password
while session issuance is blocked on the user-row lock and verifies that the
stale login is rejected. Disable, stale MFA/passkey challenge, and session-bound
enrollment cases also pass. Evidence: `evidence/SEC-01/security-flow-runtime.json`.
