# SAML identity provider

This server can act as a SAML 2.0 identity provider for service providers that a realm
administrator or operator registers.

## Endpoints

- Metadata: `GET /realms/{realm}/protocol/saml/metadata`. Publishes the stable realm
  signing certificate, `WantAuthnRequestsSigned`, `HTTP-Redirect` and `HTTP-POST`
  `SingleLogoutService` bindings, and `HTTP-Redirect` and `HTTP-POST` `SingleSignOnService`
  bindings.
- SP-initiated SSO (HTTP-Redirect):
  `GET /realms/{realm}/protocol/saml/sso?SAMLRequest=...[&RelayState=...][&SigAlg=...&Signature=...]`
  (deflated AuthnRequest, optional/required detached RSA-SHA256 query signature).
- SP-initiated SSO (HTTP-POST): `POST /realms/{realm}/protocol/saml/sso`
  (`application/x-www-form-urlencoded` with base64 `SAMLRequest` and optional `RelayState`;
  supports enveloped XML signatures verified via `xmlsec1`).
- SP-initiated Single Logout (HTTP-Redirect):
  `GET /realms/{realm}/protocol/saml/slo?SAMLRequest=...[&RelayState=...]&SigAlg=...&Signature=...`
  (deflated `LogoutRequest`, mandatory detached RSA-SHA256 query signature; returns `303`
  with RSA-SHA256 signed `LogoutResponse` to the SP's registered `slo_url`).
- SP-initiated Single Logout (HTTP-POST): `POST /realms/{realm}/protocol/saml/slo`
  (`application/x-www-form-urlencoded` with base64 `SAMLRequest` and optional `RelayState`;
  mandatory enveloped XML signature verified via `xmlsec1`; returns an auto-POST HTML form
  carrying an enveloped RSA-SHA256 signed `LogoutResponse` to the SP's registered `slo_url`).
- Opt-in IdP-initiated SSO: `GET /realms/{realm}/protocol/saml/idp-init?entity_id=...[&RelayState=...]`
  (disabled by default per SP; requires `idp_initiated_sso_enabled: true`).
- Client management:
  - Buyer API (`admin:applications:manage`): `GET`/`POST /realms/{realm}/buyer-api/saml-idp/clients`,
    `PATCH /realms/{realm}/buyer-api/saml-idp/clients/{client_id}`.
  - Operator API: `GET`/`POST /v1/realms/{realm}/saml-idp/clients`,
    `PATCH /v1/realms/{realm}/saml-idp/clients/{client_id}`.

## SP Configuration Options

- `entity_id`: exact SAML SP entity ID (1–512 characters).
- `acs_url`: exact HTTPS Assertion Consumer Service URL.
- `slo_url`: optional HTTPS Single Logout URL (required for SP-initiated SLO; no fragments,
  credentials, or reserved SAML binding query parameters).
- `name_id_format`: optional NameID format (defaults to `emailAddress`).
- `sp_signing_cert_pem`: optional single PEM X.509 certificate (RSA >= 2048 bits or EC P-256/P-384)
  used to verify signed AuthnRequests and mandatory for signed `LogoutRequest`s from the SP.
- `want_authn_requests_signed`: boolean (default `false`); requires `sp_signing_cert_pem`.
- `include_attributes`: boolean (default `false`); includes a canonical `<saml:AttributeStatement>`
  inside the signed assertion with `uid`, `username`, `email` (when present), `email_verified`,
  and active realm `roles` (direct, group-inherited, and composite roles).
- `idp_initiated_sso_enabled`: boolean (default `false`); enables unsolicited IdP-initiated
  responses (omitting `InResponseTo` per SAML 2.0 Profiles §4.1.5).

## Behavior & Security Controls

- The AuthnRequest must be SAML 2.0 with a valid unique XML `ID`, a single plain-text
  `<saml:Issuer>` matching an enabled SP in the realm, an exact `Destination` match (when
  present), and an exact `AssertionConsumerServiceURL` match (when present).
- Signed HTTP-Redirect requests require `rsa-sha256` (`SigAlg`) verified over the exact raw
  query bytes against the SP's pinned certificate; signed HTTP-POST requests require a single
  enveloped root `<ds:Signature>` verified by `xmlsec1` against the SP's pinned certificate
  (ignoring embedded `<ds:KeyInfo>`). Signed requests must carry a fresh `IssueInstant`
  within ±5 minutes.
- Without a browser session, unsigned Redirect requests resume through `/browser/login`;
  signed Redirect, HTTP-POST, and IdP-initiated requests are verified first and parked in
  `saml_idp_pending_requests` (5-minute TTL, single-use, bound to a path-scoped `HttpOnly`
  `saml_idp_pending` cookie) before redirecting to `/browser/login`. Expired rows are purged
  after the 60-second retention margin (`POST /v1/ops/retention`).
- The response posts to the registered ACS. The assertion carries `InResponseTo` (SP-initiated
  only), `Recipient`, `Destination`, `Audience` (the SP entity ID), a five-minute validity,
  NameID (email, or username without an email), `SessionIndex` (recorded in `saml_idp_sessions`
  linked to `user_sessions.token_hash`), and optional `<saml:AttributeStatement>`.
- SP-initiated Single Logout (`/protocol/saml/slo`) requires both a pinned `sp_signing_cert_pem`
  and a registered HTTPS `slo_url` on the SP. Every `LogoutRequest` must carry a valid RSA-SHA256
  signature (detached query signature on HTTP-Redirect with no embedded XML signature, or a single
  enveloped root signature verified by `xmlsec1` on HTTP-POST), an exact `Destination` matching
  the realm SLO URL, a fresh `IssueInstant` within ±5 minutes, valid `NotOnOrAfter` when present,
  a single plain-text `<saml:Issuer>` and `<saml:NameID>`, and at most 16 `<samlp:SessionIndex>`
  elements. Request IDs are recorded per SP in `saml_idp_logout_replays` (15-minute TTL, purged
  by `POST /v1/ops/retention`) to prevent replay.
- Valid SLO deletes only matching `user_sessions` rows for that tenant, realm, SP, `NameID`
  (and `Format` / `SessionIndex` values when supplied; omitting `SessionIndex` revokes all
  sessions issued to that SP for that `NameID`), sets `identity.bcl_initiator = 'idp_logout'` so
  OIDC Back-Channel Logout triggers fire, expires the browser's `identity_session` cookie when
  that session was revoked, audits `saml_idp.slo_completed` without `NameID` PII, and returns a
  signed `LogoutResponse` (`StatusCode = Success`) to `sp.slo_url`.
- The assertion and HTTP-POST `LogoutResponse` are signed with the realm's active RS256 key
  (RSA-SHA256, exclusive canonicalization). The XML is emitted in canonical form, and `xmlsec1`
  verifies it against the metadata certificate. The certificate is self-signed, derived from the
  key's creation time, and stays the same until the realm key rotates.
- `RelayState` is limited to 1024 bytes (and rejects control characters on SLO).

## Verification

- Unit tests: `cargo test -p identity-api federation_saml_idp`
- Live PostgreSQL 17 + `xmlsec1` SSO suite: `.venv/bin/python scripts/saml_idp_regression.py`
- Live PostgreSQL 17 + `xmlsec1` SLO suite: `.venv/bin/python scripts/saml_idp_slo_regression.py`

## Not implemented

Encrypted assertions issued by the IdP, IdP-initiated SLO fan-out across multiple SPs, SOAP
back-channel SLO, per-request consent UI, and per-SP IdP signing keys. This is not a SAML
conformance claim.
