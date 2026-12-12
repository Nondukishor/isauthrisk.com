# OAuth 2.0 Extensions

This server implements the constrained OAuth 2.0 extension profiles documented below. There is no formal extension conformance certification claim.

## Pushed authorization requests

The server implements a constrained [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html)
profile at `POST /realms/{realm}/protocol/openid-connect/ext/par/request`.
Discovery publishes the endpoint. Submit the existing authorization-code parameters,
including S256 PKCE and state. Confidential clients authenticate with
`client_secret_basic` or `client_secret_post`; public clients must not send a secret.
The response is HTTP 201 with `request_uri` and `expires_in: 300`.

Continue at the authorization endpoint with only `client_id` and `request_uri`.
The server stores a hash of the reference and the protected parameters in PostgreSQL.
It does not fetch external request URIs. Browser parameters cannot override the
stored request. Duplicate form/query parameters are rejected. Client, realm,
registered redirect, user, required actions, consent and assurance are rechecked.
The browser sees the opaque reference throughout login/consent, rather than an
expanded authorization request. The reference binds to the authenticated session
once authentication/required actions are satisfied. It is atomically consumed with
code issuance, or invalidated when consent is denied. A second browser session
cannot resume that consent. Normal authorization requests remain supported.

Arbitrary remote `request_uri` URLs remain unsupported. Basic client
authentication currently requires `client_id` in the form as on the existing token
endpoint. No dynamic redirect registration or per-client mandatory-PAR flag exists.
Expiry is absolute, so a login taking longer than five minutes must restart PAR.

## JWT-Secured Authorization Requests (JAR, RFC 9101)

The server supports signed [RFC 9101](https://www.rfc-editor.org/rfc/rfc9101.html)
Request Objects via the `request` parameter on both `GET /realms/{realm}/protocol/openid-connect/auth`
and `POST /realms/{realm}/protocol/openid-connect/ext/par/request`. Discovery publishes
`request_parameter_supported: true`, `request_uri_parameter_supported: false`,
`request_object_signing_alg_values_supported: ["RS256", "PS256", "ES256"]`, and the
realm policy flags `require_pushed_authorization_requests` and `require_signed_request_object`.

- **Signing keys & algorithms:** Request Objects must be compact JWS tokens signed with
  `RS256`, `PS256`, or `ES256` by a key in the client's registered `jwks` or SSRF-guarded
  `jwks_uri`. Unsigned (`alg=none`), symmetric (`HS*`), encrypted (JWE), and embedded/remote
  header keys (`jwk`, `jku`, `x5u`, `x5c`) are rejected with `invalid_request_object`.
- **Header & claim validation:** If `typ` is set, only `oauth-authz-req+jwt` or `jwt`
  (case-insensitive) is accepted. `iss` must equal `client_id`, `aud` must equal the realm's
  canonical issuer, `exp` is required and bounded to 300 seconds, and `nbf`/`iat` are validated.
  Nested `request` and `request_uri` claims inside the JWT are rejected.
- **Parameter integrity:** All authorization parameters come from the signed Request Object.
  Outer query/form parameters other than `client_id` and `request` are rejected unless they are
  known authorize parameters matching the signed JWT claim verbatim. Combining `request` and
  `request_uri` is rejected with `invalid_request`.
- **Replay protection:** When `jti` is present, replays are checked before login/consent and
  atomically recorded in `oauth_jar_replays` upon authorization-code issuance or PAR acceptance;
  expired replay rows are purged after the 60-second retention margin.
- **Mandatory JAR enforcement:** Set `require_signed_request_object: true` on a JWKS-registered
  client (`POST /v1/clients` or `PATCH /v1/realms/{realm}/clients/{client_id}`) or enable
  `require_jar: true` on the realm client policy. When combined with `require_par: true`,
  clients must push a signed JAR to PAR (`jar_verified = true`).
- **Verification:** `cargo test -p identity-api jar` and `python3 scripts/jar_regression.py`.

## Dynamic Client Registration & Management (RFC 7591 / RFC 7592)

Per-realm dynamic client registration ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html))
and client configuration management ([RFC 7592](https://www.rfc-editor.org/rfc/rfc7592.html))
are **disabled by default** (`realm_dcr_policies.enabled = false`).

- **Operator policy & Initial Access Tokens (IATs):**
  - `GET` / `PUT /v1/realms/{realm}/dcr/policy`: configures `enabled` (default `false`),
    `require_initial_access_token` (default `true`), `max_clients` (`1..=10000`, default `100`),
    and optional `allowed_redirect_hosts` (exact lowercase DNS hostnames without wildcards or ports).
  - `POST` / `GET /v1/realms/{realm}/dcr/initial-access-tokens` and
    `DELETE /v1/realms/{realm}/dcr/initial-access-tokens/{id}`: mint, list, and revoke
    realm-scoped IATs (`iat_...`, stored only as SHA-256 digests with bounded TTL and `max_uses`).
- **Registration (`POST /realms/{realm}/protocol/openid-connect/register`):**
  - Advertised as `registration_endpoint` in OIDC discovery only when `enabled = true`.
  - Consumes one IAT use atomically (when required), locks the realm DCR policy row to enforce
    `max_clients`, enforces realm `client_policy`, exact HTTPS `redirect_uris`,
    `allowed_redirect_hosts`, and supported auth methods (`none`, `client_secret_basic`,
    `client_secret_post`, `client_secret_jwt`, `private_key_jwt`).
  - Always assigns a server-generated `dcr_...` client ID, marks the client `third_party = true`
    (mandatory user consent and shorter third-party token lifetimes), and returns a per-client
    Registration Access Token (`rat_...`, stored only as a SHA-256 digest) with `Cache-Control: no-store`.
- **Configuration management (`GET` / `PUT` / `DELETE /realms/{realm}/protocol/openid-connect/register/{client_id}`):**
  - Strictly authenticated by the client's `rat_...` bearer token (`WWW-Authenticate: Bearer`);
    rejects IATs, OAuth access tokens, operator tokens, wrong-client RATs, and non-DCR clients.
  - `GET` returns current metadata without ever re-exposing `client_secret` or the RAT.
  - `PUT` updates metadata (and inline `jwks` rotation) without allowing auth-method or
    confidentiality changes or bypassing `allowed_redirect_hosts`.
  - `DELETE` atomically revokes active `oauth_tokens`, marks unused `oauth_codes` and
    `oauth_pushed_requests` consumed, disables the client, and invalidates its RAT (`204`).
- **Verification:** `cargo test -p identity-api dcr` and `.venv/bin/python scripts/dcr_regression.py`.

## Client authentication with assertions

Confidential clients may authenticate with a signed JWT instead of sending a secret
([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html), OpenID Connect Core section 9).
Register with `POST /v1/clients` and an optional RFC 7591
`token_endpoint_auth_method` (`none`, `client_secret_basic`, `client_secret_post`,
`client_secret_jwt`, `private_key_jwt`, `federated_jwt`, `spiffe_jwt`, `kubernetes_jwt`).
When omitted it follows `confidential`, `jwks`, `jwks_uri`, `federated_idp_alias` /
`federated_subject`, `spiffe_id`, and `kubernetes_cluster_alias` /
`kubernetes_namespace` / `kubernetes_service_account`. A client has exactly one method,
enforced by database constraints.

### `private_key_jwt`

Supply an inline `jwks` or an HTTPS `jwks_uri`. Accepted keys are 1 to 10 public RSA keys
of at least 2048 bits or EC P-256 keys, with `use` absent or `sig` and unique `kid`
values. Private or symmetric members are rejected. Assertions use RS256, PS256 or ES256.

A `jwks_uri` is fetched through the same guarded client as federation: HTTPS only, no
redirects, a 256 KiB body limit, and connections only to public IP addresses after DNS
resolution. It is fetched and validated at registration, so a bad URL fails then. The set
is cached and refetched after 300 seconds, or after 30 seconds when an assertion names an
unknown key. A cache older than one day is not used if the URL cannot be reached. Inline
keys are replaced with `PUT /v1/realms/{realm}/clients/{client_id}/jwks`. That route does
not apply to `jwks_uri` clients and cannot switch a secret client to keys.

### `client_secret_jwt`

The server generates the secret and returns it once. The assertion is HS256, keyed with
the secret. To verify it the server keeps the secret encrypted with AES-256-GCM under the
key-encryption key, bound to the client, in addition to its Argon2 hash. Such a client
cannot send the secret itself, and the buyer rotation endpoint does not apply to it.

### `federated_jwt`

Supply `federated_idp_alias` (an enabled external OIDC identity provider in the same
realm) and `federated_subject` (the exact `sub` claim expected in assertions for this
client, 1 to 512 characters) on a confidential client (`token_endpoint_auth_method`
`"federated_jwt"`, or omitted). No client secret or inline JWK set is stored. Each
`(realm, provider, subject)` tuple maps to at most one client.

At registration and on every client-authenticated request, the server resolves the
provider's OIDC discovery document and `jwks_uri` through the SSRF-guarded HTTPS client.
Assertions must be signed with `RS256`, `PS256` or `ES256` by a public RSA (`>= 2048`
bits) or EC P-256 signing key (`use` absent or `sig`; encryption keys in the IdP JWKS are
ignored, and any private/symmetric material rejects the set). `iss` must equal the
provider's canonical issuer, `sub` must equal `federated_subject`, `aud` must include the
realm issuer or token endpoint URL, `exp` is at most 300 seconds ahead, and `jti` is single-use. Disabling the identity
provider or disallowing `federated_jwt` in the realm client policy immediately blocks
authentication.

### `spiffe_jwt`

Configure SPIFFE trust domains per realm on the operator API (`POST / GET`
`/v1/realms/{realm}/spiffe-trust-domains`, `PATCH / DELETE`
`/v1/realms/{realm}/spiffe-trust-domains/{trust_domain}`) with either an inline SPIFFE
bundle (`spire-server bundle show -format spiffe`) or an SSRF-guarded HTTPS
`bundle_endpoint` cached and refreshed like `jwks_uri`. Register confidential clients with
`spiffe_id` (`spiffe://<trust-domain>/<workload-path>`, unique per realm) and
`token_endpoint_auth_method` `"spiffe_jwt"` (or omitted).

Clients present `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-spiffe`
(or `jwt-bearer`) with a short-lived SPIFFE JWT-SVID (`RS256`, `PS256`, `ES256`). Only
`jwt-svid` and `sig` keys in the trust domain bundle are accepted (`x509-svid` CA entries
and `enc` keys are ignored; private/symmetric material rejects the bundle). `sub` must
equal `spiffe_id`, `aud` must include the realm issuer or token endpoint URL, and `exp`
must be at most 300 seconds ahead. Per the SPIFFE JWT-SVID specification `iss` and `jti`
are optional; when `jti` is present it is consumed once.

### `kubernetes_jwt`

Configure trusted Kubernetes clusters per realm (`POST / GET`
`/v1/realms/{realm}/kubernetes-clusters`, `PATCH / DELETE`
`/v1/realms/{realm}/kubernetes-clusters/{alias}`) with the cluster's exact OIDC `issuer`
and either an inline JWKS (`kubectl get --raw /openid/v1/jwks`) or an SSRF-guarded HTTPS
`jwks_uri`. Register confidential clients with `kubernetes_cluster_alias`,
`kubernetes_namespace` (DNS-1123 label), and `kubernetes_service_account` (DNS-1123
subdomain), unique per realm.

Workloads present projected Kubernetes service-account tokens (`kubectl create token` /
projected volume `TokenRequest`) via `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
The server verifies `RS256` / `PS256` / `ES256` signatures against the cluster JWKS,
`iss` against the cluster issuer, `sub` against
`system:serviceaccount:<namespace>:<service_account>`, the structured `kubernetes.io`
namespace and serviceaccount claims when present, `aud` against the realm issuer or token
endpoint URL, `iat`, `nbf`, `exp` up to 900 seconds ahead (accommodating Kubernetes'
10-minute minimum `TokenRequest` duration while rejecting long-lived tokens), and
single-use `jti`.

### Assertion rules

`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
For `private_key_jwt` and `client_secret_jwt`, `iss` and `sub` must equal `client_id`;
for `federated_jwt`, `iss` must equal the external OIDC provider issuer and `sub` must
equal `federated_subject`. `aud` must be the realm issuer or its token endpoint URL.
`exp` is required and may be at most 300 seconds ahead; a 30-second clock leeway applies.
Without a `kid`, exactly one registered signing key may match. A key set never verifies
HS256 and a secret never verifies an asymmetric algorithm. Each `jti` is stored hashed
and accepted once. Sending a secret or an `Authorization` header with an assertion is
`invalid_request`.

The token, PAR, device, CIBA, introspection, revocation and exchange endpoints accept
assertions. Discovery lists supported methods and their algorithms. mTLS client
authentication is not implemented.

### Client secret rotation

Owners rotate a confidential client secret with
`POST /realms/{realm}/buyer-api/applications/{id}/rotate-secret` and the body
`{"expected_revision": n, "confirmed": true, "grace_seconds": g}`. The new secret is
returned once. `grace_seconds` is 0 to 604800 and defaults to 0. With 0, the previous
secret stops working immediately. Otherwise the previous secret keeps working until
`previous_secret_expires_at` in the response. Only the immediately previous secret is
kept; a second rotation retires older ones. End the window early with
`DELETE /realms/{realm}/buyer-api/applications/{id}/rotated-secret` and
`{"expected_revision": n}`. Deletion clears both secrets. Both actions are audited
(`application.secret_rotated` with `grace_seconds`, `application.rotated_secret_invalidated`).
`private_key_jwt` clients rotate keys instead. The dashboard dialog still rotates with no
grace period. Scheduled automatic rotation is not implemented.

## Device authorization

The [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html) profile is disabled by
default on every client. An operator opts in when registering a client using
`device_authorization_enabled: true`. Existing HTTPS redirect registration is still
required, although this grant never redirects tokens to it.

`POST /realms/{realm}/protocol/openid-connect/auth/device` takes `client_id` and
optional `scope`. Confidential clients must authenticate as above. The response
contains `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`,
`expires_in: 600` and `interval: 5`. Only digests of the codes are stored. The device
code is high-entropy; the human code has 48 random bits, shown in three groups.

The user opens `/realms/{realm}/device` in a browser, signs in, enters the code,
checks the displayed client/code/scopes, and explicitly approves or denies. Opening
a complete URI never approves on GET. Required actions and MFA policy run before
the confirmation. Approval requires an Origin match and a single-use CSRF form
bound to the device, browser session and displayed scope. A scope configuration
change requires a fresh confirmation. Lookup attempts are limited to 10 per minute
per authenticated session and realm, in PostgreSQL. No global/IP limit exists yet.

Poll the normal token endpoint using
`grant_type=urn:ietf:params:oauth:grant-type:device_code`, `client_id` and
`device_code`, with client authentication when applicable. Pending requests return
`authorization_pending`; too-frequent polls return `slow_down` and increase the
persisted interval by five seconds (bounded by the ten-minute request lifetime).
Denied requests return `access_denied`; expired requests return `expired_token`.
Redemption is atomic and single-use. The approving session must still be live and
the user, realm and client enabled. Required actions and scope policy are rechecked.
Tokens use the existing session-bound access/refresh lifecycle; the signed ID token
contains the approving session's subject, auth_time, AMR and ACR. Revoking that
session also invalidates its tokens. Only the existing openid-containing scope
profile is supported. This is not a general OAuth resource-server deployment.

Devices must display the human code and use HTTPS outside disposable loopback
testing. The browser warns users to approve only their own device; a phishing
attacker's valid code remains a social-engineering risk. Expired request, form and
rate-limit rows need an operational retention/cleanup policy (OPER-01).

## DPoP

The [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) profile accepts ES256 with
an embedded public EC P-256 JWK only. A proof must have `typ: dpop+jwt`, a unique
16–128 character `jti`, exact `htm`/configured-issuer `htu`, and `iat` within sixty
seconds. Private JWK components, unsupported critical headers, remote key URLs,
malformed signatures and duplicate DPoP headers reject. The public-key thumbprint
uses the RFC 7638 canonical EC members. Replay state is shared in PostgreSQL.

A token request carrying a valid proof yields `token_type: DPoP`, binding both access
and refresh tokens to that key. An authorization request (including PAR) may also
include `dpop_jkt` to bind the code before redemption. Refresh requires the same key.
UserInfo accepts bound tokens only with the `DPoP` authorization scheme and a fresh
matching proof whose `ath` hashes the access token; GET and POST methods are checked.
Introspection publishes `cnf.jkt`. A bound token cannot fall back to Bearer. The
configured issuer fixes the external URL, independently of Host/forwarded headers.
No server nonce or additional algorithms are supported. Other resource servers
must implement their own proof validation; this API's resource is UserInfo.

## CIBA

The [CIBA Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
profile is **poll only** and opt-in via `ciba_enabled: true` on a confidential client.
`POST .../ext/ciba/auth` authenticates the client and accepts `scope`,
`login_hint=sub:<user UUID>`, a 1–32 character ASCII alphanumeric/space/hyphen
`binding_message`, and optional `requested_expiry` (1–600 seconds, default 300).
`acr_values`, if present, must be `urn:identity:loa:2`. Signed requests, token hints,
push/ping, user codes and notification tokens are unsupported and rejected rather
than trusted. Discovery describes poll mode and no user-code support.

The authentication channel is this service's browser inbox, `/realms/{realm}/ciba`.
The user opens their own inbox on the authentication device, compares the client
and binding message with the consumption device, then approves or denies. The
inbox and confirmation are restricted to that user and realm. Approval requires
password plus TOTP in the server-owned session, current required-action policy,
Origin and a single-use CSRF form. Passkey, Kerberos and broker sessions cannot be
relabeled as password sessions to meet this policy. Users without TOTP must enroll
before they can approve. There is no SMS, email or external push integration.

The client polls the token endpoint with `grant_type=urn:openid:params:grant-type:ciba`,
`auth_req_id`, and client authentication. This uses the device grant's shared,
transactional pending/backoff/denial/expiry/single-use engine, with a distinct request
kind, intended-user foreign keys and an additional password+TOTP check at redemption.
It cannot be redeemed as a device grant. Returned ID tokens preserve subject,
auth_time, AMR and ACR. Revoking the approving session prevents pending redemption
and invalidates issued tokens. This inbox channel is a deliberate local profile,
not evidence of interoperability with an external CIBA authentication system.

## Token exchange

The [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) profile requires an operator
allowlist: `POST /v1/realms/{realm}/exchange-permissions` takes `source_client` and
`target_client` UUIDs. Both must be distinct confidential clients in that realm.
DELETE the same path with `/{source}/{target}` to revoke the permission and its
issued children. No client can authorize itself for exchange.

At the token endpoint use `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
`subject_token`, `subject_token_type=urn:ietf:params:oauth:token-type:access_token`,
`audience=<target client_id>` and optional narrower `scope`. Only this server's live,
original access token issued to the authenticating source client can be exchanged.
The user/session, realm/client, required actions and DPoP key (when bound) must still
be valid. External tokens, actor tokens, requested subjects, resource lists and
other token types reject. The result is a target-client access token, without a
refresh or ID token; `issued_token_type` identifies it. Scopes intersect the source
grant/request and target scope policy; target defaults cannot widen the grant.
Expiry never exceeds the source or fifteen minutes. The original user and session
remain authoritative. Introspection is restricted to the target audience.

One source token may produce one child per allowed target; replay and concurrent
second redemption reject. Children cannot be exchanged again. Source revocation or
refresh rotation revokes children in PostgreSQL, parent expiry caps their life,
and permission removal revokes children. Disabling a source client makes its
children inactive. No impersonation, cross-realm/tenant delegation or chains exist.
This deliberately narrower profile implements the owner's approved policy.

## RP-initiated logout

The [RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
profile publishes `end_session_endpoint` at `.../logout`. Register exact HTTPS
`post_logout_redirect_uris` separately from login redirect URIs. GET takes `client_id`,
`id_token_hint`, optional `post_logout_redirect_uri` and `state`. The hint must verify
under a trusted local RS256 realm key, match issuer/audience/subject, and contain
this exact browser session's `sid`. New ID tokens include a derived, non-secret
session identifier. Expired hints are accepted only for a still-live matching browser
session and a signing time within a day. Older tokens without `sid` do not qualify.

GET only displays confirmation. POST needs a session-bound single-use CSRF form and
matching Origin. Approval ends the browser session and its access/refresh families,
clears the cookie and echoes state to the registered redirect. Declining preserves
the session. Redirect configuration is checked again at POST. No Authorization
bearer or unauthenticated hint can end someone else's session. The confirmation
blocks framing/caching and sends only the origin as referrer. Front/back-channel
OIDC logout fanout and upstream-initiated logout remain unsupported; existing SAML
SLO and broker RP logout are separately documented. There is no general logout parity
claim or guarantee that every upstream provider's session ends.

## Reproduce

On macOS the existing Kerberos build also needs the MIT library configuration in
`docs/KERBEROS.md`. With Docker PostgreSQL running and the development `.env` set:

```sh
export PATH="/opt/homebrew/opt/pkgconf/bin:/opt/homebrew/opt/krb5/bin:$PATH"
export PKG_CONFIG_PATH="/opt/homebrew/opt/krb5/lib/pkgconfig"
cargo build --locked --bins
.venv/bin/python scripts/runtime_regression.py --ext
```

The harness creates/drops a disposable database and runs HTTP tests plus real
Google Chrome code entry and approval. It never targets customer identities.
Evidence is under `evidence/EXT-01/`. The suite uses PyJWT/cryptography as an
independent proof/token signer and verifier, and actual Google Chrome for device
approval. Check TASK_STATUS.json for the final task gate; no skipped test is a pass.
