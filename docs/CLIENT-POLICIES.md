# Realm client policies

A realm can restrict how all of its clients register and authenticate. Policy rules apply to every client in the realm.

## API

`GET` and `PUT /v1/realms/{realm}/client-policies` with the operator bearer.

```json
{
  "require_confidential": false,
  "client_auth_methods": ["none", "client_secret", "private_key_jwt"],
  "require_par": false,
  "require_dpop": false,
  "require_jar": false
}
```

Unknown fields are rejected. `client_auth_methods` must hold 1 to 4 distinct values of `none`, `client_secret`,
`client_secret_jwt` and `private_key_jwt`.
`require_confidential` with only `none` is rejected. The response adds
`noncompliant_clients`: enabled clients that can no longer authenticate. Every change is
audited as `realm.client_policy_updated`.

## Enforcement

| Setting | Registration | Runtime |
| --- | --- | --- |
| `require_confidential` | Operator, buyer and import registration of public clients fails. | A public client gets `invalid_client` at every client-authenticating endpoint. |
| `client_auth_methods` | A client whose method is not listed cannot be registered. | Authentication with a method not listed gets `invalid_client`. |
| `require_par` | — | An authorization request without a pushed `request_uri` gets `invalid_request`. |
| `require_dpop` | — | A token request without a valid DPoP proof is rejected, for every grant. |
| `require_jar` | — | An authorization or PAR request without a verified RFC 9101 signed Request Object gets `invalid_request`; enabled clients without `jwks`/`jwks_uri` appear in `noncompliant_clients`. |

Existing clients are not changed when a policy tightens. They fail at runtime, and
`noncompliant_clients` lists them.

## Not implemented

Policy conditions other than "any client", multiple profiles, PKCE and redirect-URI
executors (PKCE S256 and exact HTTPS redirect URIs are already always required), FAPI
profiles, and a dashboard editor.

## Named client types

Per-realm client types (`/v1/realms/{realm}/client-types` and `/v1/realms/{realm}/client-types/{name}`) define reusable templates of default and locked settings applied when registering clients (`POST /v1/clients`, buyer `POST /realms/{realm}/buyer-api/applications`, realm import) and enforced on updates (`PATCH /v1/realms/{realm}/clients/{client_id}`, buyer `PATCH /realms/{realm}/buyer-api/applications/{id}`).

- **Built-in read-only types:**
  - `spa`: locks `confidential = false`, `token_endpoint_auth_method = "none"`, `standard_flow_enabled = true`, `client_credentials_enabled = false`, `device_authorization_enabled = false`, `ciba_enabled = false`.
  - `service-account`: locks `confidential = true`, `standard_flow_enabled = false` (no browser redirect/logout URIs, `/protocol/openid-connect/auth` and PAR rejected), `client_credentials_enabled = true`, `device_authorization_enabled = false`, `ciba_enabled = false`, `third_party = false`.
- **Custom realm types:** Operators declare `{ "default": <value>, "locked": true | false }` rules on `confidential`, `token_endpoint_auth_method`, `standard_flow_enabled`, `client_credentials_enabled`, `device_authorization_enabled`, `ciba_enabled`, `third_party`, `backchannel_logout_session_required`, and token lifetime fields. Unlocked rules supply defaults when omitted; locked rules reject conflicting values at registration and update, and updating a custom type rejects changes that existing bound clients violate (409).
