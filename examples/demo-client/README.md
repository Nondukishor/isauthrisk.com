# isauthrisk Demo Client

Zero-dependency Node 22+ OAuth 2.0 / OpenID Connect integration test client for `isauthrisk`.

## Supported Integrations

- Health check, OIDC discovery (`/.well-known/openid-configuration`), and JWKS inspection
- Authorization Code + PKCE (`S256`) with `state`, `nonce`, and full RS256 ID token verification
- Pushed Authorization Requests (`PAR`, RFC 9126)
- DPoP (`ES256`, RFC 9449) proof generation with `htm`, `htu`, `jti`, `iat`, and `ath`
- UserInfo (`Bearer` or `DPoP`)
- Refresh Token rotation check
- Token Introspection (RFC 7662) and Revocation (RFC 7009)
- Client Credentials Grant (`M2M`)
- Device Authorization Grant (RFC 8628)
- RP-Initiated Logout (`id_token_hint` + `post_logout_redirect_uri`)
- Back-Channel Logout 1.0 receiver (`POST /backchannel-logout`) with `logout+jwt` validation and session revocation

## Run Locally (Node 22+)

```sh
node examples/demo-client/server.mjs
```

Open `http://127.0.0.1:4000`.

Optional environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `4000` | Listen port |
| `BIND_HOST` | `127.0.0.1` | Bind address (`0.0.0.0` in Docker) |
| `ISAUTHRISK_BASE_URL` | `http://127.0.0.1:8080` | Server-to-server API base URL |
| `ISAUTHRISK_BROWSER_URL` | same as `BASE_URL` | Browser-reachable base URL for redirects |
| `ISAUTHRISK_REALM_ID` | `""` | Target realm UUID |
| `ISAUTHRISK_CLIENT_ID` | `""` | Registered OAuth client ID |
| `ISAUTHRISK_CLIENT_SECRET` | `""` | Optional confidential client secret (kept in memory) |
| `ISAUTHRISK_CLIENT_AUTH_METHOD` | `client_secret_basic` | `client_secret_basic` or `client_secret_post` |
| `ISAUTHRISK_ISSUER` | auto from discovery | Override expected `iss` claim |
| `ISAUTHRISK_REDIRECT_URI` | `http://127.0.0.1:<PORT>/callback` | Exact registered redirect URI |
| `ISAUTHRISK_POST_LOGOUT_REDIRECT_URI` | `http://127.0.0.1:<PORT>/` | Exact registered post-logout redirect URI |
| `ISAUTHRISK_SCOPES` | `openid profile email` | Requested scopes |

## Run with Docker

```sh
docker build -t isauthrisk-demo-client examples/demo-client
docker run --rm -p 127.0.0.1:4000:4000 \
  -e ISAUTHRISK_BASE_URL=http://host.docker.internal:8080 \
  -e ISAUTHRISK_BROWSER_URL=http://127.0.0.1:8080 \
  -e ISAUTHRISK_REALM_ID=<realm-uuid> \
  -e ISAUTHRISK_CLIENT_ID=<client-id> \
  isauthrisk-demo-client
```

Note: when running against a local stack where `OIDC_ISSUER_BASE=https://identity.example.com`, the demo client automatically reads `issuer` from discovery for JWT `iss` verification and DPoP `htu` proofs while still connecting to `ISAUTHRISK_BASE_URL`.

## Register a Test Client in Your Realm

Create an OAuth client in the Dashboard (`http://localhost:3000`) or via the Operator API:

```sh
curl -X POST http://127.0.0.1:8080/v1/clients \
  -H "Authorization: Bearer $ADMIN_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "realm_id": "<realm-uuid>",
    "client_id": "demo-client",
    "redirect_uris": ["http://127.0.0.1:4000/callback"],
    "post_logout_redirect_uris": ["http://127.0.0.1:4000/"],
    "standard_flow_enabled": true,
    "confidential": false
  }'
```

For confidential flows (Introspection, Client Credentials), register with `"confidential": true` and set `"client_credentials_enabled": true` for M2M testing. Store the returned `client_secret` in `ISAUTHRISK_CLIENT_SECRET` or the Demo Client UI form (never committed to git).

## Run Self-Tests

```sh
node --test examples/demo-client/test.mjs
```
