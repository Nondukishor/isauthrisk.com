# Hostname & Proxy Configuration

The server is always hostname-strict: the canonical issuer never follows request headers.

| Variable | Behavior |
| --- | --- |
| `OIDC_ISSUER_BASE` | Frontend URL. The issuer, `authorization_endpoint`, `end_session_endpoint` and browser links use it. Must be a canonical HTTPS URL. |
| `HOSTNAME_BACKCHANNEL_DYNAMIC=true` | Server-to-server endpoints follow the URL a trusted proxy reports for the request. Requires `PROXY_HEADERS`. |
| `PROXY_HEADERS=forwarded` or `xforwarded` | Which headers carry the request URL: RFC 7239 `Forwarded` (`proto`, `host`) or `X-Forwarded-Proto`, `X-Forwarded-Host` and optional `X-Forwarded-Port`. |
| `PROXY_TRUSTED_ADDRESSES` | Comma-separated IP addresses or CIDR ranges. Required with `PROXY_HEADERS`. Proxy headers from any other peer are ignored. |
| `HOSTNAME_ADMIN` | Admin console origin (HTTPS, or `http://localhost` for development). Accepted as the `Origin` of console API requests only; end-user browser flows still require `BROWSER_ORIGIN` or `BROWSER_ORIGINS`. |

## Backchannel endpoints

With dynamic backchannel URLs on and a trusted proxy request, discovery lists these endpoints under
the proxied origin: `token_endpoint`, `pushed_authorization_request_endpoint`,
`device_authorization_endpoint`, `revocation_endpoint`, `introspection_endpoint`, `jwks_uri`,
`userinfo_endpoint`, `backchannel_authentication_endpoint`, and (when enabled)
`registration_endpoint`. The issuer does not change.

The same backchannel URL is also accepted as:

- the DPoP `htu` for token and userinfo requests, in addition to the frontend URL;
- the `aud` of `private_key_jwt` and `client_secret_jwt` client assertions, in addition to the
  issuer and the frontend token endpoint.

## Rules

- The first element of each header is used (the hop nearest the client).
- A forwarded URL needs both a host and a protocol. Only `http` and `https` are accepted. Hosts
  with credentials, paths, queries or fragments are ignored, and the request falls back to the
  frontend URL.
- The bare `Host` header is never used.
- `layer` in `hostname.rs` removes any client-sent `X-Identity-Backchannel-Origin` header before
  it sets its own value.
- The API listens on loopback. In the bundled container, `socat` forwards port 8080, so every peer
  appears as `127.0.0.1`. Trust `127.0.0.1` there only when the ingress in front of the container
  overwrites the proxy headers.

## Tests

- Unit tests: `cargo test -p identity-api hostname`.
