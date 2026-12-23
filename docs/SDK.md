# `@isauthrisk/sdk` — TypeScript OIDC PKCE & Next.js SDK

`@isauthrisk/sdk` is a zero-dependency TypeScript SDK for **isauthrisk.com Identity** built exclusively on standard Web APIs (`crypto.subtle`, `crypto.getRandomValues`, `fetch`, `URL`, `Headers`, `Response`). It runs identically in Node.js 22+, Next.js Edge Middleware, Server Components, Route Handlers, and modern browsers.

## Package Structure

- `@isauthrisk/sdk` (`packages/sdk/src/index.ts`) — Barrel exports for all modules.
- `@isauthrisk/sdk/pkce` (`packages/sdk/src/pkce.ts`) — RFC 7636 `S256` PKCE verifier/challenge, cryptographically random `state`/`nonce`, base64url helpers, and constant-time string comparison.
- `@isauthrisk/sdk/client` (`packages/sdk/src/client.ts`) — `IsAuthRiskClient` for OIDC discovery, PKCE authorization URLs, code exchange, token refresh, token revocation, UserInfo, RP-initiated logout, and DPoP-ready request headers.
- `@isauthrisk/sdk/jwt` (`packages/sdk/src/jwt.ts`) — Fail-closed JWKS fetcher/cache (`JwksCache`) and Web Crypto `SubtleCrypto` JWT verifier (`RS256`, `ES256`) validating signature, `iss`, `aud`, `exp`, `nbf`, optional `iat`, `typ`, and `nonce`.
- `@isauthrisk/sdk/nextjs` (`packages/sdk/src/nextjs.ts`) — Next.js App Router Edge Middleware (`createAuthMiddleware`), Server Component / Route Handler session verifier (`getServerSession`), and secure `HttpOnly; Secure; SameSite=Lax` cookie helpers.

## OIDC Endpoints

Configured via `issuer: "https://auth.example.com/realms/{realm}"` (or `baseUrl` + `realm`), the client targets standard Keycloak-compatible paths:

- Discovery: `/realms/{realm}/.well-known/openid-configuration`
- Authorization: `/realms/{realm}/protocol/openid-connect/auth`
- Token: `/realms/{realm}/protocol/openid-connect/token`
- UserInfo: `/realms/{realm}/protocol/openid-connect/userinfo`
- JWKS: `/realms/{realm}/protocol/openid-connect/certs`
- Revocation: `/realms/{realm}/protocol/openid-connect/revoke`
- Logout: `/realms/{realm}/protocol/openid-connect/logout`

## Quick Start

### 1. PKCE Authorization Flow (`IsAuthRiskClient`)

```ts
import { IsAuthRiskClient, createPkceSession } from "@isauthrisk/sdk";

const client = new IsAuthRiskClient({
  baseUrl: "https://auth.example.com",
  realm: "acme",
  clientId: "acme-web",
  redirectUri: "https://app.example.com/api/auth/callback",
  postLogoutRedirectUri: "https://app.example.com/",
});

// Start login
const pkce = await createPkceSession();
// Store pkce.codeVerifier, pkce.state, pkce.nonce in an HttpOnly SameSite=Lax cookie or server session.
const authorizeUrl = client.buildAuthorizeUrl({
  codeChallenge: pkce.codeChallenge,
  state: pkce.state,
  nonce: pkce.nonce,
  organization: "acme-engineering", // optional N-level organization hint
});

// On callback: verify state with timingSafeEqual(), then exchange code
const tokens = await client.exchangeCode({
  code,
  codeVerifier: pkce.codeVerifier,
});

// Verify ID token (fail-closed RS256/ES256 + iss/aud/exp/nonce)
const idToken = await client.verifyToken(tokens.id_token!, {
  expectedNonce: pkce.nonce,
});
```

### 2. DPoP-Ready Token & UserInfo Calls

Supply a `dpopProofProvider` on `IsAuthRiskClient` (or `dpopProof` per call). When present, the SDK automatically attaches `DPoP: <proof>` to token requests and uses `Authorization: DPoP <accessToken>` + `DPoP: <proof>` on `userInfo()`.

```ts
const client = new IsAuthRiskClient({
  issuer: "https://auth.example.com/realms/acme",
  clientId: "acme-web",
  dpopProofProvider: async ({ method, url, accessToken }) =>
    createYourDpopJwt({ method, htu: url, accessToken }),
});
```

### 3. Next.js App Router Middleware & Server Session

```ts
// middleware.ts
import { NextResponse, type NextRequest } from "next/server";
import { createAuthMiddleware } from "@isauthrisk/sdk/nextjs";

const auth = createAuthMiddleware({
  issuer: process.env.ISAUTHRISK_ISSUER!,
  audience: process.env.ISAUTHRISK_CLIENT_ID!,
  protectedPaths: ["/dashboard", "/api/private"],
  publicPaths: ["/login", "/api/auth"],
});

export async function middleware(request: NextRequest) {
  const result = await auth(request);
  if (!result.allowed && result.response) {
    return result.response;
  }
  return NextResponse.next({
    request: { headers: result.requestHeaders },
  });
}
```

```ts
// app/dashboard/page.tsx (Server Component)
import { cookies } from "next/headers";
import { getServerSession } from "@isauthrisk/sdk/nextjs";

export default async function DashboardPage() {
  const session = await getServerSession({
    issuer: process.env.ISAUTHRISK_ISSUER!,
    audience: process.env.ISAUTHRISK_CLIENT_ID!,
    cookies: await cookies(),
  });
  if (!session) return null;
  return <div>Signed in as {session.email ?? session.sub}</div>;
}
```

## Security Defaults

- **Fail-closed JWT verification**: `verifyJwt` rejects `alg: "none"`, symmetric algorithms, missing `expectedIssuer`/`expectedAudience`, missing/expired `exp`, future `nbf`, unknown `kid`, and invalid signatures.
- **Discovery issuer pinning**: `discover()` rejects metadata whose `issuer` does not match the configured realm issuer.
- **Header spoofing protection**: `createAuthMiddleware` strips any incoming `x-isauthrisk-*` headers before setting verified identity headers.
- **Zero runtime dependencies**: uses Web Crypto (`SubtleCrypto`) and standard Fetch APIs only.

## Verification

```bash
node --test packages/sdk/test/sdk.test.mjs
./website/node_modules/.bin/tsc -p packages/sdk/tsconfig.json --noEmit
```
