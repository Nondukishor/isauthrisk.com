import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  IsAuthRiskClient,
  IsAuthRiskHttpError,
  JwksCache,
  JwtVerificationError,
  base64UrlEncode,
  base64UrlEncodeString,
  buildClearSessionCookieHeader,
  buildSessionCookieHeader,
  createAuthMiddleware,
  createPkceSession,
  deriveCodeChallenge,
  generateCodeVerifier,
  getServerSession,
  timingSafeEqual,
  verifyJwt,
  verifyJwtSafe,
} from "../src/index.ts";

const ISSUER = "https://auth.example.com/realms/acme";
const CLIENT_ID = "demo-web";

async function generateRsaTestKey(kid = "rsa-key-1") {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  return {
    privateKey: keyPair.privateKey,
    jwk: {
      kty: publicJwk.kty,
      n: publicJwk.n,
      e: publicJwk.e,
      kid,
      use: "sig",
      alg: "RS256",
    },
  };
}

async function generateEcTestKey(kid = "ec-key-1") {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "ECDSA",
      namedCurve: "P-256",
    },
    true,
    ["sign", "verify"],
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  return {
    privateKey: keyPair.privateKey,
    jwk: {
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      x: publicJwk.x,
      y: publicJwk.y,
      kid,
      use: "sig",
      alg: "ES256",
    },
  };
}

async function signJwt(header, payload, privateKey, alg = "RS256") {
  const encodedHeader = base64UrlEncodeString(JSON.stringify(header));
  const encodedPayload = base64UrlEncodeString(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const algorithm =
    alg === "RS256"
      ? { name: "RSASSA-PKCS1-v1_5" }
      : { name: "ECDSA", hash: "SHA-256" };
  const sig = await crypto.subtle.sign(
    algorithm,
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

describe("PKCE S256 & random generators", () => {
  it("matches RFC 7636 Appendix B S256 test vector", async () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const challenge = await deriveCodeChallenge(verifier);
    assert.equal(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("creates unique PKCE sessions with valid S256 challenge, state, and nonce", async () => {
    const s1 = await createPkceSession();
    const s2 = await createPkceSession();

    assert.equal(s1.codeChallengeMethod, "S256");
    assert.ok(s1.codeVerifier.length >= 43 && s1.codeVerifier.length <= 128);
    assert.equal(s1.codeChallenge, await deriveCodeChallenge(s1.codeVerifier));
    assert.notEqual(s1.codeVerifier, s2.codeVerifier);
    assert.notEqual(s1.state, s2.state);
    assert.notEqual(s1.nonce, s2.nonce);
    assert.equal(timingSafeEqual(s1.state, s1.state), true);
    assert.equal(timingSafeEqual(s1.state, s2.state), false);
  });

  it("rejects invalid verifier lengths and invalid characters", async () => {
    assert.throws(() => generateCodeVerifier(16), RangeError);
    await assert.rejects(() => deriveCodeChallenge("too-short"), /43-128/);
    await assert.rejects(() => deriveCodeChallenge("a".repeat(42) + " "), /43-128/);
  });
});

describe("IsAuthRiskClient OIDC endpoints & DPoP", () => {
  it("builds authorize URL with PKCE S256, state, nonce, and organization", async () => {
    const client = new IsAuthRiskClient({
      baseUrl: "https://auth.example.com",
      realm: "acme",
      clientId: CLIENT_ID,
      redirectUri: "https://app.example.com/callback",
    });

    const pkce = await createPkceSession();
    const authUrl = new URL(
      client.buildAuthorizeUrl({
        codeChallenge: pkce.codeChallenge,
        state: pkce.state,
        nonce: pkce.nonce,
        organization: "acme-engineering",
      }),
    );

    assert.equal(authUrl.origin, "https://auth.example.com");
    assert.equal(authUrl.pathname, "/realms/acme/protocol/openid-connect/auth");
    assert.equal(authUrl.searchParams.get("response_type"), "code");
    assert.equal(authUrl.searchParams.get("client_id"), CLIENT_ID);
    assert.equal(authUrl.searchParams.get("redirect_uri"), "https://app.example.com/callback");
    assert.equal(authUrl.searchParams.get("code_challenge"), pkce.codeChallenge);
    assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
    assert.equal(authUrl.searchParams.get("state"), pkce.state);
    assert.equal(authUrl.searchParams.get("nonce"), pkce.nonce);
    assert.equal(authUrl.searchParams.get("organization"), "acme-engineering");
    assert.equal(authUrl.searchParams.get("scope"), "openid profile email");
  });

  it("rejects buildAuthorizeUrl when required PKCE/CSRF/redirect params are missing", () => {
    const client = new IsAuthRiskClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
    });
    assert.throws(
      () => client.buildAuthorizeUrl({ codeChallenge: "", state: "st" }),
      /codeChallenge is required/,
    );
    assert.throws(
      () => client.buildAuthorizeUrl({ codeChallenge: "ch", state: "" }),
      /state is required/,
    );
    assert.throws(
      () => client.buildAuthorizeUrl({ codeChallenge: "ch", state: "st" }),
      /redirectUri must be provided/,
    );
  });

  it("validates OIDC discovery issuer and fails closed on issuer mismatch", async () => {
    const goodClient = new IsAuthRiskClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      fetch: async (url) => {
        assert.equal(url, `${ISSUER}/.well-known/openid-configuration`);
        return new Response(
          JSON.stringify({
            issuer: ISSUER,
            authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth`,
            token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
            jwks_uri: `${ISSUER}/protocol/openid-connect/certs`,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });

    const meta = await goodClient.discover();
    assert.equal(meta.issuer, ISSUER);

    const badClient = new IsAuthRiskClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      fetch: async () =>
        new Response(
          JSON.stringify({
            issuer: "https://evil.example.com/realms/acme",
            authorization_endpoint: "https://evil.example.com/auth",
            token_endpoint: "https://evil.example.com/token",
            jwks_uri: "https://evil.example.com/certs",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    });

    await assert.rejects(() => badClient.discover(), /issuer mismatch/);
  });

  it("exchanges code, refreshes, revokes, fetches userInfo with DPoP, and builds logoutUrl", async () => {
    const requests = [];
    const client = new IsAuthRiskClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      clientSecret: "top-secret",
      redirectUri: "https://app.example.com/callback",
      postLogoutRedirectUri: "https://app.example.com/",
      dpopProofProvider: ({ method, url, accessToken }) =>
        `dpop-proof:${method}:${url}:${accessToken ?? "none"}`,
      fetch: async (url, init) => {
        requests.push({ url: String(url), init });
        if (String(url).endsWith("/token")) {
          return new Response(
            JSON.stringify({
              access_token: "at-123",
              token_type: "DPoP",
              refresh_token: "rt-456",
              expires_in: 300,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (String(url).endsWith("/userinfo")) {
          return new Response(JSON.stringify({ sub: "user-1", email: "ada@example.com" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (String(url).endsWith("/revoke")) {
          return new Response(null, { status: 200 });
        }
        return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
      },
    });

    const tokens = await client.exchangeCode({
      code: "auth-code-1",
      codeVerifier: "v".repeat(43),
    });
    assert.equal(tokens.access_token, "at-123");
    assert.equal(requests[0].url, `${ISSUER}/protocol/openid-connect/token`);
    assert.ok(requests[0].init.headers.Authorization.startsWith("Basic "));
    assert.ok(requests[0].init.headers.DPoP.startsWith("dpop-proof:POST:"));

    const refreshed = await client.refreshToken({ refreshToken: "rt-456" });
    assert.equal(refreshed.access_token, "at-123");

    const profile = await client.userInfo("at-123");
    assert.equal(profile.sub, "user-1");
    assert.equal(requests[2].init.headers.Authorization, "DPoP at-123");
    assert.ok(requests[2].init.headers.DPoP.endsWith(":at-123"));

    await client.revokeToken({ token: "rt-456", tokenTypeHint: "refresh_token" });
    assert.equal(requests[3].url, `${ISSUER}/protocol/openid-connect/revoke`);

    const logout = new URL(client.logoutUrl({ idTokenHint: "id-tok", state: "bye-1" }));
    assert.equal(logout.pathname, "/realms/acme/protocol/openid-connect/logout");
    assert.equal(logout.searchParams.get("id_token_hint"), "id-tok");
    assert.equal(logout.searchParams.get("post_logout_redirect_uri"), "https://app.example.com/");
    assert.equal(logout.searchParams.get("client_id"), CLIENT_ID);
    assert.equal(logout.searchParams.get("state"), "bye-1");
  });

  it("raises IsAuthRiskHttpError on OAuth error responses", async () => {
    const client = new IsAuthRiskClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: "https://app.example.com/callback",
      fetch: async () =>
        new Response(
          JSON.stringify({ error: "invalid_grant", error_description: "Code expired" }),
          { status: 400, headers: { "Content-Type": "application/json" } },
        ),
    });

    await assert.rejects(
      () => client.exchangeCode({ code: "bad", codeVerifier: "v".repeat(43) }),
      (err) => {
        assert.ok(err instanceof IsAuthRiskHttpError);
        assert.equal(err.status, 400);
        assert.equal(err.oauthError, "invalid_grant");
        assert.equal(err.oauthErrorDescription, "Code expired");
        return true;
      },
    );
  });
});

describe("JWT verification (Web Crypto RS256 / ES256, fail-closed)", () => {
  it("verifies valid RS256 and ES256 JWTs and caches remote JWKS", async () => {
    const rsa = await generateRsaTestKey("rsa-1");
    const ec = await generateEcTestKey("ec-1");
    const now = 1_700_000_000;

    const rsToken = await signJwt(
      { alg: "RS256", typ: "JWT", kid: "rsa-1" },
      {
        iss: ISSUER,
        sub: "user-rsa",
        aud: CLIENT_ID,
        exp: now + 300,
        nbf: now - 5,
        iat: now,
        nonce: "nonce-123",
      },
      rsa.privateKey,
      "RS256",
    );

    const esToken = await signJwt(
      { alg: "ES256", typ: "JWT", kid: "ec-1" },
      {
        iss: ISSUER,
        sub: "user-ec",
        aud: ["other-aud", CLIENT_ID],
        exp: now + 300,
        iat: now,
      },
      ec.privateKey,
      "ES256",
    );

    let fetchCount = 0;
    const jwksCache = new JwksCache({
      jwksUri: `${ISSUER}/protocol/openid-connect/certs`,
      fetch: async () => {
        fetchCount++;
        return new Response(JSON.stringify({ keys: [rsa.jwk, ec.jwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });

    const verifiedRs = await verifyJwt(rsToken, {
      expectedIssuer: ISSUER,
      expectedAudience: CLIENT_ID,
      expectedNonce: "nonce-123",
      jwksCache,
      nowSeconds: now,
    });
    assert.equal(verifiedRs.payload.sub, "user-rsa");

    const verifiedEs = await verifyJwt(esToken, {
      expectedIssuer: ISSUER,
      expectedAudience: CLIENT_ID,
      jwksCache,
      nowSeconds: now,
    });
    assert.equal(verifiedEs.payload.sub, "user-ec");
    assert.equal(fetchCount, 1);
  });

  it("rejects tampered signature, wrong iss, wrong aud, expired exp, future nbf, alg=none, unknown kid, and wrong nonce", async () => {
    const rsa = await generateRsaTestKey("rsa-1");
    const jwks = { keys: [rsa.jwk] };
    const now = 1_700_000_000;

    const validToken = await signJwt(
      { alg: "RS256", typ: "JWT", kid: "rsa-1" },
      { iss: ISSUER, sub: "u1", aud: CLIENT_ID, exp: now + 300, iat: now, nonce: "good-nonce" },
      rsa.privateKey,
      "RS256",
    );

    // 1. Tampered payload with original signature
    const parts = validToken.split(".");
    const tamperedPayload = base64UrlEncodeString(
      JSON.stringify({ iss: ISSUER, sub: "admin", aud: CLIENT_ID, exp: now + 300, iat: now }),
    );
    const tamperedToken = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
    await assert.rejects(
      () =>
        verifyJwt(tamperedToken, {
          expectedIssuer: ISSUER,
          expectedAudience: CLIENT_ID,
          jwks,
          nowSeconds: now,
        }),
      (err) => err instanceof JwtVerificationError && err.code === "INVALID_SIGNATURE",
    );

    // 2. Wrong issuer
    const wrongIssToken = await signJwt(
      { alg: "RS256", kid: "rsa-1" },
      { iss: "https://evil.example.com/realms/acme", sub: "u1", aud: CLIENT_ID, exp: now + 300 },
      rsa.privateKey,
      "RS256",
    );
    await assert.rejects(
      () =>
        verifyJwt(wrongIssToken, {
          expectedIssuer: ISSUER,
          expectedAudience: CLIENT_ID,
          jwks,
          nowSeconds: now,
        }),
      (err) => err instanceof JwtVerificationError && err.code === "INVALID_ISSUER",
    );

    // 3. Wrong audience
    const wrongAudToken = await signJwt(
      { alg: "RS256", kid: "rsa-1" },
      { iss: ISSUER, sub: "u1", aud: "different-client", exp: now + 300 },
      rsa.privateKey,
      "RS256",
    );
    await assert.rejects(
      () =>
        verifyJwt(wrongAudToken, {
          expectedIssuer: ISSUER,
          expectedAudience: CLIENT_ID,
          jwks,
          nowSeconds: now,
        }),
      (err) => err instanceof JwtVerificationError && err.code === "INVALID_AUDIENCE",
    );

    // 4. Expired token
    const expiredToken = await signJwt(
      { alg: "RS256", kid: "rsa-1" },
      { iss: ISSUER, sub: "u1", aud: CLIENT_ID, exp: now - 120 },
      rsa.privateKey,
      "RS256",
    );
    await assert.rejects(
      () =>
        verifyJwt(expiredToken, {
          expectedIssuer: ISSUER,
          expectedAudience: CLIENT_ID,
          jwks,
          nowSeconds: now,
        }),
      (err) => err instanceof JwtVerificationError && err.code === "TOKEN_EXPIRED",
    );

    // 5. Future nbf
    const futureNbfToken = await signJwt(
      { alg: "RS256", kid: "rsa-1" },
      { iss: ISSUER, sub: "u1", aud: CLIENT_ID, exp: now + 600, nbf: now + 300 },
      rsa.privateKey,
      "RS256",
    );
    await assert.rejects(
      () =>
        verifyJwt(futureNbfToken, {
          expectedIssuer: ISSUER,
          expectedAudience: CLIENT_ID,
          jwks,
          nowSeconds: now,
        }),
      (err) => err instanceof JwtVerificationError && err.code === "TOKEN_NOT_YET_VALID",
    );

    // 6. alg: "none"
    const algNoneToken = `${base64UrlEncodeString(JSON.stringify({ alg: "none", typ: "JWT" }))}.${parts[1]}.sig`;
    const safeRes = await verifyJwtSafe(algNoneToken, {
      expectedIssuer: ISSUER,
      expectedAudience: CLIENT_ID,
      jwks,
      nowSeconds: now,
    });
    assert.equal(safeRes.valid, false);
    assert.equal(safeRes.code, "UNSUPPORTED_ALG");

    // 7. Unknown kid
    const unknownKidToken = await signJwt(
      { alg: "RS256", kid: "missing-kid" },
      { iss: ISSUER, sub: "u1", aud: CLIENT_ID, exp: now + 300 },
      rsa.privateKey,
      "RS256",
    );
    await assert.rejects(
      () =>
        verifyJwt(unknownKidToken, {
          expectedIssuer: ISSUER,
          expectedAudience: CLIENT_ID,
          jwks,
          nowSeconds: now,
        }),
      (err) => err instanceof JwtVerificationError && err.code === "KEY_NOT_FOUND",
    );

    // 8. Wrong nonce
    await assert.rejects(
      () =>
        verifyJwt(validToken, {
          expectedIssuer: ISSUER,
          expectedAudience: CLIENT_ID,
          expectedNonce: "wrong-nonce",
          jwks,
          nowSeconds: now,
        }),
      (err) => err instanceof JwtVerificationError && err.code === "INVALID_NONCE",
    );
  });
});

describe("Next.js App Router middleware & server session helpers", () => {
  it("verifies server session from cookie store and rejects invalid tokens", async () => {
    const rsa = await generateRsaTestKey("rsa-next");
    const now = 1_700_000_000;
    const token = await signJwt(
      { alg: "RS256", kid: "rsa-next" },
      {
        iss: ISSUER,
        sub: "user-42",
        aud: CLIENT_ID,
        exp: now + 300,
        email: "dev@example.com",
        org_id: "org-root",
        realm_access: { roles: ["org_admin", "member"] },
      },
      rsa.privateKey,
      "RS256",
    );

    const session = await getServerSession({
      issuer: ISSUER,
      audience: CLIENT_ID,
      jwks: { keys: [rsa.jwk] },
      nowSeconds: now,
      cookies: {
        get: (name) => (name === "isauthrisk_access_token" ? { value: token } : undefined),
      },
    });
    assert.ok(session);
    assert.equal(session.sub, "user-42");
    assert.equal(session.email, "dev@example.com");
    assert.equal(session.organization, "org-root");
    assert.deepEqual(session.roles, ["org_admin", "member"]);

    const invalidSession = await getServerSession({
      issuer: ISSUER,
      audience: CLIENT_ID,
      jwks: { keys: [rsa.jwk] },
      nowSeconds: now + 600,
      token,
    });
    assert.equal(invalidSession, null);
  });

  it("enforces auth, strips spoofed identity headers, and handles browser redirect vs API 401/403", async () => {
    const ec = await generateEcTestKey("ec-next");
    const now = 1_700_000_000;
    const validToken = await signJwt(
      { alg: "ES256", kid: "ec-next" },
      {
        iss: ISSUER,
        sub: "real-user",
        aud: CLIENT_ID,
        exp: now + 300,
        org_id: "org-alpha",
        realm_access: { roles: ["admin"] },
      },
      ec.privateKey,
      "ES256",
    );

    const middleware = createAuthMiddleware({
      issuer: ISSUER,
      audience: CLIENT_ID,
      jwks: { keys: [ec.jwk] },
      nowSeconds: now,
      protectedPaths: ["/dashboard", "/api/private"],
      publicPaths: ["/login", "/api/auth"],
      requiredRoles: ["admin"],
    });

    // Unauthenticated browser request -> 302 redirect to /login?next=...
    const unauthBrowser = await middleware(new Request("https://app.example.com/dashboard/settings"));
    assert.equal(unauthBrowser.allowed, false);
    assert.equal(unauthBrowser.response?.status, 302);
    assert.equal(
      unauthBrowser.response?.headers.get("location"),
      "https://app.example.com/login?next=%2Fdashboard%2Fsettings",
    );

    // Unauthenticated API request -> 401 JSON
    const unauthApi = await middleware(new Request("https://app.example.com/api/private/data"));
    assert.equal(unauthApi.allowed, false);
    assert.equal(unauthApi.response?.status, 401);

    // Authenticated request with spoofed x-isauthrisk-sub header -> stripped and replaced
    const authed = await middleware(
      new Request("https://app.example.com/dashboard", {
        headers: {
          cookie: `isauthrisk_access_token=${encodeURIComponent(validToken)}`,
          "x-isauthrisk-sub": "spoofed-superuser",
        },
      }),
    );
    assert.equal(authed.allowed, true);
    assert.equal(authed.response, null);
    assert.equal(authed.requestHeaders.get("x-isauthrisk-sub"), "real-user");
    assert.equal(authed.requestHeaders.get("x-isauthrisk-org"), "org-alpha");

    // Cookie header builders
    const setCookie = buildSessionCookieHeader("tok-val", undefined, { maxAgeSeconds: 3600 });
    assert.ok(setCookie.includes("HttpOnly"));
    assert.ok(setCookie.includes("Secure"));
    assert.ok(setCookie.includes("SameSite=Lax"));
    const clearCookie = buildClearSessionCookieHeader();
    assert.ok(clearCookie.includes("Max-Age=0"));
  });
});
