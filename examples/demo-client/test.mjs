import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { after, before, describe, test } from "node:test";
import {
  base64UrlDecode,
  base64UrlEncode,
  createDpopProof,
  createPkcePair,
  decodeJwtUnverified,
  generateDpopKeypair,
  sha256Base64Url,
  verifyLogoutToken,
  verifyRs256Jwt,
} from "./oidc.mjs";
import { createDemoClientServer } from "./server.mjs";

const { publicKey: rsaPub, privateKey: rsaPriv } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
});
const rsaJwk = { ...rsaPub.export({ format: "jwk" }), kid: "test-kid-1", use: "sig", alg: "RS256" };
const jwks = { keys: [rsaJwk] };
const REALM_ID = "11111111-1111-1111-1111-111111111111";
const CLIENT_ID = "demo-test-client";
const CLIENT_SECRET = "demo-test-secret-for-unit-tests-only";
const ISSUER = `https://issuer.example.test/realms/${REALM_ID}`;

function signRs256(header, payload, key = rsaPriv) {
  const input = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(payload))}`;
  const sig = crypto.sign("RSA-SHA256", Buffer.from(input), key);
  return `${input}.${base64UrlEncode(sig)}`;
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

describe("oidc helpers", () => {
  test("createPkcePair generates valid S256 verifier/challenge", () => {
    const pkce = createPkcePair();
    assert.equal(pkce.challenge, sha256Base64Url(pkce.verifier));
    assert.ok(pkce.state.length >= 24);
    assert.ok(pkce.nonce.length >= 24);
  });

  test("verifyRs256Jwt accepts valid token and rejects bad nonce/iss/aud/exp/signature", () => {
    const now = nowSec();
    const token = signRs256(
      { alg: "RS256", typ: "JWT", kid: "test-kid-1" },
      { iss: ISSUER, aud: CLIENT_ID, sub: "user-1", iat: now, exp: now + 300, nonce: "abc123", sid: "sid-1" },
    );
    const ok = verifyRs256Jwt({
      token,
      jwks,
      expectedIssuer: ISSUER,
      expectedAudience: CLIENT_ID,
      expectedNonce: "abc123",
      requireNonce: true,
      nowSeconds: now,
    });
    assert.equal(ok.valid, true);

    assert.equal(
      verifyRs256Jwt({ token, jwks, expectedIssuer: ISSUER, expectedAudience: CLIENT_ID, expectedNonce: "wrong", nowSeconds: now }).valid,
      false,
    );
    assert.equal(
      verifyRs256Jwt({ token, jwks, expectedIssuer: "https://other.example", expectedAudience: CLIENT_ID, expectedNonce: "abc123", nowSeconds: now }).valid,
      false,
    );
    assert.equal(
      verifyRs256Jwt({ token, jwks, expectedIssuer: ISSUER, expectedAudience: "other-client", expectedNonce: "abc123", nowSeconds: now }).valid,
      false,
    );
    assert.equal(
      verifyRs256Jwt({ token, jwks, expectedIssuer: ISSUER, expectedAudience: CLIENT_ID, expectedNonce: "abc123", nowSeconds: now + 1000 }).valid,
      false,
    );

    const { privateKey: wrongPriv } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const badSig = signRs256(
      { alg: "RS256", typ: "JWT", kid: "test-kid-1" },
      { iss: ISSUER, aud: CLIENT_ID, sub: "user-1", iat: now, exp: now + 300, nonce: "abc123" },
      wrongPriv,
    );
    assert.equal(
      verifyRs256Jwt({ token: badSig, jwks, expectedIssuer: ISSUER, expectedAudience: CLIENT_ID, expectedNonce: "abc123", nowSeconds: now }).valid,
      false,
    );
  });

  test("createDpopProof produces verifiable ES256 proof with ath", () => {
    const keypair = generateDpopKeypair();
    const proof = createDpopProof({
      keypair,
      method: "GET",
      htu: `${ISSUER}/protocol/openid-connect/userinfo`,
      accessToken: "access-token-sample",
    });
    const decoded = decodeJwtUnverified(proof);
    assert.equal(decoded.header.typ, "dpop+jwt");
    assert.equal(decoded.header.alg, "ES256");
    assert.equal(decoded.payload.htm, "GET");
    assert.equal(decoded.payload.htu, `${ISSUER}/protocol/openid-connect/userinfo`);
    assert.equal(decoded.payload.ath, sha256Base64Url("access-token-sample"));
    const verified = crypto.verify(
      "sha256",
      Buffer.from(decoded.signingInput),
      { key: keypair.publicKey, dsaEncoding: "ieee-p1363" },
      base64UrlDecode(decoded.signature),
    );
    assert.equal(verified, true);
  });

  test("verifyLogoutToken enforces logout+jwt, event, and rejects nonce", () => {
    const now = nowSec();
    const valid = signRs256(
      { alg: "RS256", typ: "logout+jwt", kid: "test-kid-1" },
      {
        iss: ISSUER,
        aud: CLIENT_ID,
        sub: "user-1",
        sid: "sid-1",
        jti: "jti-1",
        iat: now,
        exp: now + 120,
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      },
    );
    assert.equal(
      verifyLogoutToken({ token: valid, jwks, expectedIssuer: ISSUER, expectedAudience: CLIENT_ID, nowSeconds: now }).valid,
      true,
    );

    const withNonce = signRs256(
      { alg: "RS256", typ: "logout+jwt", kid: "test-kid-1" },
      {
        iss: ISSUER,
        aud: CLIENT_ID,
        sub: "user-1",
        sid: "sid-1",
        jti: "jti-2",
        iat: now,
        exp: now + 120,
        nonce: "forbidden",
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      },
    );
    assert.equal(
      verifyLogoutToken({ token: withNonce, jwks, expectedIssuer: ISSUER, expectedAudience: CLIENT_ID, nowSeconds: now }).valid,
      false,
    );
  });
});

describe("demo client server end-to-end", () => {
  let mockServer;
  let mockUrl;
  let demoApp;
  let demoUrl;
  let lastPar = null;
  let lastTokenDpop = null;
  let refreshCounter = 0;
  let storedCode = null;
  let revoked = new Set();

  before(async () => {
    mockServer = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      const send = (status, obj) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(obj));
      };
      const readForm = async () => {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
      };

      if (url.pathname === "/health") return send(200, { status: "ok" });
      if (url.pathname === `/realms/${REALM_ID}/.well-known/openid-configuration`) {
        return send(200, {
          issuer: ISSUER,
          authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth`,
          token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
          userinfo_endpoint: `${ISSUER}/protocol/openid-connect/userinfo`,
          jwks_uri: `${ISSUER}/protocol/openid-connect/certs`,
          pushed_authorization_request_endpoint: `${ISSUER}/protocol/openid-connect/ext/par/request`,
          device_authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth/device`,
          revocation_endpoint: `${ISSUER}/protocol/openid-connect/revoke`,
          introspection_endpoint: `${ISSUER}/protocol/openid-connect/token/introspect`,
          backchannel_logout_supported: true,
          request_parameter_supported: true,
          dpop_signing_alg_values_supported: ["ES256"],
        });
      }
      if (url.pathname === `/realms/${REALM_ID}/protocol/openid-connect/certs`) {
        return send(200, jwks);
      }
      if (url.pathname === `/realms/${REALM_ID}/protocol/openid-connect/ext/par/request`) {
        lastPar = await readForm();
        storedCode = {
          code: "code-123",
          challenge: lastPar.get("code_challenge"),
          nonce: lastPar.get("nonce"),
          state: lastPar.get("state"),
          dpopJkt: lastPar.get("dpop_jkt"),
        };
        return send(201, { request_uri: "urn:ietf:params:oauth:request_uri:test-1", expires_in: 300 });
      }
      if (url.pathname === `/realms/${REALM_ID}/protocol/openid-connect/token`) {
        const form = await readForm();
        lastTokenDpop = req.headers.dpop ?? null;
        const basic = req.headers.authorization;
        assert.equal(basic, `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64")}`);
        const grant = form.get("grant_type");
        const now = nowSec();
        if (grant === "authorization_code") {
          assert.equal(form.get("code"), storedCode.code);
          assert.equal(sha256Base64Url(form.get("code_verifier")), storedCode.challenge);
          const idToken = signRs256(
            { alg: "RS256", typ: "JWT", kid: "test-kid-1" },
            { iss: ISSUER, aud: CLIENT_ID, sub: "user-42", sid: "sid-42", iat: now, exp: now + 300, nonce: storedCode.nonce },
          );
          return send(200, {
            access_token: "at-initial-token",
            refresh_token: "rt-1",
            id_token: idToken,
            token_type: storedCode.dpopJkt ? "DPoP" : "Bearer",
            scope: "openid profile email",
            expires_in: 300,
          });
        }
        if (grant === "refresh_token") {
          refreshCounter += 1;
          return send(200, {
            access_token: `at-rotated-${refreshCounter}`,
            refresh_token: `rt-${refreshCounter + 1}`,
            token_type: "DPoP",
            scope: "openid profile email",
            expires_in: 300,
          });
        }
        if (grant === "client_credentials") {
          return send(200, {
            access_token: "m2m-token-1",
            token_type: "Bearer",
            scope: "read",
            expires_in: 300,
          });
        }
        if (grant === "urn:ietf:params:oauth:grant-type:device_code") {
          const idToken = signRs256(
            { alg: "RS256", typ: "JWT", kid: "test-kid-1" },
            { iss: ISSUER, aud: CLIENT_ID, sub: "user-device", sid: "sid-dev", iat: now, exp: now + 300 },
          );
          return send(200, {
            access_token: "at-device",
            id_token: idToken,
            token_type: "Bearer",
            scope: "openid",
            expires_in: 300,
          });
        }
      }
      if (url.pathname === `/realms/${REALM_ID}/protocol/openid-connect/userinfo`) {
        assert.ok(req.headers.authorization?.startsWith("DPoP "));
        assert.ok(req.headers.dpop);
        const decoded = decodeJwtUnverified(req.headers.dpop);
        assert.equal(decoded.payload.htu, `${ISSUER}/protocol/openid-connect/userinfo`);
        assert.equal(decoded.payload.ath, sha256Base64Url(req.headers.authorization.slice(5)));
        return send(200, { sub: "user-42", email: "user@example.test" });
      }
      if (url.pathname === `/realms/${REALM_ID}/protocol/openid-connect/token/introspect`) {
        const form = await readForm();
        const tok = form.get("token");
        return send(200, { active: !revoked.has(tok), sub: "user-42" });
      }
      if (url.pathname === `/realms/${REALM_ID}/protocol/openid-connect/revoke`) {
        const form = await readForm();
        revoked.add(form.get("token"));
        res.writeHead(200);
        return res.end();
      }
      if (url.pathname === `/realms/${REALM_ID}/protocol/openid-connect/auth/device`) {
        return send(200, {
          device_code: "dev-secret-code",
          user_code: "ABCD-EFGH",
          verification_uri: `${ISSUER}/device`,
          verification_uri_complete: `${ISSUER}/device?user_code=ABCD-EFGH`,
          interval: 5,
          expires_in: 600,
        });
      }
      send(404, { error: "not_found" });
    });
    await new Promise((r) => mockServer.listen(0, "127.0.0.1", r));
    mockUrl = `http://127.0.0.1:${mockServer.address().port}`;

    demoApp = createDemoClientServer({
      port: 0,
      baseUrl: mockUrl,
      browserUrl: mockUrl,
      realmId: REALM_ID,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      redirectUri: "http://127.0.0.1:4000/callback",
      postLogoutRedirectUri: "http://127.0.0.1:4000/",
    });
    const addr = await demoApp.listen(0, "127.0.0.1");
    demoUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await demoApp.close();
    await new Promise((r) => mockServer.close(r));
  });

  test("rejects state-changing API POST without CSRF header", async () => {
    const r = await fetch(`${demoUrl}/api/check/discovery`, { method: "POST" });
    assert.equal(r.status, 403);
  });

  test("runs discovery, PAR+DPoP+PKCE login, userinfo, refresh, introspect, revoke, BCL, M2M, and device flow", async () => {
    // Bootstrap cookies via GET /
    const home = await fetch(`${demoUrl}/`);
    assert.equal(home.status, 200);
    const setCookies = home.headers.getSetCookie();
    const cookieJar = setCookies.map((c) => c.split(";")[0]).join("; ");
    const csrf = setCookies
      .find((c) => c.startsWith("isauthrisk_demo_csrf="))
      .split(";")[0]
      .split("=")[1];
    const postHeaders = {
      Cookie: cookieJar,
      "X-Demo-Csrf": csrf,
      "Content-Type": "application/json",
    };

    // Discovery
    const discRes = await fetch(`${demoUrl}/api/check/discovery`, { method: "POST", headers: postHeaders });
    assert.equal(discRes.status, 200);
    const disc = await discRes.json();
    assert.equal(disc.healthOk, true);
    assert.equal(disc.keyCount, 1);
    assert.equal(disc.features.par, true);
    assert.equal(disc.features.dpop, true);

    // Start PAR + DPoP + PKCE login
    const loginRes = await fetch(`${demoUrl}/login?par=1&dpop=1`, {
      headers: { Cookie: cookieJar },
      redirect: "manual",
    });
    assert.equal(loginRes.status, 302);
    const loc = new URL(loginRes.headers.get("location"));
    assert.equal(loc.searchParams.get("client_id"), CLIENT_ID);
    assert.equal(loc.searchParams.get("request_uri"), "urn:ietf:params:oauth:request_uri:test-1");
    assert.ok(lastPar.get("dpop_jkt"));

    // Negative: wrong state rejected
    const badCb = await fetch(`${demoUrl}/callback?code=code-123&state=wrong`, {
      headers: { Cookie: cookieJar },
      redirect: "manual",
    });
    assert.equal(badCb.status, 400);

    // Positive: valid callback
    const cbRes = await fetch(
      `${demoUrl}/callback?code=${storedCode.code}&state=${encodeURIComponent(storedCode.state)}`,
      { headers: { Cookie: cookieJar }, redirect: "manual" },
    );
    assert.equal(cbRes.status, 302);
    assert.ok(lastTokenDpop);
    const tokenDpopDecoded = decodeJwtUnverified(lastTokenDpop);
    assert.equal(tokenDpopDecoded.payload.htu, `${ISSUER}/protocol/openid-connect/token`);

    // State reflects verified ID token without exposing client_secret
    const stateRes = await fetch(`${demoUrl}/api/state`, { headers: { Cookie: cookieJar } });
    const state = await stateRes.json();
    assert.equal(state.config.hasClientSecret, true);
    assert.equal("clientSecret" in state.config, false);
    assert.equal(state.session.idTokenValid, true);
    assert.equal(state.session.parUsed, true);
    assert.equal(state.session.dpopEnabled, true);

    // UserInfo with DPoP
    const uiRes = await fetch(`${demoUrl}/api/check/userinfo`, { method: "POST", headers: postHeaders });
    assert.equal(uiRes.status, 200);
    const ui = await uiRes.json();
    assert.equal(ui.body.sub, "user-42");

    // Refresh rotation
    const refRes = await fetch(`${demoUrl}/api/check/refresh`, { method: "POST", headers: postHeaders });
    assert.equal(refRes.status, 200);
    const ref = await refRes.json();
    assert.equal(ref.rotated, true);

    // Introspect active -> revoke -> introspect inactive
    const i1 = await (
      await fetch(`${demoUrl}/api/check/introspect`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ tokenKind: "access" }),
      })
    ).json();
    assert.equal(i1.body.active, true);

    const rev = await fetch(`${demoUrl}/api/check/revoke`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ tokenKind: "access" }),
    });
    assert.equal(rev.status, 200);

    const i2 = await (
      await fetch(`${demoUrl}/api/check/introspect`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ tokenKind: "access" }),
      })
    ).json();
    assert.equal(i2.body.active, false);

    // Client credentials
    const cc = await fetch(`${demoUrl}/api/check/client-credentials`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ scope: "read" }),
    });
    assert.equal(cc.status, 200);

    // Back-channel logout negative (with nonce) -> 400
    const now = nowSec();
    const badBcl = signRs256(
      { alg: "RS256", typ: "logout+jwt", kid: "test-kid-1" },
      {
        iss: ISSUER,
        aud: CLIENT_ID,
        sub: "user-42",
        sid: "sid-42",
        jti: "bcl-bad",
        iat: now,
        exp: now + 120,
        nonce: "nope",
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      },
    );
    const badBclRes = await fetch(`${demoUrl}/backchannel-logout`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: badBcl }),
    });
    assert.equal(badBclRes.status, 400);

    // Back-channel logout positive -> 200 and revokes matching session
    const goodBcl = signRs256(
      { alg: "RS256", typ: "logout+jwt", kid: "test-kid-1" },
      {
        iss: ISSUER,
        aud: CLIENT_ID,
        sub: "user-42",
        sid: "sid-42",
        jti: "bcl-good",
        iat: now,
        exp: now + 120,
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      },
    );
    const goodBclRes = await fetch(`${demoUrl}/backchannel-logout`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: goodBcl }),
    });
    assert.equal(goodBclRes.status, 200);
    assert.equal((await goodBclRes.json()).revokedSessions, 1);

    // Device flow start + poll
    const ds = await fetch(`${demoUrl}/api/device/start`, { method: "POST", headers: postHeaders });
    assert.equal(ds.status, 200);
    const dsBody = await ds.json();
    assert.equal(dsBody.userCode, "ABCD-EFGH");
    assert.equal("deviceCode" in dsBody, false);

    const dp = await fetch(`${demoUrl}/api/device/poll`, { method: "POST", headers: postHeaders });
    assert.equal(dp.status, 200);
    assert.equal((await dp.json()).status, "approved");

    // RP-initiated logout redirects with id_token_hint
    const lo = await fetch(`${demoUrl}/logout`, { headers: { Cookie: cookieJar }, redirect: "manual" });
    assert.equal(lo.status, 302);
    const loUrl = new URL(lo.headers.get("location"));
    assert.equal(loUrl.pathname, `/realms/${REALM_ID}/protocol/openid-connect/logout`);
    assert.ok(loUrl.searchParams.get("id_token_hint"));
  });
});
