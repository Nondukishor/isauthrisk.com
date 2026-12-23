import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildClientAuth,
  createDpopProof,
  createPkcePair,
  decodeJwtUnverified,
  fingerprint,
  generateDpopKeypair,
  parseCookies,
  timingSafeEqualStr,
  validateHttpUrl,
  verifyLogoutToken,
  verifyRs256Jwt,
} from "./oidc.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STATIC = {
  "/": { file: "ui.html", type: "text/html; charset=utf-8" },
  "/app.js": { file: "app.js", type: "application/javascript; charset=utf-8" },
  "/style.css": { file: "style.css", type: "text/css; charset=utf-8" },
};

const SESSION_COOKIE = "isauthrisk_demo_sid";
const CSRF_COOKIE = "isauthrisk_demo_csrf";

function securityHeaders(extra = {}) {
  return {
    "Content-Security-Policy":
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self' http: https:; frame-ancestors 'none'; base-uri 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    ...extra,
  };
}

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body, null, 2);
  res.writeHead(status, securityHeaders({ "Content-Type": "application/json; charset=utf-8", ...extraHeaders }));
  res.end(payload);
}

function sendText(res, status, text, type = "text/plain; charset=utf-8", extraHeaders = {}) {
  res.writeHead(status, securityHeaders({ "Content-Type": type, ...extraHeaders }));
  res.end(text);
}

async function readBody(req, maxBytes = 64 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw new Error("Request body too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function readJsonBody(req) {
  const raw = await readBody(req);
  if (!raw.trim()) return {};
  return JSON.parse(raw);
}

function cookieHeader(name, value, { httpOnly = true, maxAge = 3600 } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/", "SameSite=Lax", `Max-Age=${maxAge}`];
  if (httpOnly) parts.push("HttpOnly");
  return parts.join("; ");
}

export function createDemoClientServer(overrides = {}) {
  const port = Number(overrides.port ?? process.env.PORT ?? 4000);
  const bindHost = overrides.bindHost ?? process.env.BIND_HOST ?? "127.0.0.1";
  const defaultOrigin = `http://127.0.0.1:${port}`;

  const config = {
    baseUrl: (overrides.baseUrl ?? process.env.ISAUTHRISK_BASE_URL ?? "http://127.0.0.1:8080").replace(/\/+$/, ""),
    browserUrl: (
      overrides.browserUrl ??
      process.env.ISAUTHRISK_BROWSER_URL ??
      process.env.ISAUTHRISK_BASE_URL ??
      "http://127.0.0.1:8080"
    ).replace(/\/+$/, ""),
    realmId: overrides.realmId ?? process.env.ISAUTHRISK_REALM_ID ?? "",
    clientId: overrides.clientId ?? process.env.ISAUTHRISK_CLIENT_ID ?? "",
    clientSecret: overrides.clientSecret ?? process.env.ISAUTHRISK_CLIENT_SECRET ?? "",
    authMethod: overrides.authMethod ?? process.env.ISAUTHRISK_CLIENT_AUTH_METHOD ?? "client_secret_basic",
    expectedIssuer: (overrides.expectedIssuer ?? process.env.ISAUTHRISK_ISSUER ?? "").replace(/\/+$/, ""),
    redirectUri: overrides.redirectUri ?? process.env.ISAUTHRISK_REDIRECT_URI ?? `${defaultOrigin}/callback`,
    postLogoutRedirectUri:
      overrides.postLogoutRedirectUri ?? process.env.ISAUTHRISK_POST_LOGOUT_REDIRECT_URI ?? `${defaultOrigin}/`,
    scopes: overrides.scopes ?? process.env.ISAUTHRISK_SCOPES ?? "openid profile email",
    usePar: Boolean(overrides.usePar ?? process.env.ISAUTHRISK_USE_PAR === "true"),
    useDpop: Boolean(overrides.useDpop ?? process.env.ISAUTHRISK_USE_DPOP === "true"),
  };

  // In-memory state only (never written to disk).
  const sessions = new Map();
  const pendingAuth = new Map();
  const backchannelEvents = [];
  const activityLog = [];

  function recordActivity(entry) {
    activityLog.unshift({
      at: new Date().toISOString(),
      ...entry,
    });
    if (activityLog.length > 30) activityLog.length = 30;
  }

  function publicConfig() {
    return {
      baseUrl: config.baseUrl,
      browserUrl: config.browserUrl,
      realmId: config.realmId,
      clientId: config.clientId,
      hasClientSecret: config.clientSecret.length > 0,
      authMethod: config.authMethod,
      expectedIssuer: config.expectedIssuer,
      redirectUri: config.redirectUri,
      postLogoutRedirectUri: config.postLogoutRedirectUri,
      scopes: config.scopes,
      usePar: config.usePar,
      useDpop: config.useDpop,
    };
  }

  function ensureRealmConfigured() {
    if (!config.baseUrl) throw new Error("BASE_URL is not configured");
    if (!config.realmId) throw new Error("Realm ID is not configured");
  }

  function realmBaseUrl() {
    ensureRealmConfigured();
    return `${config.baseUrl}/realms/${encodeURIComponent(config.realmId)}`;
  }

  function realmBrowserUrl() {
    ensureRealmConfigured();
    const base = config.browserUrl || config.baseUrl;
    return `${base}/realms/${encodeURIComponent(config.realmId)}`;
  }

  async function fetchJson(url, options = {}) {
    const res = await fetch(url, { ...options, redirect: "manual" });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { ok: res.ok, status: res.status, headers: res.headers, text, json };
  }

  async function loadDiscoveryAndJwks() {
    const base = realmBaseUrl();
    const discoveryUrl = `${base}/.well-known/openid-configuration`;
    const jwksUrl = `${base}/protocol/openid-connect/certs`;
    const [disc, jwks] = await Promise.all([fetchJson(discoveryUrl), fetchJson(jwksUrl)]);
    if (!disc.ok || !disc.json) {
      throw new Error(`Discovery failed (${disc.status}): ${disc.text.slice(0, 200)}`);
    }
    const issuer = config.expectedIssuer || disc.json.issuer;
    return { discoveryUrl, jwksUrl, discovery: disc.json, jwks: jwks.json, jwksStatus: jwks.status, issuer };
  }

  function getSessionContext(req, res, { create = false } = {}) {
    const cookies = parseCookies(req.headers.cookie);
    let sid = cookies[SESSION_COOKIE];
    let csrf = cookies[CSRF_COOKIE];
    const setCookies = [];
    if (!sid && create) {
      sid = crypto.randomBytes(24).toString("base64url");
      setCookies.push(cookieHeader(SESSION_COOKIE, sid, { httpOnly: true }));
    }
    if (!csrf && create) {
      csrf = crypto.randomBytes(24).toString("base64url");
      setCookies.push(cookieHeader(CSRF_COOKIE, csrf, { httpOnly: false }));
    }
    if (setCookies.length > 0 && res) {
      res.setHeader("Set-Cookie", setCookies);
    }
    return { sid, csrf, session: sid ? sessions.get(sid) ?? null : null };
  }

  function requireCsrf(req) {
    const cookies = parseCookies(req.headers.cookie);
    const cookieToken = cookies[CSRF_COOKIE];
    const headerToken = req.headers["x-demo-csrf"];
    if (!cookieToken || typeof headerToken !== "string") return false;
    return timingSafeEqualStr(cookieToken, headerToken);
  }

  function summarizeSession(session) {
    if (!session) return null;
    const accessDecoded = session.accessToken ? decodeJwtUnverified(session.accessToken) : null;
    return {
      authenticatedAt: session.authenticatedAt,
      tokenType: session.tokenType,
      scope: session.scope,
      expiresIn: session.expiresIn,
      dpopEnabled: Boolean(session.dpopKeypair),
      dpopJkt: session.dpopKeypair?.jkt ?? null,
      parUsed: Boolean(session.parUsed),
      idTokenChecks: session.idTokenVerification?.checks ?? [],
      idTokenValid: Boolean(session.idTokenVerification?.valid),
      idTokenHeader: session.idTokenVerification?.header ?? null,
      idTokenClaims: session.idTokenVerification?.payload ?? null,
      accessToken: fingerprint(session.accessToken),
      accessTokenJwtClaims: accessDecoded?.payload ?? null,
      refreshToken: fingerprint(session.refreshToken),
      userInfo: session.userInfo ?? null,
      lastResult: session.lastResult ?? null,
    };
  }

  function prunePending() {
    const cutoff = Date.now() - 10 * 60 * 1000;
    for (const [k, v] of pendingAuth.entries()) {
      if (v.createdAt < cutoff) pendingAuth.delete(k);
    }
  }

  function endpointHtu(issuer, suffix) {
    return `${issuer.replace(/\/+$/, "")}/protocol/openid-connect/${suffix}`;
  }

  async function handleRequest(req, res) {
    const reqUrl = new URL(req.url || "/", `http://${req.headers.host || `127.0.0.1:${port}`}`);
    const pathname = reqUrl.pathname;
    const method = req.method || "GET";

    try {
      // Static assets
      if (method === "GET" && STATIC[pathname]) {
        const asset = STATIC[pathname];
        if (pathname === "/") {
          getSessionContext(req, res, { create: true });
        }
        const content = fs.readFileSync(path.join(__dirname, asset.file));
        return sendText(res, 200, content, asset.type);
      }

      if (method === "GET" && pathname === "/health") {
        return sendJson(res, 200, { ok: true });
      }

      if (method === "GET" && pathname === "/api/state") {
        const { session } = getSessionContext(req, res, { create: true });
        return sendJson(res, 200, {
          config: publicConfig(),
          session: summarizeSession(session),
          backchannelEvents,
          activityLog,
        });
      }

      // Back-Channel Logout receiver (OIDC BCL 1.0 §2.8, server-to-server, no CSRF cookie)
      if (method === "POST" && pathname === "/backchannel-logout") {
        const raw = await readBody(req);
        const form = new URLSearchParams(raw);
        const logoutToken = form.get("logout_token");
        if (!logoutToken) {
          backchannelEvents.unshift({
            at: new Date().toISOString(),
            valid: false,
            error: "missing logout_token",
          });
          if (backchannelEvents.length > 20) backchannelEvents.length = 20;
          return sendJson(res, 400, { error: "invalid_request", error_description: "missing logout_token" });
        }

        const { jwks, issuer } = await loadDiscoveryAndJwks();
        const verification = verifyLogoutToken({
          token: logoutToken,
          jwks,
          expectedIssuer: issuer,
          expectedAudience: config.clientId,
        });

        let revokedSessions = 0;
        if (verification.valid && verification.payload) {
          const { sid, sub } = verification.payload;
          for (const [key, sess] of sessions.entries()) {
            const claims = sess.idTokenVerification?.payload;
            if ((sid && claims?.sid === sid) || (!sid && sub && claims?.sub === sub)) {
              sessions.delete(key);
              revokedSessions += 1;
            }
          }
        }

        backchannelEvents.unshift({
          at: new Date().toISOString(),
          valid: verification.valid,
          checks: verification.checks,
          sub: verification.payload?.sub ?? null,
          sid: verification.payload?.sid ?? null,
          jti: verification.payload?.jti ?? null,
          revokedSessions,
        });
        if (backchannelEvents.length > 20) backchannelEvents.length = 20;
        recordActivity({
          flow: "backchannel_logout",
          ok: verification.valid,
          detail: verification.valid
            ? `Verified logout_token; revoked ${revokedSessions} session(s)`
            : "Rejected invalid logout_token",
        });

        return sendJson(
          res,
          verification.valid ? 200 : 400,
          verification.valid ? { status: "ok", revokedSessions } : { error: "invalid_request", checks: verification.checks },
        );
      }

      // All state-changing browser API calls require CSRF header matching cookie.
      if (pathname.startsWith("/api/") && method === "POST" && !requireCsrf(req)) {
        return sendJson(res, 403, { error: "csrf_invalid", message: "Missing or invalid X-Demo-Csrf header" });
      }

      if (method === "POST" && pathname === "/api/config") {
        const body = await readJsonBody(req);
        if (body.baseUrl !== undefined) config.baseUrl = validateHttpUrl(body.baseUrl, "Base URL");
        if (body.browserUrl !== undefined) {
          config.browserUrl = body.browserUrl.trim() ? validateHttpUrl(body.browserUrl, "Browser URL") : config.baseUrl;
        }
        if (body.realmId !== undefined) config.realmId = String(body.realmId).trim();
        if (body.clientId !== undefined) config.clientId = String(body.clientId).trim();
        if (body.clientSecret !== undefined && body.clientSecret !== "") {
          config.clientSecret = String(body.clientSecret);
        }
        if (body.clearClientSecret === true) config.clientSecret = "";
        if (body.authMethod === "client_secret_basic" || body.authMethod === "client_secret_post") {
          config.authMethod = body.authMethod;
        }
        if (body.expectedIssuer !== undefined) {
          config.expectedIssuer = body.expectedIssuer.trim()
            ? validateHttpUrl(body.expectedIssuer, "Expected issuer")
            : "";
        }
        if (body.redirectUri !== undefined) config.redirectUri = validateHttpUrl(body.redirectUri, "Redirect URI");
        if (body.postLogoutRedirectUri !== undefined) {
          config.postLogoutRedirectUri = validateHttpUrl(body.postLogoutRedirectUri, "Post-logout redirect URI");
        }
        if (body.scopes !== undefined) config.scopes = String(body.scopes).trim() || "openid";
        if (body.usePar !== undefined) config.usePar = Boolean(body.usePar);
        if (body.useDpop !== undefined) config.useDpop = Boolean(body.useDpop);

        recordActivity({ flow: "config", ok: true, detail: `Updated config for client ${config.clientId || "(unset)"}` });
        return sendJson(res, 200, { config: publicConfig() });
      }

      if (method === "POST" && pathname === "/api/check/discovery") {
        const health = await fetchJson(`${config.baseUrl}/health`);
        const info = await loadDiscoveryAndJwks();
        const result = {
          healthStatus: health.status,
          healthOk: health.ok,
          discoveryUrl: info.discoveryUrl,
          expectedIssuer: info.issuer,
          discoveryIssuer: info.discovery.issuer,
          jwksStatus: info.jwksStatus,
          keyCount: Array.isArray(info.jwks?.keys) ? info.jwks.keys.length : 0,
          kids: Array.isArray(info.jwks?.keys) ? info.jwks.keys.map((k) => k.kid).filter(Boolean) : [],
          features: {
            par: Boolean(info.discovery.pushed_authorization_request_endpoint),
            jar: Boolean(info.discovery.request_parameter_supported),
            dpop: Array.isArray(info.discovery.dpop_signing_alg_values_supported),
            device: Boolean(info.discovery.device_authorization_endpoint),
            backchannelLogout: Boolean(info.discovery.backchannel_logout_supported),
            dcr: Boolean(info.discovery.registration_endpoint),
          },
          discovery: info.discovery,
        };
        recordActivity({ flow: "discovery", ok: health.ok && info.jwksStatus === 200, detail: `Loaded ${result.keyCount} JWK(s)` });
        return sendJson(res, 200, result);
      }

      if (method === "GET" && pathname === "/login") {
        prunePending();
        if (!config.clientId) {
          return sendJson(res, 400, { error: "not_configured", message: "Set client_id before starting login." });
        }
        const { sid } = getSessionContext(req, res, { create: true });
        const pkce = createPkcePair();
        const dpopKeypair = config.useDpop ? generateDpopKeypair() : null;
        const usePar = reqUrl.searchParams.get("par") === "1" || config.usePar;
        const useDpop = reqUrl.searchParams.get("dpop") === "1" || config.useDpop;
        const activeDpop = useDpop ? dpopKeypair ?? generateDpopKeypair() : null;
        const prompt = reqUrl.searchParams.get("prompt") || undefined;
        const acrValues = reqUrl.searchParams.get("acr_values") || undefined;

        const info = await loadDiscoveryAndJwks();
        const authParams = new URLSearchParams({
          response_type: "code",
          client_id: config.clientId,
          redirect_uri: config.redirectUri,
          scope: config.scopes,
          state: pkce.state,
          nonce: pkce.nonce,
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
        });
        if (prompt) authParams.set("prompt", prompt);
        if (acrValues) authParams.set("acr_values", acrValues);
        if (activeDpop) authParams.set("dpop_jkt", activeDpop.jkt);

        let authorizeTarget = `${realmBrowserUrl()}/protocol/openid-connect/auth?${authParams.toString()}`;
        if (usePar) {
          const parUrl = `${realmBaseUrl()}/protocol/openid-connect/ext/par/request`;
          const parBody = new URLSearchParams(authParams);
          const parHeaders = {
            "Content-Type": "application/x-www-form-urlencoded",
            ...buildClientAuth(config, parBody),
          };
          const parRes = await fetchJson(parUrl, { method: "POST", headers: parHeaders, body: parBody });
          if (!parRes.ok || !parRes.json?.request_uri) {
            recordActivity({ flow: "par", ok: false, detail: `PAR failed (${parRes.status})` });
            return sendJson(res, 502, {
              error: "par_failed",
              status: parRes.status,
              body: parRes.json ?? parRes.text,
            });
          }
          const redir = new URLSearchParams({
            client_id: config.clientId,
            request_uri: parRes.json.request_uri,
          });
          authorizeTarget = `${realmBrowserUrl()}/protocol/openid-connect/auth?${redir.toString()}`;
          recordActivity({ flow: "par", ok: true, detail: "Created PAR request_uri" });
        }

        pendingAuth.set(pkce.state, {
          sid,
          verifier: pkce.verifier,
          nonce: pkce.nonce,
          dpopKeypair: activeDpop,
          parUsed: usePar,
          issuer: info.issuer,
          createdAt: Date.now(),
        });

        res.writeHead(302, securityHeaders({ Location: authorizeTarget }));
        return res.end();
      }

      if (method === "GET" && pathname === "/callback") {
        prunePending();
        const err = reqUrl.searchParams.get("error");
        const state = reqUrl.searchParams.get("state");
        const code = reqUrl.searchParams.get("code");
        const { sid } = getSessionContext(req, res, { create: true });

        if (err) {
          recordActivity({ flow: "auth_code", ok: false, detail: `IdP returned error=${err}` });
          res.writeHead(302, securityHeaders({ Location: `/?auth_error=${encodeURIComponent(err)}` }));
          return res.end();
        }
        if (!state || !code) {
          return sendJson(res, 400, { error: "invalid_callback", message: "Missing code or state" });
        }
        const pending = pendingAuth.get(state);
        pendingAuth.delete(state);
        if (!pending || !timingSafeEqualStr(pending.sid, sid)) {
          recordActivity({ flow: "auth_code", ok: false, detail: "State mismatch or expired login transaction" });
          return sendJson(res, 400, { error: "invalid_state", message: "State mismatch or session changed" });
        }

        const info = await loadDiscoveryAndJwks();
        const tokenUrl = `${realmBaseUrl()}/protocol/openid-connect/token`;
        const form = new URLSearchParams({
          grant_type: "authorization_code",
          redirect_uri: config.redirectUri,
          code,
          code_verifier: pending.verifier,
        });
        const headers = {
          "Content-Type": "application/x-www-form-urlencoded",
          ...buildClientAuth(config, form),
        };
        if (pending.dpopKeypair) {
          headers.DPoP = createDpopProof({
            keypair: pending.dpopKeypair,
            method: "POST",
            htu: endpointHtu(info.issuer, "token"),
          });
        }

        const tokenRes = await fetchJson(tokenUrl, { method: "POST", headers, body: form });
        if (!tokenRes.ok || !tokenRes.json?.access_token) {
          recordActivity({ flow: "token_exchange", ok: false, detail: `Token endpoint failed (${tokenRes.status})` });
          return sendJson(res, 502, {
            error: "token_exchange_failed",
            status: tokenRes.status,
            body: tokenRes.json ?? tokenRes.text,
          });
        }

        const idToken = tokenRes.json.id_token;
        const idTokenVerification = idToken
          ? verifyRs256Jwt({
              token: idToken,
              jwks: info.jwks,
              expectedIssuer: info.issuer,
              expectedAudience: config.clientId,
              expectedNonce: pending.nonce,
              requireNonce: true,
            })
          : { valid: false, checks: [{ name: "present", ok: false, detail: "id_token missing" }], header: null, payload: null };

        sessions.set(sid, {
          authenticatedAt: new Date().toISOString(),
          accessToken: tokenRes.json.access_token,
          refreshToken: tokenRes.json.refresh_token ?? null,
          idToken: idToken ?? null,
          tokenType: tokenRes.json.token_type ?? "Bearer",
          scope: tokenRes.json.scope ?? config.scopes,
          expiresIn: tokenRes.json.expires_in ?? null,
          dpopKeypair: pending.dpopKeypair,
          parUsed: pending.parUsed,
          idTokenVerification,
          issuer: info.issuer,
          userInfo: null,
          lastResult: null,
        });

        recordActivity({
          flow: "auth_code",
          ok: idTokenVerification.valid,
          detail: idTokenVerification.valid
            ? `Signed in (${pending.parUsed ? "PAR+" : ""}${pending.dpopKeypair ? "DPoP+" : ""}PKCE S256)`
            : "Signed in, ID token verification failed",
        });

        res.writeHead(302, securityHeaders({ Location: "/" }));
        return res.end();
      }

      if (method === "POST" && pathname === "/api/check/userinfo") {
        const { session } = getSessionContext(req, res);
        if (!session?.accessToken) return sendJson(res, 401, { error: "not_signed_in" });
        const info = await loadDiscoveryAndJwks();
        const url = `${realmBaseUrl()}/protocol/openid-connect/userinfo`;
        const headers = {};
        if (session.dpopKeypair) {
          headers.Authorization = `DPoP ${session.accessToken}`;
          headers.DPoP = createDpopProof({
            keypair: session.dpopKeypair,
            method: "GET",
            htu: endpointHtu(info.issuer, "userinfo"),
            accessToken: session.accessToken,
          });
        } else {
          headers.Authorization = `Bearer ${session.accessToken}`;
        }
        const r = await fetchJson(url, { method: "GET", headers });
        if (r.ok) session.userInfo = r.json;
        session.lastResult = { endpoint: "userinfo", status: r.status, body: r.json ?? r.text };
        recordActivity({ flow: "userinfo", ok: r.ok, detail: `HTTP ${r.status}` });
        return sendJson(res, r.ok ? 200 : r.status, session.lastResult);
      }

      if (method === "POST" && pathname === "/api/check/refresh") {
        const { session } = getSessionContext(req, res);
        if (!session?.refreshToken) return sendJson(res, 400, { error: "no_refresh_token" });
        const info = await loadDiscoveryAndJwks();
        const oldFingerprint = fingerprint(session.refreshToken);
        const form = new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: session.refreshToken,
        });
        const headers = {
          "Content-Type": "application/x-www-form-urlencoded",
          ...buildClientAuth(config, form),
        };
        if (session.dpopKeypair) {
          headers.DPoP = createDpopProof({
            keypair: session.dpopKeypair,
            method: "POST",
            htu: endpointHtu(info.issuer, "token"),
          });
        }
        const r = await fetchJson(`${realmBaseUrl()}/protocol/openid-connect/token`, {
          method: "POST",
          headers,
          body: form,
        });
        if (r.ok && r.json?.access_token) {
          session.accessToken = r.json.access_token;
          if (r.json.refresh_token) session.refreshToken = r.json.refresh_token;
          if (r.json.id_token) {
            session.idToken = r.json.id_token;
            session.idTokenVerification = verifyRs256Jwt({
              token: r.json.id_token,
              jwks: info.jwks,
              expectedIssuer: info.issuer,
              expectedAudience: config.clientId,
            });
          }
          session.expiresIn = r.json.expires_in ?? session.expiresIn;
        }
        const newFingerprint = fingerprint(session.refreshToken);
        const rotated = oldFingerprint?.sha256_12 !== newFingerprint?.sha256_12;
        const result = {
          endpoint: "token(refresh_token)",
          status: r.status,
          rotated,
          oldRefreshToken: oldFingerprint,
          newRefreshToken: newFingerprint,
          accessToken: fingerprint(session.accessToken),
          error: r.ok ? null : r.json ?? r.text,
        };
        session.lastResult = result;
        recordActivity({ flow: "refresh", ok: r.ok, detail: r.ok ? `HTTP ${r.status} rotated=${rotated}` : `HTTP ${r.status}` });
        return sendJson(res, r.ok ? 200 : r.status, result);
      }

      if (method === "POST" && pathname === "/api/check/introspect") {
        const { session } = getSessionContext(req, res);
        const body = await readJsonBody(req);
        const target = body.tokenKind === "refresh" ? session?.refreshToken : session?.accessToken;
        if (!target) return sendJson(res, 400, { error: "no_token" });
        const form = new URLSearchParams({ token: target });
        if (body.tokenKind === "refresh") form.set("token_type_hint", "refresh_token");
        const headers = {
          "Content-Type": "application/x-www-form-urlencoded",
          ...buildClientAuth(config, form),
        };
        const r = await fetchJson(`${realmBaseUrl()}/protocol/openid-connect/token/introspect`, {
          method: "POST",
          headers,
          body: form,
        });
        const result = { endpoint: "token/introspect", status: r.status, body: r.json ?? r.text };
        if (session) session.lastResult = result;
        recordActivity({ flow: "introspect", ok: r.ok, detail: `HTTP ${r.status} active=${String(r.json?.active)}` });
        return sendJson(res, r.ok ? 200 : r.status, result);
      }

      if (method === "POST" && pathname === "/api/check/revoke") {
        const { session } = getSessionContext(req, res);
        const body = await readJsonBody(req);
        const kind = body.tokenKind === "refresh" ? "refresh" : "access";
        const target = kind === "refresh" ? session?.refreshToken : session?.accessToken;
        if (!target) return sendJson(res, 400, { error: "no_token" });
        const form = new URLSearchParams({
          token: target,
          token_type_hint: kind === "refresh" ? "refresh_token" : "access_token",
        });
        const headers = {
          "Content-Type": "application/x-www-form-urlencoded",
          ...buildClientAuth(config, form),
        };
        const r = await fetchJson(`${realmBaseUrl()}/protocol/openid-connect/revoke`, {
          method: "POST",
          headers,
          body: form,
        });
        const result = { endpoint: "revoke", tokenKind: kind, status: r.status, body: r.json ?? r.text };
        if (session) session.lastResult = result;
        recordActivity({ flow: "revoke", ok: r.ok, detail: `Revoked ${kind} token (HTTP ${r.status})` });
        return sendJson(res, r.ok ? 200 : r.status, result);
      }

      if (method === "POST" && pathname === "/api/check/client-credentials") {
        if (!config.clientId || !config.clientSecret) {
          return sendJson(res, 400, { error: "confidential_required", message: "Set client_id and client_secret first." });
        }
        const body = await readJsonBody(req);
        const form = new URLSearchParams({ grant_type: "client_credentials" });
        if (body.scope) form.set("scope", String(body.scope));
        const headers = {
          "Content-Type": "application/x-www-form-urlencoded",
          ...buildClientAuth(config, form),
        };
        const r = await fetchJson(`${realmBaseUrl()}/protocol/openid-connect/token`, {
          method: "POST",
          headers,
          body: form,
        });
        const result = r.ok
          ? {
              endpoint: "token(client_credentials)",
              status: r.status,
              tokenType: r.json?.token_type,
              scope: r.json?.scope,
              expiresIn: r.json?.expires_in,
              accessToken: fingerprint(r.json?.access_token),
              jwtClaims: decodeJwtUnverified(r.json?.access_token)?.payload ?? null,
            }
          : { endpoint: "token(client_credentials)", status: r.status, error: r.json ?? r.text };
        recordActivity({ flow: "client_credentials", ok: r.ok, detail: `HTTP ${r.status}` });
        return sendJson(res, r.ok ? 200 : r.status, result);
      }

      if (method === "POST" && pathname === "/api/device/start") {
        const { sid } = getSessionContext(req, res, { create: true });
        const form = new URLSearchParams({ scope: config.scopes });
        const headers = {
          "Content-Type": "application/x-www-form-urlencoded",
          ...buildClientAuth(config, form),
        };
        const r = await fetchJson(`${realmBaseUrl()}/protocol/openid-connect/auth/device`, {
          method: "POST",
          headers,
          body: form,
        });
        if (!r.ok || !r.json?.device_code) {
          recordActivity({ flow: "device_start", ok: false, detail: `HTTP ${r.status}` });
          return sendJson(res, r.status || 502, { error: "device_start_failed", body: r.json ?? r.text });
        }
        const deviceState = {
          deviceCode: r.json.device_code,
          userCode: r.json.user_code,
          verificationUri: r.json.verification_uri,
          verificationUriComplete: r.json.verification_uri_complete,
          interval: r.json.interval ?? 5,
          expiresIn: r.json.expires_in ?? 600,
        };
        const existing = sessions.get(sid) ?? {};
        sessions.set(sid, { ...existing, deviceFlow: deviceState });
        recordActivity({ flow: "device_start", ok: true, detail: `user_code=${deviceState.userCode}` });
        // Do not expose raw device_code to browser; keep server-side.
        return sendJson(res, 200, {
          userCode: deviceState.userCode,
          verificationUri: deviceState.verificationUri,
          verificationUriComplete: deviceState.verificationUriComplete,
          interval: deviceState.interval,
          expiresIn: deviceState.expiresIn,
        });
      }

      if (method === "POST" && pathname === "/api/device/poll") {
        const { session, sid } = getSessionContext(req, res);
        if (!session?.deviceFlow?.deviceCode) return sendJson(res, 400, { error: "no_device_flow" });
        const info = await loadDiscoveryAndJwks();
        const form = new URLSearchParams({
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: session.deviceFlow.deviceCode,
        });
        const headers = {
          "Content-Type": "application/x-www-form-urlencoded",
          ...buildClientAuth(config, form),
        };
        const r = await fetchJson(`${realmBaseUrl()}/protocol/openid-connect/token`, {
          method: "POST",
          headers,
          body: form,
        });
        if (r.ok && r.json?.access_token) {
          const idToken = r.json.id_token ?? null;
          const idTokenVerification = idToken
            ? verifyRs256Jwt({
                token: idToken,
                jwks: info.jwks,
                expectedIssuer: info.issuer,
                expectedAudience: config.clientId,
              })
            : { valid: false, checks: [{ name: "present", ok: false, detail: "id_token missing" }], header: null, payload: null };
          sessions.set(sid, {
            authenticatedAt: new Date().toISOString(),
            accessToken: r.json.access_token,
            refreshToken: r.json.refresh_token ?? null,
            idToken,
            tokenType: r.json.token_type ?? "Bearer",
            scope: r.json.scope ?? config.scopes,
            expiresIn: r.json.expires_in ?? null,
            dpopKeypair: null,
            parUsed: false,
            idTokenVerification,
            issuer: info.issuer,
            userInfo: null,
            lastResult: { endpoint: "token(device_code)", status: r.status, granted: true },
          });
          recordActivity({ flow: "device_poll", ok: true, detail: "Device authorization approved" });
          return sendJson(res, 200, { status: "approved", idTokenValid: idTokenVerification.valid });
        }
        recordActivity({ flow: "device_poll", ok: false, detail: `HTTP ${r.status} ${r.json?.error ?? ""}` });
        return sendJson(res, r.status, { status: "pending_or_error", body: r.json ?? r.text });
      }

      if (method === "POST" && pathname === "/api/session/clear") {
        const { sid } = getSessionContext(req, res);
        if (sid) sessions.delete(sid);
        recordActivity({ flow: "logout_local", ok: true, detail: "Cleared local session" });
        return sendJson(res, 200, { ok: true });
      }

      if (method === "GET" && pathname === "/logout") {
        const { sid, session } = getSessionContext(req, res);
        if (sid) sessions.delete(sid);
        if (session?.idToken && config.realmId && config.clientId) {
          const params = new URLSearchParams({
            client_id: config.clientId,
            id_token_hint: session.idToken,
            post_logout_redirect_uri: config.postLogoutRedirectUri,
            state: crypto.randomBytes(12).toString("base64url"),
          });
          res.writeHead(302, securityHeaders({ Location: `${realmBrowserUrl()}/protocol/openid-connect/logout?${params.toString()}` }));
          return res.end();
        }
        res.writeHead(302, securityHeaders({ Location: "/" }));
        return res.end();
      }

      return sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      return sendJson(res, 400, { error: "request_failed", message: err instanceof Error ? err.message : String(err) });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  return {
    server,
    config,
    sessions,
    backchannelEvents,
    listen(targetPort = port, targetHost = bindHost) {
      return new Promise((resolve) => {
        server.listen(targetPort, targetHost, () => {
          const addr = server.address();
          resolve(addr);
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectRun) {
  const app = createDemoClientServer();
  const addr = await app.listen();
  const host = typeof addr === "object" && addr ? addr.address : "127.0.0.1";
  const actualPort = typeof addr === "object" && addr ? addr.port : 4000;
  console.log(`isauthrisk demo client listening on http://${host}:${actualPort}`);
}
