import crypto from "node:crypto";

export function base64UrlEncode(input) {
  return Buffer.from(input).toString("base64url");
}

export function base64UrlDecode(input) {
  return Buffer.from(input, "base64url");
}

export function sha256Base64Url(input) {
  return crypto.createHash("sha256").update(input).digest("base64url");
}

export function fingerprint(value) {
  if (typeof value !== "string" || value.length === 0) return null;
  const digest = crypto.createHash("sha256").update(value).digest("hex").slice(0, 12);
  return {
    length: value.length,
    preview: value.length > 10 ? `${value.slice(0, 4)}…${value.slice(-4)}` : "••••",
    sha256_12: digest,
  };
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function parseCookies(header) {
  const out = Object.create(null);
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const raw = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(raw);
    } catch {
      out[key] = raw;
    }
  }
  return out;
}

export function validateHttpUrl(raw, label = "URL") {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new Error(`${label} is required`);
  }
  let parsed;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`${label} must use http or https`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not contain embedded credentials`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

export function createPkcePair() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = sha256Base64Url(verifier);
  const state = crypto.randomBytes(24).toString("base64url");
  const nonce = crypto.randomBytes(24).toString("base64url");
  return { verifier, challenge, state, nonce };
}

export function generateDpopKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const pubJwk = publicKey.export({ format: "jwk" });
  const jwk = {
    kty: pubJwk.kty,
    crv: pubJwk.crv,
    x: pubJwk.x,
    y: pubJwk.y,
  };
  // RFC 7638 thumbprint for EC keys: alphabetical required members crv, kty, x, y.
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  const jkt = sha256Base64Url(canonical);
  return { publicKey, privateKey, jwk, jkt };
}

export function createDpopProof({ keypair, method, htu, accessToken }) {
  const header = {
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: keypair.jwk,
  };
  const payload = {
    jti: crypto.randomBytes(18).toString("base64url"),
    htm: method.toUpperCase(),
    htu,
    iat: Math.floor(Date.now() / 1000),
  };
  if (accessToken) {
    payload.ath = sha256Base64Url(accessToken);
  }
  const signingInput = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(
    JSON.stringify(payload),
  )}`;
  const signature = crypto.sign("sha256", Buffer.from(signingInput), {
    key: keypair.privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${signingInput}.${base64UrlEncode(signature)}`;
}

export function decodeJwtUnverified(token) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(base64UrlDecode(parts[0]).toString("utf8"));
    const payload = JSON.parse(base64UrlDecode(parts[1]).toString("utf8"));
    return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, signature: parts[2] };
  } catch {
    return null;
  }
}

export function audienceMatches(aud, expectedAudience) {
  if (!expectedAudience) return false;
  if (typeof aud === "string") return aud === expectedAudience;
  if (Array.isArray(aud)) return aud.includes(expectedAudience);
  return false;
}

export function verifyRs256Jwt({
  token,
  jwks,
  expectedIssuer,
  expectedAudience,
  expectedNonce,
  requireNonce = false,
  allowedTypes = null,
  clockSkewSeconds = 60,
  nowSeconds = Math.floor(Date.now() / 1000),
}) {
  const checks = [];
  const addCheck = (name, ok, detail) => {
    checks.push({ name, ok: Boolean(ok), detail });
  };

  const decoded = decodeJwtUnverified(token);
  if (!decoded) {
    addCheck("jwt_format", false, "Token is not a 3-part compact JWS");
    return { valid: false, checks, header: null, payload: null };
  }
  const { header, payload, signingInput, signature } = decoded;
  addCheck("jwt_format", true, "3-part compact JWS parsed");

  const algOk = header.alg === "RS256";
  addCheck("alg_rs256", algOk, `alg=${String(header.alg)}`);

  if (allowedTypes) {
    const typ = typeof header.typ === "string" ? header.typ.toLowerCase() : "";
    addCheck("typ", allowedTypes.includes(typ), `typ=${typ || "(missing)"}`);
  }

  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const matchedJwk = keys.find(
    (k) =>
      k &&
      k.kty === "RSA" &&
      (!header.kid || k.kid === header.kid) &&
      (!k.use || k.use === "sig"),
  );
  addCheck(
    "jwks_kid",
    Boolean(matchedJwk),
    matchedJwk ? `matched kid=${matchedJwk.kid || "(none)"}` : `kid=${header.kid || "(none)"} not in JWKS`,
  );

  let sigOk = false;
  if (algOk && matchedJwk) {
    try {
      const publicKey = crypto.createPublicKey({ key: matchedJwk, format: "jwk" });
      sigOk = crypto.verify(
        "RSA-SHA256",
        Buffer.from(signingInput),
        publicKey,
        base64UrlDecode(signature),
      );
    } catch {
      sigOk = false;
    }
  }
  addCheck("signature", sigOk, sigOk ? "RS256 signature valid" : "RS256 signature invalid");

  if (expectedIssuer) {
    addCheck("iss", payload.iss === expectedIssuer, `got=${String(payload.iss)} expected=${expectedIssuer}`);
  }
  if (expectedAudience) {
    addCheck(
      "aud",
      audienceMatches(payload.aud, expectedAudience),
      `got=${JSON.stringify(payload.aud)} expected=${expectedAudience}`,
    );
  }

  const expOk = typeof payload.exp === "number" && payload.exp + clockSkewSeconds >= nowSeconds;
  addCheck("exp", expOk, `exp=${String(payload.exp)} now=${nowSeconds}`);

  if (typeof payload.nbf === "number") {
    addCheck("nbf", payload.nbf - clockSkewSeconds <= nowSeconds, `nbf=${payload.nbf} now=${nowSeconds}`);
  }
  if (typeof payload.iat === "number") {
    addCheck("iat", payload.iat - clockSkewSeconds <= nowSeconds, `iat=${payload.iat} now=${nowSeconds}`);
  } else {
    addCheck("iat", false, "iat claim missing");
  }

  if (requireNonce || expectedNonce !== undefined) {
    const nonceOk = timingSafeEqualStr(String(payload.nonce ?? ""), String(expectedNonce ?? ""));
    addCheck("nonce", nonceOk, nonceOk ? "nonce matched" : "nonce mismatch");
  }

  const valid = checks.every((c) => c.ok);
  return { valid, checks, header, payload };
}

export function verifyLogoutToken({
  token,
  jwks,
  expectedIssuer,
  expectedAudience,
  clockSkewSeconds = 60,
  nowSeconds = Math.floor(Date.now() / 1000),
}) {
  const result = verifyRs256Jwt({
    token,
    jwks,
    expectedIssuer,
    expectedAudience,
    allowedTypes: ["logout+jwt"],
    clockSkewSeconds,
    nowSeconds,
  });
  const payload = result.payload;
  if (payload) {
    const hasNonce = Object.prototype.hasOwnProperty.call(payload, "nonce");
    result.checks.push({
      name: "no_nonce",
      ok: !hasNonce,
      detail: hasNonce ? "logout_token must not contain nonce" : "nonce absent",
    });
    const events = payload.events;
    const hasEvent =
      events &&
      typeof events === "object" &&
      !Array.isArray(events) &&
      Object.prototype.hasOwnProperty.call(
        events,
        "http://schemas.openid.net/event/backchannel-logout",
      );
    result.checks.push({
      name: "backchannel_event",
      ok: Boolean(hasEvent),
      detail: hasEvent
        ? "backchannel-logout event present"
        : "missing http://schemas.openid.net/event/backchannel-logout event",
    });
    const hasSubjectOrSid =
      (typeof payload.sub === "string" && payload.sub.length > 0) ||
      (typeof payload.sid === "string" && payload.sid.length > 0);
    result.checks.push({
      name: "sub_or_sid",
      ok: hasSubjectOrSid,
      detail: `sub=${payload.sub ? "present" : "absent"} sid=${payload.sid ? "present" : "absent"}`,
    });
    const hasJti = typeof payload.jti === "string" && payload.jti.length > 0;
    result.checks.push({
      name: "jti",
      ok: hasJti,
      detail: hasJti ? `jti=${payload.jti}` : "jti missing",
    });
  }
  result.valid = result.checks.every((c) => c.ok);
  return result;
}

export function buildClientAuth({ clientId, clientSecret, authMethod = "client_secret_basic" }, form) {
  const headers = {};
  form.set("client_id", clientId);
  if (!clientSecret) {
    return headers;
  }
  if (authMethod === "client_secret_post") {
    form.set("client_secret", clientSecret);
  } else {
    const basic = Buffer.from(`${clientId}:${clientSecret}`, "utf8").toString("base64");
    headers.Authorization = `Basic ${basic}`;
  }
  return headers;
}
