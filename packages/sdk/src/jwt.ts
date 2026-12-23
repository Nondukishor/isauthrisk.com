import { base64UrlDecode, base64UrlDecodeString, timingSafeEqual } from "./pkce.ts";

const textEncoder = new TextEncoder();

export type SupportedJwtAlgorithm = "RS256" | "ES256";

export interface JwkKey {
  kty: string;
  kid?: string;
  use?: string;
  alg?: string;
  key_ops?: string[];
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
  [key: string]: unknown;
}

export interface JwksDocument {
  keys: JwkKey[];
}

export interface JwtHeader {
  alg: string;
  typ?: string;
  kid?: string;
  [key: string]: unknown;
}

export interface JwtPayload {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  nonce?: string;
  sid?: string;
  azp?: string;
  scope?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  preferred_username?: string;
  realm_access?: { roles?: string[] };
  resource_access?: Record<string, { roles?: string[] }>;
  org_id?: string;
  organization?: unknown;
  [key: string]: unknown;
}

export interface DecodedJwt {
  header: JwtHeader;
  payload: JwtPayload;
  signingInput: string;
  signature: Uint8Array;
}

export type JwtVerificationErrorCode =
  | "INVALID_CONFIG"
  | "MALFORMED_TOKEN"
  | "UNSUPPORTED_ALG"
  | "INVALID_TYP"
  | "JWKS_FETCH_FAILED"
  | "KEY_NOT_FOUND"
  | "INVALID_SIGNATURE"
  | "INVALID_ISSUER"
  | "INVALID_AUDIENCE"
  | "TOKEN_EXPIRED"
  | "TOKEN_NOT_YET_VALID"
  | "INVALID_IAT"
  | "INVALID_NONCE";

export class JwtVerificationError extends Error {
  readonly code: JwtVerificationErrorCode;

  constructor(code: JwtVerificationErrorCode, message: string) {
    super(message);
    this.name = "JwtVerificationError";
    this.code = code;
  }
}

export interface FetchJwksOptions {
  fetch?: typeof globalThis.fetch;
  headers?: Record<string, string>;
}

export function validateHttpUrl(raw: string, label = "URL"): string {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new JwtVerificationError("INVALID_CONFIG", `${label} is required`);
  }
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new JwtVerificationError("INVALID_CONFIG", `${label} must be a valid URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new JwtVerificationError("INVALID_CONFIG", `${label} must use http or https`);
  }
  if (parsed.username || parsed.password) {
    throw new JwtVerificationError(
      "INVALID_CONFIG",
      `${label} must not contain embedded credentials`,
    );
  }
  return parsed.toString();
}

export async function fetchJwks(
  jwksUri: string,
  options: FetchJwksOptions = {},
): Promise<JwksDocument> {
  const url = validateHttpUrl(jwksUri, "jwksUri");
  const fetchFn = options.fetch ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new JwtVerificationError("JWKS_FETCH_FAILED", "fetch API is not available");
  }
  let res: Response;
  try {
    res = await fetchFn(url, {
      method: "GET",
      headers: {
        Accept: "application/json",
        ...(options.headers ?? {}),
      },
    });
  } catch (err) {
    throw new JwtVerificationError(
      "JWKS_FETCH_FAILED",
      `Failed to fetch JWKS from ${url}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!res.ok) {
    throw new JwtVerificationError(
      "JWKS_FETCH_FAILED",
      `JWKS endpoint returned HTTP ${res.status}`,
    );
  }
  let doc: unknown;
  try {
    doc = await res.json();
  } catch {
    throw new JwtVerificationError("JWKS_FETCH_FAILED", "JWKS response is not valid JSON");
  }
  if (!doc || typeof doc !== "object" || !Array.isArray((doc as JwksDocument).keys)) {
    throw new JwtVerificationError("JWKS_FETCH_FAILED", "JWKS response missing keys array");
  }
  return doc as JwksDocument;
}

export interface JwksCacheOptions {
  jwksUri: string;
  ttlMs?: number;
  cooldownMs?: number;
  fetch?: typeof globalThis.fetch;
}

export class JwksCache {
  private readonly jwksUri: string;
  private readonly ttlMs: number;
  private readonly cooldownMs: number;
  private readonly fetchFn?: typeof globalThis.fetch;
  private cached: JwksDocument | null = null;
  private fetchedAt = 0;

  constructor(options: JwksCacheOptions) {
    this.jwksUri = validateHttpUrl(options.jwksUri, "jwksUri");
    this.ttlMs = options.ttlMs ?? 5 * 60 * 1000;
    this.cooldownMs = options.cooldownMs ?? 10 * 1000;
    this.fetchFn = options.fetch;
  }

  async getJwks(forceRefresh = false): Promise<JwksDocument> {
    const now = Date.now();
    if (this.cached && !forceRefresh && now - this.fetchedAt < this.ttlMs) {
      return this.cached;
    }
    if (this.cached && forceRefresh && now - this.fetchedAt < this.cooldownMs) {
      return this.cached;
    }
    const doc = await fetchJwks(this.jwksUri, { fetch: this.fetchFn });
    this.cached = doc;
    this.fetchedAt = Date.now();
    return doc;
  }

  clear(): void {
    this.cached = null;
    this.fetchedAt = 0;
  }
}

/**
 * Decode a compact JWS without verifying its signature.
 * Never trust the returned claims for authorization decisions.
 */
export function decodeJwtUnverified(token: string): DecodedJwt {
  if (typeof token !== "string") {
    throw new JwtVerificationError("MALFORMED_TOKEN", "Token must be a string");
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new JwtVerificationError("MALFORMED_TOKEN", "Token must be a 3-part compact JWS");
  }
  let header: unknown;
  let payload: unknown;
  let signature: Uint8Array;
  try {
    header = JSON.parse(base64UrlDecodeString(parts[0]));
    payload = JSON.parse(base64UrlDecodeString(parts[1]));
    signature = base64UrlDecode(parts[2]);
  } catch {
    throw new JwtVerificationError("MALFORMED_TOKEN", "Token segments are not valid base64url JSON");
  }
  if (
    !header ||
    typeof header !== "object" ||
    Array.isArray(header) ||
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    throw new JwtVerificationError("MALFORMED_TOKEN", "JWT header and payload must be JSON objects");
  }
  return {
    header: header as JwtHeader,
    payload: payload as JwtPayload,
    signingInput: `${parts[0]}.${parts[1]}`,
    signature,
  };
}

function audienceMatches(
  aud: string | string[] | undefined,
  expectedAudience: string | string[],
): boolean {
  const expectedList = Array.isArray(expectedAudience) ? expectedAudience : [expectedAudience];
  const validExpected = expectedList.filter((a) => typeof a === "string" && a.length > 0);
  if (validExpected.length === 0) return false;
  if (typeof aud === "string") {
    return validExpected.includes(aud);
  }
  if (Array.isArray(aud)) {
    return aud.some((item) => typeof item === "string" && validExpected.includes(item));
  }
  return false;
}

function keyMatchesAlgorithm(jwk: JwkKey, alg: SupportedJwtAlgorithm): boolean {
  if (jwk.use && jwk.use !== "sig") return false;
  if (jwk.alg && jwk.alg !== alg) return false;
  if (alg === "RS256") {
    return jwk.kty === "RSA" && typeof jwk.n === "string" && typeof jwk.e === "string";
  }
  if (alg === "ES256") {
    return (
      jwk.kty === "EC" &&
      jwk.crv === "P-256" &&
      typeof jwk.x === "string" &&
      typeof jwk.y === "string"
    );
  }
  return false;
}

function findMatchingKeys(jwks: JwksDocument, header: JwtHeader, alg: SupportedJwtAlgorithm): JwkKey[] {
  const keys = Array.isArray(jwks.keys) ? jwks.keys : [];
  return keys.filter((key) => {
    if (!key || typeof key !== "object") return false;
    if (!keyMatchesAlgorithm(key, alg)) return false;
    if (header.kid) {
      return key.kid === header.kid;
    }
    return true;
  });
}

async function verifySignatureWithJwk(
  jwk: JwkKey,
  alg: SupportedJwtAlgorithm,
  signingInput: string,
  signature: Uint8Array,
): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new JwtVerificationError("INVALID_CONFIG", "Web Crypto SubtleCrypto is not available");
  }
  const importParams: RsaHashedImportParams | EcKeyImportParams =
    alg === "RS256"
      ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }
      : { name: "ECDSA", namedCurve: "P-256" };

  const verifyParams: AlgorithmIdentifier | EcdsaParams =
    alg === "RS256"
      ? { name: "RSASSA-PKCS1-v1_5" }
      : { name: "ECDSA", hash: "SHA-256" };

  // Copy only public JWK fields so private material or extraneous fields never interfere.
  const publicJwk: JsonWebKey =
    alg === "RS256"
      ? { kty: "RSA", n: jwk.n, e: jwk.e, ext: true, key_ops: ["verify"] }
      : { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true, key_ops: ["verify"] };

  try {
    const cryptoKey = await subtle.importKey("jwk", publicJwk, importParams, false, ["verify"]);
    const sigBuffer = new Uint8Array(signature);
    const dataBuffer = textEncoder.encode(signingInput);
    return await subtle.verify(verifyParams, cryptoKey, sigBuffer, dataBuffer);
  } catch {
    return false;
  }
}

export interface VerifyJwtOptions {
  /** Expected `iss` claim (required, fail-closed). */
  expectedIssuer: string;
  /** Expected `aud` claim or list of acceptable audiences (required, fail-closed). */
  expectedAudience: string | string[];
  /** Static JWKS document. Provide one of `jwks`, `jwksCache`, or `jwksUri`. */
  jwks?: JwksDocument;
  /** Reusable JWKS cache instance. */
  jwksCache?: JwksCache;
  /** Remote JWKS URI to fetch if `jwks` and `jwksCache` are not provided. */
  jwksUri?: string;
  /** Custom fetch implementation for JWKS retrieval. */
  fetch?: typeof globalThis.fetch;
  /** Allowed JWS algorithms. Defaults to `["RS256", "ES256"]`. */
  allowedAlgorithms?: SupportedJwtAlgorithm[];
  /** Optional allowed `typ` header values (case-insensitive, e.g. `["jwt", "at+jwt"]`). */
  allowedTypes?: string[];
  /** Optional expected `nonce` claim (for ID tokens). */
  expectedNonce?: string;
  /** Clock skew tolerance in seconds. Defaults to 60. */
  clockSkewSeconds?: number;
  /** Override current UNIX timestamp in seconds (primarily for deterministic tests). */
  nowSeconds?: number;
  /** Require `iat` claim to be present. Defaults to false (still validated if present). */
  requireIat?: boolean;
}

export interface VerifiedJwt {
  header: JwtHeader;
  payload: JwtPayload;
}

/**
 * Fail-closed JWT verification using Web Crypto SubtleCrypto (RS256 / ES256).
 * Validates algorithm allowlist, JWKS signature, iss, aud, exp, nbf, optional iat/typ/nonce.
 */
export async function verifyJwt(token: string, options: VerifyJwtOptions): Promise<VerifiedJwt> {
  if (!options || typeof options.expectedIssuer !== "string" || options.expectedIssuer.trim() === "") {
    throw new JwtVerificationError("INVALID_CONFIG", "expectedIssuer is required");
  }
  const expectedAudiences = Array.isArray(options.expectedAudience)
    ? options.expectedAudience
    : [options.expectedAudience];
  if (
    expectedAudiences.length === 0 ||
    expectedAudiences.some((a) => typeof a !== "string" || a.trim() === "")
  ) {
    throw new JwtVerificationError("INVALID_CONFIG", "expectedAudience is required");
  }

  const allowedAlgorithms: SupportedJwtAlgorithm[] = options.allowedAlgorithms ?? ["RS256", "ES256"];
  if (allowedAlgorithms.length === 0) {
    throw new JwtVerificationError("INVALID_CONFIG", "allowedAlgorithms must not be empty");
  }
  for (const alg of allowedAlgorithms) {
    if (alg !== "RS256" && alg !== "ES256") {
      throw new JwtVerificationError("UNSUPPORTED_ALG", `Unsupported algorithm in allowlist: ${String(alg)}`);
    }
  }

  const clockSkewSeconds = options.clockSkewSeconds ?? 60;
  if (typeof clockSkewSeconds !== "number" || !Number.isFinite(clockSkewSeconds) || clockSkewSeconds < 0) {
    throw new JwtVerificationError("INVALID_CONFIG", "clockSkewSeconds must be a non-negative number");
  }
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  const decoded = decodeJwtUnverified(token);
  const { header, payload, signingInput, signature } = decoded;

  if (typeof header.alg !== "string" || !allowedAlgorithms.includes(header.alg as SupportedJwtAlgorithm)) {
    throw new JwtVerificationError(
      "UNSUPPORTED_ALG",
      `JWT algorithm '${String(header.alg)}' is not allowed`,
    );
  }
  const alg = header.alg as SupportedJwtAlgorithm;

  if (options.allowedTypes && options.allowedTypes.length > 0) {
    const allowedNormalized = options.allowedTypes.map((t) => t.toLowerCase());
    const typ = typeof header.typ === "string" ? header.typ.toLowerCase() : "";
    if (!allowedNormalized.includes(typ)) {
      throw new JwtVerificationError("INVALID_TYP", `JWT typ '${typ || "(missing)"}' is not allowed`);
    }
  }

  // Resolve JWKS and verify signature (with one forced refresh if kid not found in cache).
  let jwks: JwksDocument;
  if (options.jwks) {
    jwks = options.jwks;
  } else if (options.jwksCache) {
    jwks = await options.jwksCache.getJwks(false);
  } else if (options.jwksUri) {
    jwks = await fetchJwks(options.jwksUri, { fetch: options.fetch });
  } else {
    throw new JwtVerificationError(
      "INVALID_CONFIG",
      "One of jwks, jwksCache, or jwksUri must be provided",
    );
  }

  let candidates = findMatchingKeys(jwks, header, alg);
  if (candidates.length === 0 && options.jwksCache) {
    jwks = await options.jwksCache.getJwks(true);
    candidates = findMatchingKeys(jwks, header, alg);
  }
  if (candidates.length === 0) {
    throw new JwtVerificationError(
      "KEY_NOT_FOUND",
      `No matching ${alg} signing key found in JWKS for kid='${String(header.kid ?? "(none)")}'`,
    );
  }

  let signatureValid = false;
  for (const key of candidates) {
    if (await verifySignatureWithJwk(key, alg, signingInput, signature)) {
      signatureValid = true;
      break;
    }
  }
  if (!signatureValid) {
    throw new JwtVerificationError("INVALID_SIGNATURE", "JWT cryptographic signature verification failed");
  }

  // Validate standard claims (fail-closed).
  if (payload.iss !== options.expectedIssuer) {
    throw new JwtVerificationError(
      "INVALID_ISSUER",
      `JWT issuer mismatch: expected '${options.expectedIssuer}'`,
    );
  }

  if (!audienceMatches(payload.aud, options.expectedAudience)) {
    throw new JwtVerificationError("INVALID_AUDIENCE", "JWT audience does not match expectedAudience");
  }

  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    throw new JwtVerificationError("TOKEN_EXPIRED", "JWT exp claim is missing or invalid");
  }
  if (payload.exp + clockSkewSeconds < nowSeconds) {
    throw new JwtVerificationError("TOKEN_EXPIRED", "JWT has expired");
  }

  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) {
      throw new JwtVerificationError("TOKEN_NOT_YET_VALID", "JWT nbf claim is invalid");
    }
    if (payload.nbf - clockSkewSeconds > nowSeconds) {
      throw new JwtVerificationError("TOKEN_NOT_YET_VALID", "JWT is not valid yet (nbf)");
    }
  }

  if (payload.iat !== undefined) {
    if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) {
      throw new JwtVerificationError("INVALID_IAT", "JWT iat claim is invalid");
    }
    if (payload.iat - clockSkewSeconds > nowSeconds) {
      throw new JwtVerificationError("INVALID_IAT", "JWT iat claim is in the future");
    }
  } else if (options.requireIat) {
    throw new JwtVerificationError("INVALID_IAT", "JWT iat claim is missing");
  }

  if (options.expectedNonce !== undefined) {
    if (typeof payload.nonce !== "string" || !timingSafeEqual(payload.nonce, options.expectedNonce)) {
      throw new JwtVerificationError("INVALID_NONCE", "JWT nonce mismatch");
    }
  }

  return { header, payload };
}

export type VerifyJwtSafeResult =
  | { valid: true; header: JwtHeader; payload: JwtPayload }
  | { valid: false; code: JwtVerificationErrorCode; error: string };

export async function verifyJwtSafe(
  token: string,
  options: VerifyJwtOptions,
): Promise<VerifyJwtSafeResult> {
  try {
    const { header, payload } = await verifyJwt(token, options);
    return { valid: true, header, payload };
  } catch (err) {
    if (err instanceof JwtVerificationError) {
      return { valid: false, code: err.code, error: err.message };
    }
    return {
      valid: false,
      code: "INVALID_SIGNATURE",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
