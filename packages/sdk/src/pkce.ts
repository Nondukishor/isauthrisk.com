const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== "function") {
    throw new Error("Web Crypto API (globalThis.crypto) is not available in this runtime");
  }
  return c;
}

/**
 * Encode raw bytes to RFC 4648 base64url without padding.
 */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Encode a UTF-8 string to base64url without padding.
 */
export function base64UrlEncodeString(value: string): string {
  return base64UrlEncode(textEncoder.encode(value));
}

/**
 * Decode a base64url string (with or without padding) into bytes.
 */
export function base64UrlDecode(input: string): Uint8Array {
  if (typeof input !== "string" || input.length === 0) {
    throw new Error("Invalid base64url input");
  }
  if (!/^[A-Za-z0-9\-_]+=*$/.test(input)) {
    throw new Error("Base64url input contains invalid characters");
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLength = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLength);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Decode a base64url string into a UTF-8 string.
 */
export function base64UrlDecodeString(input: string): string {
  return textDecoder.decode(base64UrlDecode(input));
}

/**
 * Generate cryptographically strong random bytes using Web Crypto.
 */
export function generateRandomBytes(byteLength: number): Uint8Array {
  if (!Number.isInteger(byteLength) || byteLength <= 0 || byteLength > 65536) {
    throw new RangeError("byteLength must be an integer between 1 and 65536");
  }
  const bytes = new Uint8Array(byteLength);
  getCrypto().getRandomValues(bytes);
  return bytes;
}

/**
 * Generate a PKCE code_verifier (RFC 7636: 43-128 unreserved characters).
 * Default 32 random bytes produces a 43-character base64url verifier.
 */
export function generateCodeVerifier(byteLength = 32): string {
  if (!Number.isInteger(byteLength) || byteLength < 32 || byteLength > 96) {
    throw new RangeError("PKCE verifier byteLength must be an integer between 32 and 96");
  }
  return base64UrlEncode(generateRandomBytes(byteLength));
}

/**
 * Compute the RFC 7636 S256 code_challenge for a given code_verifier.
 */
export async function deriveCodeChallenge(codeVerifier: string): Promise<string> {
  if (
    typeof codeVerifier !== "string" ||
    codeVerifier.length < 43 ||
    codeVerifier.length > 128 ||
    !/^[A-Za-z0-9\-._~]+$/.test(codeVerifier)
  ) {
    throw new Error("codeVerifier must be 43-128 RFC 7636 unreserved characters");
  }
  const subtle = getCrypto().subtle;
  if (!subtle) {
    throw new Error("Web Crypto SubtleCrypto is not available in this runtime");
  }
  const digest = await subtle.digest("SHA-256", textEncoder.encode(codeVerifier));
  return base64UrlEncode(new Uint8Array(digest));
}

/**
 * Generate a cryptographically random OAuth2 state parameter.
 */
export function generateState(byteLength = 24): string {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 128) {
    throw new RangeError("state byteLength must be an integer between 16 and 128");
  }
  return base64UrlEncode(generateRandomBytes(byteLength));
}

/**
 * Generate a cryptographically random OIDC nonce parameter.
 */
export function generateNonce(byteLength = 24): string {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 128) {
    throw new RangeError("nonce byteLength must be an integer between 16 and 128");
  }
  return base64UrlEncode(generateRandomBytes(byteLength));
}

export interface PkceSession {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  state: string;
  nonce: string;
}

export interface CreatePkceSessionOptions {
  verifierByteLength?: number;
  stateByteLength?: number;
  nonceByteLength?: number;
}

/**
 * Create a complete PKCE S256 + state + nonce bundle for an authorization request.
 */
export async function createPkceSession(
  options: CreatePkceSessionOptions = {},
): Promise<PkceSession> {
  const codeVerifier = generateCodeVerifier(options.verifierByteLength ?? 32);
  const codeChallenge = await deriveCodeChallenge(codeVerifier);
  const state = generateState(options.stateByteLength ?? 24);
  const nonce = generateNonce(options.nonceByteLength ?? 24);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
    state,
    nonce,
  };
}

/**
 * Constant-time string comparison for state/nonce checks across Node, Edge, and browser runtimes.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bytesA = textEncoder.encode(a);
  const bytesB = textEncoder.encode(b);
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0);
  }
  return diff === 0;
}
