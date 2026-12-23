import {
  JwksCache,
  verifyJwt,
  type JwksDocument,
  type JwtPayload,
  type SupportedJwtAlgorithm,
} from "./jwt.ts";

export const DEFAULT_SESSION_COOKIE_NAME = "isauthrisk_access_token";

export interface CookieStoreLike {
  get(name: string): { value: string } | undefined;
}

export interface ServerSession {
  sub: string;
  email?: string;
  name?: string;
  preferredUsername?: string;
  roles: string[];
  organization?: string;
  expiresAt?: number;
  claims: JwtPayload;
  token: string;
}

export interface SessionVerificationConfig {
  /** Realm issuer URL (e.g. `https://auth.example.com/realms/acme`). */
  issuer: string;
  /** Expected JWT audience (typically `clientId` or API audience). */
  audience: string | string[];
  /** Static JWKS document (optional; overrides remote `jwksUri`). */
  jwks?: JwksDocument;
  /** Reusable JWKS cache (optional). */
  jwksCache?: JwksCache;
  /** Explicit JWKS URI (defaults to `{issuer}/protocol/openid-connect/certs`). */
  jwksUri?: string;
  /** Cookie name containing the JWT access/ID token. Defaults to `isauthrisk_access_token`. */
  cookieName?: string;
  /** Allowed JWS algorithms. Defaults to `["RS256", "ES256"]`. */
  allowedAlgorithms?: SupportedJwtAlgorithm[];
  /** Clock skew tolerance in seconds. Defaults to 60. */
  clockSkewSeconds?: number;
  /** Override current UNIX timestamp in seconds (for tests). */
  nowSeconds?: number;
  /** Custom fetch implementation for JWKS retrieval. */
  fetch?: typeof globalThis.fetch;
}

/**
 * Parse a raw HTTP `Cookie` header into a null-prototype key/value map.
 */
export function parseCookieHeader(cookieHeader: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawValue = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(rawValue);
    } catch {
      out[key] = rawValue;
    }
  }
  return out;
}

/**
 * Extract a bearer/DPoP token from Authorization header, or fall back to session cookie.
 */
export function extractTokenFromHeaders(
  headers: Headers,
  cookieName = DEFAULT_SESSION_COOKIE_NAME,
): string | null {
  const authHeader = headers.get("authorization");
  if (authHeader) {
    const match = /^(?:Bearer|DPoP)\s+(.+)$/i.exec(authHeader.trim());
    if (match && match[1]) {
      return match[1].trim();
    }
  }
  const cookies = parseCookieHeader(headers.get("cookie"));
  const cookieToken = cookies[cookieName];
  return cookieToken && cookieToken.trim() !== "" ? cookieToken.trim() : null;
}

function extractRoles(payload: JwtPayload): string[] {
  const roles = new Set<string>();
  if (Array.isArray(payload.realm_access?.roles)) {
    for (const r of payload.realm_access.roles) {
      if (typeof r === "string") roles.add(r);
    }
  }
  if (payload.resource_access && typeof payload.resource_access === "object") {
    for (const clientAccess of Object.values(payload.resource_access)) {
      if (Array.isArray(clientAccess?.roles)) {
        for (const r of clientAccess.roles) {
          if (typeof r === "string") roles.add(r);
        }
      }
    }
  }
  if (Array.isArray(payload.roles)) {
    for (const r of payload.roles) {
      if (typeof r === "string") roles.add(r);
    }
  }
  return Array.from(roles);
}

function extractOrganization(payload: JwtPayload): string | undefined {
  if (typeof payload.org_id === "string" && payload.org_id.trim() !== "") {
    return payload.org_id;
  }
  if (typeof payload.organization === "string" && payload.organization.trim() !== "") {
    return payload.organization;
  }
  return undefined;
}

function buildServerSession(token: string, payload: JwtPayload): ServerSession {
  if (typeof payload.sub !== "string" || payload.sub.trim() === "") {
    throw new Error("Verified JWT is missing required sub claim");
  }
  return {
    sub: payload.sub,
    email: typeof payload.email === "string" ? payload.email : undefined,
    name: typeof payload.name === "string" ? payload.name : undefined,
    preferredUsername:
      typeof payload.preferred_username === "string" ? payload.preferred_username : undefined,
    roles: extractRoles(payload),
    organization: extractOrganization(payload),
    expiresAt: typeof payload.exp === "number" ? payload.exp : undefined,
    claims: payload,
    token,
  };
}

export interface GetServerSessionOptions extends SessionVerificationConfig {
  /** Direct JWT string (optional). */
  token?: string | null;
  /** Next.js `await cookies()` store (optional). */
  cookies?: CookieStoreLike;
  /** Request or Headers object from Next.js Route Handler or `await headers()` (optional). */
  headers?: Headers;
  /** Standard Fetch Request / NextRequest (optional). */
  request?: Request;
  /** If true, throw on invalid/expired token instead of returning `null`. Defaults to false. */
  throwOnInvalid?: boolean;
}

/**
 * Verify the current user's session in a Next.js App Router Server Component or Route Handler.
 * Fails closed: returns `null` when missing or invalid (unless `throwOnInvalid: true`).
 */
export async function getServerSession(
  options: GetServerSessionOptions,
): Promise<ServerSession | null> {
  const cookieName = options.cookieName ?? DEFAULT_SESSION_COOKIE_NAME;
  let token: string | null = options.token ?? null;

  if (!token && options.request) {
    token = extractTokenFromHeaders(options.request.headers, cookieName);
  }
  if (!token && options.headers) {
    token = extractTokenFromHeaders(options.headers, cookieName);
  }
  if (!token && options.cookies) {
    const cookie = options.cookies.get(cookieName);
    if (cookie?.value) {
      token = cookie.value;
    }
  }
  if (!token) {
    return null;
  }

  const normalizedIssuer = options.issuer.replace(/\/+$/, "");
  const jwksUri = options.jwksUri ?? `${normalizedIssuer}/protocol/openid-connect/certs`;

  try {
    const { payload } = await verifyJwt(token, {
      expectedIssuer: normalizedIssuer,
      expectedAudience: options.audience,
      jwks: options.jwks,
      jwksCache: options.jwksCache,
      jwksUri: options.jwks || options.jwksCache ? undefined : jwksUri,
      allowedAlgorithms: options.allowedAlgorithms,
      clockSkewSeconds: options.clockSkewSeconds,
      nowSeconds: options.nowSeconds,
      fetch: options.fetch,
    });
    return buildServerSession(token, payload);
  } catch (err) {
    if (options.throwOnInvalid) {
      throw err;
    }
    return null;
  }
}

export interface CreateAuthMiddlewareOptions extends SessionVerificationConfig {
  /** Route prefixes requiring authentication. Defaults to `["/"]`. */
  protectedPaths?: string[];
  /** Route prefixes always allowed without authentication (e.g. `["/login", "/api/auth"]`). */
  publicPaths?: string[];
  /** Redirect destination for unauthenticated browser requests. Defaults to `"/login"`. */
  loginPath?: string;
  /** Path prefixes treated as API routes (returns 401 JSON instead of redirect). Defaults to `["/api"]`. */
  apiPaths?: string[];
  /** Optional roles that must ALL be present on the verified session. */
  requiredRoles?: string[];
  /** Optional organization ID/slug required on the verified session. */
  requiredOrganization?: string;
  /** Optional custom handler invoked when a request is unauthenticated or forbidden. */
  onUnauthorized?: (
    request: Request,
    reason: "unauthenticated" | "forbidden",
  ) => Response | Promise<Response>;
}

export interface AuthMiddlewareResult {
  allowed: boolean;
  session: ServerSession | null;
  /** Response to return immediately (redirect / 401 / 403), or `null` when allowed to proceed. */
  response: Response | null;
  /** Sanitized request headers with verified `x-isauthrisk-*` identity headers attached. */
  requestHeaders: Headers;
}

function matchesPrefix(pathname: string, prefixes: string[]): boolean {
  return prefixes.some((prefix) => {
    if (prefix === "/") return true;
    const clean = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
    return pathname === clean || pathname.startsWith(`${clean}/`);
  });
}

function stripUntrustedIdentityHeaders(source: Headers): Headers {
  const sanitized = new Headers(source);
  for (const key of Array.from(sanitized.keys())) {
    if (key.toLowerCase().startsWith("x-isauthrisk-")) {
      sanitized.delete(key);
    }
  }
  return sanitized;
}

function isSafeRelativePath(path: string): boolean {
  return path.startsWith("/") && !path.startsWith("//") && !path.includes("\\");
}

/**
 * Create a framework-agnostic Next.js App Router Edge Middleware handler.
 * Works directly with Next.js `NextRequest` / `Request` using Web Crypto only.
 */
export function createAuthMiddleware(options: CreateAuthMiddlewareOptions) {
  const normalizedIssuer = options.issuer.replace(/\/+$/, "");
  const protectedPaths = options.protectedPaths ?? ["/"];
  const publicPaths = options.publicPaths ?? ["/login", "/api/auth"];
  const apiPaths = options.apiPaths ?? ["/api"];
  const loginPath = options.loginPath ?? "/login";
  const jwksCache =
    options.jwks || options.jwksCache
      ? options.jwksCache
      : new JwksCache({
          jwksUri: options.jwksUri ?? `${normalizedIssuer}/protocol/openid-connect/certs`,
          fetch: options.fetch,
        });

  return async function authMiddleware(request: Request): Promise<AuthMiddlewareResult> {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const requestHeaders = stripUntrustedIdentityHeaders(request.headers);

    if (matchesPrefix(pathname, publicPaths) || !matchesPrefix(pathname, protectedPaths)) {
      return { allowed: true, session: null, response: null, requestHeaders };
    }

    const session = await getServerSession({
      ...options,
      issuer: normalizedIssuer,
      jwksCache,
      request,
      throwOnInvalid: false,
    });

    if (!session) {
      if (options.onUnauthorized) {
        const response = await options.onUnauthorized(request, "unauthenticated");
        return { allowed: false, session: null, response, requestHeaders };
      }
      if (matchesPrefix(pathname, apiPaths)) {
        return {
          allowed: false,
          session: null,
          response: new Response(JSON.stringify({ error: "unauthorized" }), {
            status: 401,
            headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
          }),
          requestHeaders,
        };
      }
      const redirectUrl = new URL(loginPath, url.origin);
      const nextTarget = `${pathname}${url.search}`;
      if (isSafeRelativePath(nextTarget)) {
        redirectUrl.searchParams.set("next", nextTarget);
      }
      return {
        allowed: false,
        session: null,
        response: new Response(null, {
          status: 302,
          headers: { Location: redirectUrl.toString(), "Cache-Control": "no-store" },
        }),
        requestHeaders,
      };
    }

    if (options.requiredRoles && options.requiredRoles.length > 0) {
      const hasAllRoles = options.requiredRoles.every((role) => session.roles.includes(role));
      if (!hasAllRoles) {
        const response = options.onUnauthorized
          ? await options.onUnauthorized(request, "forbidden")
          : new Response(JSON.stringify({ error: "forbidden" }), {
              status: 403,
              headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
            });
        return { allowed: false, session, response, requestHeaders };
      }
    }

    if (
      options.requiredOrganization &&
      session.organization !== options.requiredOrganization
    ) {
      const response = options.onUnauthorized
        ? await options.onUnauthorized(request, "forbidden")
        : new Response(JSON.stringify({ error: "forbidden" }), {
            status: 403,
            headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
          });
      return { allowed: false, session, response, requestHeaders };
    }

    requestHeaders.set("x-isauthrisk-sub", session.sub);
    if (session.organization) {
      requestHeaders.set("x-isauthrisk-org", session.organization);
    }
    if (session.roles.length > 0) {
      requestHeaders.set("x-isauthrisk-roles", session.roles.join(","));
    }

    return { allowed: true, session, response: null, requestHeaders };
  };
}

export interface SessionCookieOptions {
  maxAgeSeconds?: number;
  path?: string;
  sameSite?: "Lax" | "Strict" | "None";
  secure?: boolean;
  httpOnly?: boolean;
  domain?: string;
}

/**
 * Build a secure Set-Cookie header for storing a session token.
 */
export function buildSessionCookieHeader(
  value: string,
  name = DEFAULT_SESSION_COOKIE_NAME,
  options: SessionCookieOptions = {},
): string {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${options.path ?? "/"}`);
  if (options.maxAgeSeconds !== undefined) {
    parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAgeSeconds))}`);
  }
  if (options.domain) {
    parts.push(`Domain=${options.domain}`);
  }
  parts.push(`SameSite=${options.sameSite ?? "Lax"}`);
  if (options.httpOnly !== false) {
    parts.push("HttpOnly");
  }
  if (options.secure !== false) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

/**
 * Build a Set-Cookie header that clears the session cookie immediately.
 */
export function buildClearSessionCookieHeader(
  name = DEFAULT_SESSION_COOKIE_NAME,
  options: Omit<SessionCookieOptions, "maxAgeSeconds"> = {},
): string {
  return buildSessionCookieHeader("", name, { ...options, maxAgeSeconds: 0 });
}
