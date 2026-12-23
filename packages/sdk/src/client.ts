import {
  JwksCache,
  validateHttpUrl,
  verifyJwt,
  type JwksDocument,
  type VerifiedJwt,
  type VerifyJwtOptions,
} from "./jwt.ts";

export type ClientAuthMethod = "client_secret_basic" | "client_secret_post";

export interface DpopProofContext {
  method: string;
  url: string;
  accessToken?: string;
}

export type DpopProofProvider = (context: DpopProofContext) => string | Promise<string>;

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  jwks_uri: string;
  revocation_endpoint?: string;
  end_session_endpoint?: string;
  introspection_endpoint?: string;
  pushed_authorization_request_endpoint?: string;
  [key: string]: unknown;
}

export interface IsAuthRiskClientConfig {
  /**
   * Full realm issuer URL (e.g. `https://auth.example.com/realms/acme`).
   * Provide either `issuer` OR (`baseUrl` + `realm`).
   */
  issuer?: string;
  /** Base server URL (e.g. `https://auth.example.com`). Used with `realm`. */
  baseUrl?: string;
  /** Realm slug (e.g. `acme`). Used with `baseUrl`. */
  realm?: string;
  /** OAuth2 / OIDC client_id. */
  clientId: string;
  /** Optional client_secret for confidential clients. */
  clientSecret?: string;
  /** Client authentication method when `clientSecret` is set. Defaults to `client_secret_basic`. */
  authMethod?: ClientAuthMethod;
  /** Default redirect_uri for authorization code flow. */
  redirectUri?: string;
  /** Default post_logout_redirect_uri for RP-initiated logout. */
  postLogoutRedirectUri?: string;
  /** Default scopes. Defaults to `["openid", "profile", "email"]`. */
  scopes?: string[];
  /** Optional custom fetch implementation. */
  fetch?: typeof globalThis.fetch;
  /** Optional DPoP proof generator called automatically on token & userInfo requests. */
  dpopProofProvider?: DpopProofProvider;
  /** Optional JWKS cache TTL in milliseconds. Defaults to 5 minutes. */
  jwksCacheTtlMs?: number;
}

export interface BuildAuthorizeUrlParams {
  codeChallenge: string;
  state: string;
  nonce?: string;
  redirectUri?: string;
  scopes?: string[];
  prompt?: string;
  loginHint?: string;
  acrValues?: string;
  uiLocales?: string;
  /** Optional organization slug or ID for multi-tenant N-level organization login. */
  organization?: string;
  extraParams?: Record<string, string>;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in?: number;
  refresh_token?: string;
  refresh_expires_in?: number;
  id_token?: string;
  scope?: string;
  session_state?: string;
  [key: string]: unknown;
}

export interface ExchangeCodeParams {
  code: string;
  codeVerifier: string;
  redirectUri?: string;
  dpopProof?: string;
  extraHeaders?: Record<string, string>;
}

export interface RefreshTokenParams {
  refreshToken: string;
  scopes?: string[];
  dpopProof?: string;
  extraHeaders?: Record<string, string>;
}

export interface RevokeTokenParams {
  token: string;
  tokenTypeHint?: "access_token" | "refresh_token";
  extraHeaders?: Record<string, string>;
}

export interface UserInfoOptions {
  dpopProof?: string;
  extraHeaders?: Record<string, string>;
}

export interface UserInfoResponse {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  given_name?: string;
  family_name?: string;
  preferred_username?: string;
  picture?: string;
  [key: string]: unknown;
}

export interface LogoutUrlParams {
  idTokenHint?: string;
  postLogoutRedirectUri?: string;
  state?: string;
  includeClientId?: boolean;
}

export class IsAuthRiskHttpError extends Error {
  readonly status: number;
  readonly oauthError?: string;
  readonly oauthErrorDescription?: string;
  readonly body: unknown;

  constructor(
    message: string,
    status: number,
    body: unknown,
    oauthError?: string,
    oauthErrorDescription?: string,
  ) {
    super(message);
    this.name = "IsAuthRiskHttpError";
    this.status = status;
    this.body = body;
    this.oauthError = oauthError;
    this.oauthErrorDescription = oauthErrorDescription;
  }
}

function encodeBasicAuth(clientId: string, clientSecret: string): string {
  const raw = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`;
  const bytes = new TextEncoder().encode(raw);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return `Basic ${btoa(binary)}`;
}

function normalizeIssuer(config: IsAuthRiskClientConfig): string {
  if (config.issuer) {
    return validateHttpUrl(config.issuer, "issuer").replace(/\/+$/, "");
  }
  if (config.baseUrl && config.realm) {
    const base = validateHttpUrl(config.baseUrl, "baseUrl").replace(/\/+$/, "");
    const realm = config.realm.trim();
    if (!realm || realm.includes("/") || realm.includes("..")) {
      throw new Error("realm must be a single non-empty path segment");
    }
    return `${base}/realms/${encodeURIComponent(realm)}`;
  }
  throw new Error("Either issuer or both baseUrl and realm must be provided");
}

/**
 * Zero-dependency OIDC PKCE client for isauthrisk.com Identity realms.
 */
export class IsAuthRiskClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly authMethod: ClientAuthMethod;
  readonly defaultRedirectUri?: string;
  readonly defaultPostLogoutRedirectUri?: string;
  readonly defaultScopes: string[];

  private readonly clientSecret?: string;
  private readonly fetchFn: typeof globalThis.fetch;
  private readonly dpopProofProvider?: DpopProofProvider;
  private discoveryCache: OidcDiscoveryDocument | null = null;
  private jwksCache: JwksCache;

  constructor(config: IsAuthRiskClientConfig) {
    if (!config || typeof config.clientId !== "string" || config.clientId.trim() === "") {
      throw new Error("clientId is required");
    }
    this.issuer = normalizeIssuer(config);
    this.clientId = config.clientId.trim();
    this.clientSecret = config.clientSecret;
    this.authMethod = config.authMethod ?? "client_secret_basic";
    this.defaultRedirectUri = config.redirectUri
      ? validateHttpUrl(config.redirectUri, "redirectUri")
      : undefined;
    this.defaultPostLogoutRedirectUri = config.postLogoutRedirectUri
      ? validateHttpUrl(config.postLogoutRedirectUri, "postLogoutRedirectUri")
      : undefined;
    this.defaultScopes =
      config.scopes && config.scopes.length > 0 ? [...config.scopes] : ["openid", "profile", "email"];
    this.fetchFn = config.fetch ?? globalThis.fetch;
    this.dpopProofProvider = config.dpopProofProvider;
    this.jwksCache = new JwksCache({
      jwksUri: this.defaultEndpoints().jwks_uri,
      ttlMs: config.jwksCacheTtlMs,
      fetch: this.fetchFn,
    });
  }

  /**
   * Default Keycloak-compatible OIDC endpoints derived from `issuer`.
   */
  defaultEndpoints(): OidcDiscoveryDocument {
    const base = `${this.issuer}/protocol/openid-connect`;
    return {
      issuer: this.issuer,
      authorization_endpoint: `${base}/auth`,
      token_endpoint: `${base}/token`,
      userinfo_endpoint: `${base}/userinfo`,
      jwks_uri: `${base}/certs`,
      revocation_endpoint: `${base}/revoke`,
      end_session_endpoint: `${base}/logout`,
      introspection_endpoint: `${base}/token/introspect`,
      pushed_authorization_request_endpoint: `${base}/ext/par/request`,
    };
  }

  /**
   * Fetch and validate `{issuer}/.well-known/openid-configuration`.
   * Fails closed if the returned `issuer` does not exactly match the configured issuer.
   */
  async discover(forceRefresh = false): Promise<OidcDiscoveryDocument> {
    if (this.discoveryCache && !forceRefresh) {
      return this.discoveryCache;
    }
    const discoveryUrl = `${this.issuer}/.well-known/openid-configuration`;
    const res = await this.fetchFn(discoveryUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    const body = await this.parseResponseBody(res);
    if (!res.ok) {
      throw this.toHttpError("OIDC discovery failed", res.status, body);
    }
    if (!body || typeof body !== "object") {
      throw new Error("OIDC discovery response is not a JSON object");
    }
    const meta = body as OidcDiscoveryDocument;
    if (typeof meta.issuer !== "string" || meta.issuer.replace(/\/+$/, "") !== this.issuer) {
      throw new Error(
        `OIDC discovery issuer mismatch: expected '${this.issuer}', got '${String(meta.issuer)}'`,
      );
    }
    if (typeof meta.authorization_endpoint !== "string" || typeof meta.token_endpoint !== "string") {
      throw new Error("OIDC discovery missing required authorization_endpoint or token_endpoint");
    }
    if (typeof meta.jwks_uri === "string" && meta.jwks_uri.trim() !== "") {
      this.jwksCache = new JwksCache({
        jwksUri: meta.jwks_uri,
        fetch: this.fetchFn,
      });
    }
    this.discoveryCache = meta;
    return meta;
  }

  /**
   * Build an OIDC Authorization Code + PKCE (S256) redirect URL.
   */
  buildAuthorizeUrl(params: BuildAuthorizeUrlParams): string {
    if (!params.codeChallenge || params.codeChallenge.trim() === "") {
      throw new Error("codeChallenge is required for PKCE S256 authorization");
    }
    if (!params.state || params.state.trim() === "") {
      throw new Error("state is required for CSRF protection");
    }
    const redirectUri = params.redirectUri
      ? validateHttpUrl(params.redirectUri, "redirectUri")
      : this.defaultRedirectUri;
    if (!redirectUri) {
      throw new Error("redirectUri must be provided in client config or buildAuthorizeUrl params");
    }

    const endpoint =
      this.discoveryCache?.authorization_endpoint ?? this.defaultEndpoints().authorization_endpoint;
    const url = new URL(endpoint);
    const scopes = params.scopes && params.scopes.length > 0 ? params.scopes : this.defaultScopes;

    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", scopes.join(" "));
    url.searchParams.set("code_challenge", params.codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
    url.searchParams.set("state", params.state);

    if (params.nonce) url.searchParams.set("nonce", params.nonce);
    if (params.prompt) url.searchParams.set("prompt", params.prompt);
    if (params.loginHint) url.searchParams.set("login_hint", params.loginHint);
    if (params.acrValues) url.searchParams.set("acr_values", params.acrValues);
    if (params.uiLocales) url.searchParams.set("ui_locales", params.uiLocales);
    if (params.organization) url.searchParams.set("organization", params.organization);
    if (params.extraParams) {
      for (const [k, v] of Object.entries(params.extraParams)) {
        url.searchParams.set(k, v);
      }
    }
    return url.toString();
  }

  /**
   * Exchange an authorization code + PKCE code_verifier for tokens.
   */
  async exchangeCode(params: ExchangeCodeParams): Promise<TokenResponse> {
    if (!params.code || params.code.trim() === "") {
      throw new Error("code is required");
    }
    if (!params.codeVerifier || params.codeVerifier.trim() === "") {
      throw new Error("codeVerifier is required");
    }
    const redirectUri = params.redirectUri
      ? validateHttpUrl(params.redirectUri, "redirectUri")
      : this.defaultRedirectUri;
    if (!redirectUri) {
      throw new Error("redirectUri must be provided in client config or exchangeCode params");
    }

    const form = new URLSearchParams();
    form.set("grant_type", "authorization_code");
    form.set("code", params.code);
    form.set("redirect_uri", redirectUri);
    form.set("code_verifier", params.codeVerifier);

    return this.postTokenEndpoint(form, params.dpopProof, params.extraHeaders);
  }

  /**
   * Refresh an access token using a refresh_token grant.
   */
  async refreshToken(params: RefreshTokenParams): Promise<TokenResponse> {
    if (!params.refreshToken || params.refreshToken.trim() === "") {
      throw new Error("refreshToken is required");
    }
    const form = new URLSearchParams();
    form.set("grant_type", "refresh_token");
    form.set("refresh_token", params.refreshToken);
    if (params.scopes && params.scopes.length > 0) {
      form.set("scope", params.scopes.join(" "));
    }

    return this.postTokenEndpoint(form, params.dpopProof, params.extraHeaders);
  }

  /**
   * Revoke an access or refresh token (RFC 7009).
   */
  async revokeToken(params: RevokeTokenParams): Promise<void> {
    if (!params.token || params.token.trim() === "") {
      throw new Error("token is required");
    }
    const endpoint =
      this.discoveryCache?.revocation_endpoint ?? this.defaultEndpoints().revocation_endpoint!;
    const form = new URLSearchParams();
    form.set("token", params.token);
    if (params.tokenTypeHint) {
      form.set("token_type_hint", params.tokenTypeHint);
    }
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
      ...this.applyClientAuth(form),
      ...(params.extraHeaders ?? {}),
    };
    const res = await this.fetchFn(endpoint, {
      method: "POST",
      headers,
      body: form.toString(),
    });
    if (!res.ok) {
      const body = await this.parseResponseBody(res);
      throw this.toHttpError("Token revocation failed", res.status, body);
    }
  }

  /**
   * Fetch OIDC UserInfo claims using Bearer or DPoP authorization.
   */
  async userInfo(accessToken: string, options: UserInfoOptions = {}): Promise<UserInfoResponse> {
    if (!accessToken || accessToken.trim() === "") {
      throw new Error("accessToken is required");
    }
    const endpoint =
      this.discoveryCache?.userinfo_endpoint ?? this.defaultEndpoints().userinfo_endpoint!;
    const dpopProof =
      options.dpopProof ??
      (this.dpopProofProvider
        ? await this.dpopProofProvider({ method: "GET", url: endpoint, accessToken })
        : undefined);

    const headers: Record<string, string> = {
      Accept: "application/json",
      Authorization: dpopProof ? `DPoP ${accessToken}` : `Bearer ${accessToken}`,
      ...(dpopProof ? { DPoP: dpopProof } : {}),
      ...(options.extraHeaders ?? {}),
    };

    const res = await this.fetchFn(endpoint, { method: "GET", headers });
    const body = await this.parseResponseBody(res);
    if (!res.ok) {
      throw this.toHttpError("UserInfo request failed", res.status, body);
    }
    if (!body || typeof body !== "object") {
      throw new Error("UserInfo response is not a JSON object");
    }
    return body as UserInfoResponse;
  }

  /**
   * Build an RP-initiated logout URL.
   */
  logoutUrl(params: LogoutUrlParams = {}): string {
    const endpoint =
      this.discoveryCache?.end_session_endpoint ?? this.defaultEndpoints().end_session_endpoint!;
    const url = new URL(endpoint);
    if (params.idTokenHint) {
      url.searchParams.set("id_token_hint", params.idTokenHint);
    }
    const postLogoutRedirectUri = params.postLogoutRedirectUri
      ? validateHttpUrl(params.postLogoutRedirectUri, "postLogoutRedirectUri")
      : this.defaultPostLogoutRedirectUri;
    if (postLogoutRedirectUri) {
      url.searchParams.set("post_logout_redirect_uri", postLogoutRedirectUri);
    }
    if (params.includeClientId !== false) {
      url.searchParams.set("client_id", this.clientId);
    }
    if (params.state) {
      url.searchParams.set("state", params.state);
    }
    return url.toString();
  }

  /**
   * Verify an ID token or access token issued by this realm using Web Crypto SubtleCrypto.
   */
  async verifyToken(
    token: string,
    options: Partial<Omit<VerifyJwtOptions, "expectedIssuer">> & {
      expectedAudience?: string | string[];
      jwks?: JwksDocument;
    } = {},
  ): Promise<VerifiedJwt> {
    return verifyJwt(token, {
      ...options,
      expectedIssuer: this.issuer,
      expectedAudience: options.expectedAudience ?? this.clientId,
      jwks: options.jwks,
      jwksCache: options.jwks ? undefined : this.jwksCache,
      fetch: options.fetch ?? this.fetchFn,
    });
  }

  private applyClientAuth(form: URLSearchParams): Record<string, string> {
    const headers: Record<string, string> = {};
    if (!this.clientSecret) {
      form.set("client_id", this.clientId);
      return headers;
    }
    if (this.authMethod === "client_secret_post") {
      form.set("client_id", this.clientId);
      form.set("client_secret", this.clientSecret);
    } else {
      headers.Authorization = encodeBasicAuth(this.clientId, this.clientSecret);
    }
    return headers;
  }

  private async postTokenEndpoint(
    form: URLSearchParams,
    explicitDpopProof?: string,
    extraHeaders?: Record<string, string>,
  ): Promise<TokenResponse> {
    const endpoint =
      this.discoveryCache?.token_endpoint ?? this.defaultEndpoints().token_endpoint;
    const dpopProof =
      explicitDpopProof ??
      (this.dpopProofProvider
        ? await this.dpopProofProvider({ method: "POST", url: endpoint })
        : undefined);

    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
      ...this.applyClientAuth(form),
      ...(dpopProof ? { DPoP: dpopProof } : {}),
      ...(extraHeaders ?? {}),
    };

    const res = await this.fetchFn(endpoint, {
      method: "POST",
      headers,
      body: form.toString(),
    });
    const body = await this.parseResponseBody(res);
    if (!res.ok) {
      throw this.toHttpError("Token endpoint request failed", res.status, body);
    }
    if (!body || typeof body !== "object" || typeof (body as TokenResponse).access_token !== "string") {
      throw new Error("Token response missing access_token");
    }
    return body as TokenResponse;
  }

  private async parseResponseBody(res: Response): Promise<unknown> {
    const text = await res.text();
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }

  private toHttpError(prefix: string, status: number, body: unknown): IsAuthRiskHttpError {
    let oauthError: string | undefined;
    let oauthErrorDescription: string | undefined;
    if (body && typeof body === "object") {
      const record = body as Record<string, unknown>;
      if (typeof record.error === "string") oauthError = record.error;
      if (typeof record.error_description === "string") {
        oauthErrorDescription = record.error_description;
      }
    }
    const detail = oauthError
      ? `${oauthError}${oauthErrorDescription ? `: ${oauthErrorDescription}` : ""}`
      : `HTTP ${status}`;
    return new IsAuthRiskHttpError(
      `${prefix} (${detail})`,
      status,
      body,
      oauthError,
      oauthErrorDescription,
    );
  }
}
