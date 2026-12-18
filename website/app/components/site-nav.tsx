type SiteNavProps = {
  current?: "home" | "docs";
};

const GITHUB_URL = "https://github.com/Nondukishor/isauthrisk.com";

export function SiteNav({ current = "home" }: SiteNavProps) {
  const isHome = current === "home";
  const p = isHome ? "" : "/";

  return (
    <header className="nav nav--centre">
      <div className="wrap nav__bar">
        <a className="skip-link" href="#top">
          Skip to content
        </a>
        <a className="nav__logo" href={isHome ? "#top" : "/"}>
          <span className="mark mark--initial" aria-hidden="true">
            i
          </span>
          isauthrisk.com
        </a>
        <nav className="nav__links" aria-label="Main">
          <div className="nav__item">
            <a className="nav__link" href={`${p}#capabilities`}>
              Capabilities{" "}
              <svg className="chev" viewBox="0 0 12 12" aria-hidden="true">
                <path
                  d="M3 4.5l3 3 3-3"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </a>
            <div className="nav__menu">
              <div className="wrap grid">
                <div className="menu-col span-3">
                  <p className="t-label">Protocols</p>
                  <a href="/docs/oidc-oauth">
                    OAuth 2.0 and OIDC
                    <span>PKCE, PAR, DPoP, JAR, DCR</span>
                  </a>
                  <a href="/docs/authentication-mfa">
                    Passkeys and MFA
                    <span>WebAuthn, TOTP, step-up ACR</span>
                  </a>
                  <a href="/docs/federation-scim">
                    Federation and SCIM
                    <span>SAML 2.0, LDAPS, Kerberos</span>
                  </a>
                </div>
                <div className="menu-col span-3">
                  <p className="t-label">Platform</p>
                  <a href="/docs/concepts">
                    Organization trees
                    <span>Unlimited depth with RBAC</span>
                  </a>
                  <a href="/docs/extensibility-actions">
                    WebAssembly actions
                    <span>Wasmtime hooks and streams</span>
                  </a>
                  <a href="/docs/cli-mcp-plugin">
                    CLI and MCP server
                    <span>21 tools for coding agents</span>
                  </a>
                </div>
                <div className="menu-col span-3">
                  <p className="t-label">Operations</p>
                  <a href="/docs/quickstart">
                    Local quickstart
                    <span>Docker Compose in minutes</span>
                  </a>
                  <a href="/docs/security-operations">
                    Security status
                    <span>Audit chain and threat model</span>
                  </a>
                  <a href={`${GITHUB_URL}/releases/tag/v1.0.0`} target="_blank" rel="noreferrer">
                    Release v1.0.0
                    <span>Changelog and Apache-2.0 source</span>
                  </a>
                </div>
              </div>
            </div>
          </div>
          <div className="nav__item">
            <a className="nav__link" href={`${p}#architecture`}>
              Architecture
            </a>
          </div>
          <div className="nav__item">
            <a className="nav__link" href={`${p}#security`}>
              Security
            </a>
          </div>
          <div className="nav__item">
            <a
              className="nav__link"
              href="/docs"
              aria-current={current === "docs" ? "page" : undefined}
            >
              Docs
            </a>
          </div>
        </nav>
        <div className="nav__actions">
          <a className="nav__link" href={GITHUB_URL} target="_blank" rel="noreferrer">
            GitHub
          </a>
          <a className="btn btn--primary" href="/docs/quickstart">
            Get v1.0
          </a>
        </div>
        <button className="nav__toggle" type="button" aria-expanded="false" aria-label="Menu">
          <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true">
            <path
              d="M2 5h14M2 13h14"
              stroke="currentColor"
              strokeWidth="1.6"
              strokeLinecap="round"
            />
          </svg>
        </button>
      </div>
    </header>
  );
}
