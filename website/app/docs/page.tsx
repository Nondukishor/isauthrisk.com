import type { Metadata } from "next";
import { DOC_GUIDES } from "@/content/docs";
import { DocsSearchGrid } from "@/app/components/docs-client";
import { SiteNav } from "@/app/components/site-nav";

export const metadata: Metadata = {
  title: "Developer Documentation",
  description:
    "Nine developer guides for isauthrisk.com v1.0.0: local quickstart, N-level organizations, OAuth/OIDC extensions, passkeys, SAML 2.0, SCIM, WASM actions, CLI/MCP, and security status.",
  alternates: {
    canonical: "https://isauthrisk.com/docs",
  },
};

const GITHUB_URL = "https://github.com/Nondukishor/isauthrisk.com";

export default function DocsIndexPage() {
  return (
    <>
      <SiteNav current="docs" />
      <main id="top" className="docs-page">
        <div className="wrap">
          <div className="docs-header">
            <p className="t-label" style={{ color: "var(--accent)", margin: 0 }}>
              v1.0.0 Documentation · 9 guides
            </p>
            <h1>Developer documentation for isauthrisk.com</h1>
            <p className="docs-lead">
              Run the Rust and PostgreSQL 17 identity engine locally, integrate OIDC or SAML 2.0 applications, configure passkeys, and automate realms with CLI and MCP tools.
            </p>
            <div className="btn-row" style={{ marginTop: 24 }}>
              <a className="btn btn--primary" href="/docs/quickstart">
                Start quickstart
              </a>
              <a className="btn btn--secondary" href="/docs/cli-mcp-plugin">
                Open CLI and MCP guide
              </a>
              <a
                className="btn btn--secondary"
                href={`${GITHUB_URL}/tree/main/docs`}
                target="_blank"
                rel="noreferrer"
              >
                Browse GitHub docs
              </a>
            </div>
          </div>

          <DocsSearchGrid guides={DOC_GUIDES} />
        </div>
      </main>
      <footer className="docs-footer-mini">
        <div className="wrap" style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 16 }}>
          <span>&copy; 2026 isauthrisk.com · v1.0.0 · Apache License 2.0</span>
          <div style={{ display: "flex", gap: 20 }}>
            <a href="/">Home</a>
            <a href="/docs/quickstart">Quickstart</a>
            <a href="/docs/security-operations">Security status</a>
            <a href={GITHUB_URL} target="_blank" rel="noreferrer">
              GitHub
            </a>
          </div>
        </div>
      </footer>
    </>
  );
}
