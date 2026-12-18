import type { CSSProperties } from "react";
import { SiteNav } from "./components/site-nav";

const GITHUB_URL = "https://github.com/Nondukishor/isauthrisk.com";
const RELEASE_URL = `${GITHUB_URL}/releases/tag/v1.0.0`;

const STACK_ICONS = [
  { name: "Rust", file: "rust.svg" },
  { name: "PostgreSQL 17", file: "postgres.svg" },
  { name: "Next.js", file: "nextjs.svg" },
  { name: "WebAssembly", file: "webassembly.svg" },
  { name: "Kubernetes", file: "kubernetes.svg" },
  { name: "Docker", file: "docker.svg" },
  { name: "Grafana", file: "grafana.svg" },
  { name: "GitHub", file: "github.svg" },
];

const ARCHITECTURE_BOWTIE_SPEC = JSON.stringify({
  layout: "bowtie",
  alt: "Browser passkeys, OAuth clients, and enterprise brokers flow through the Rust SeaORM core into PostgreSQL 17, SCIM provisioning, and Grafana telemetry.",
  ground: "glow",
  size: "band",
  sources: [
    { label: "Next.js Consoles", icon: "nextjs", sub: "Passkeys · MFA" },
    { label: "Workloads", icon: "kubernetes", sub: "DPoP · SPIFFE" },
    { label: "CLI & MCP", icon: "claude-code", sub: "21 agent tools" },
  ],
  core: { label: "identity-api", icon: "rust" },
  targets: [
    { label: "PostgreSQL 17", icon: "postgres", sub: "SeaORM 2.0" },
    { label: "WASM Runner", icon: "webassembly", sub: "Wasmtime" },
    { label: "Observability", icon: "grafana", sub: "OTel · Loki" },
    { label: "Docker Stack", icon: "docker", sub: "2-node HA" },
  ],
});

function ArrowGlyph() {
  return (
    <svg className="m-arrow" viewBox="0 0 12 12" aria-hidden="true">
      <path className="m-arrow__stem" d="M1 6h8" />
      <path className="m-arrow__head" d="M4.5 2.5 8 6l-3.5 3.5" />
    </svg>
  );
}

export default function HomePage() {
  return (
    <>
      <SiteNav current="home" />

      <main id="top">
        {/* Screen 1: Dealt split hero — live HTML product window, zero stock art */}
        <section className="hero hero--split" data-enter="" aria-labelledby="hero-h">
          <div className="wrap">
            <div className="hero-text grid hero__grid">
              <div className="hero__text span-5">
                <p className="hero__kicker">
                  <span className="dot" aria-hidden="true" />
                  v1.0.0 released · Apache-2.0 open source · PostgreSQL 17
                </p>
                <h1 id="hero-h">Rust IAM for multi-tenant SaaS</h1>
                <p className="hero__lead">
                  OAuth 2.0, OpenID Connect, SAML 2.0, passkeys, and unlimited-depth organization trees in one stateless Rust binary backed by SeaORM 2.0.
                </p>
                <div className="btn-row">
                  <a className="btn btn--primary" href="/docs/quickstart">
                    Get v1.0
                    <ArrowGlyph />
                  </a>
                  <a className="btn btn--secondary" href="/docs">
                    Read the docs
                  </a>
                </div>
              </div>

              <div className="hero__media hero__media--ui span-6 start-7" data-visual="">
                <div className="stage stage--fade-b">
                  <div
                    className="at-corner fit"
                    style={
                      {
                        "--fit-max": "560px",
                        "--ax": "28px",
                        "--ay": "28px",
                        "--ay-sm": "16px",
                      } as CSSProperties
                    }
                    data-ui-still=""
                  >
                    <div
                      className="ui ui-panel ui-win"
                      data-ui="window"
                      data-open="Active"
                      data-work="Checking"
                      data-done="Verified"
                    >
                      <div className="ui-win__bar">
                        <span className="ui-dots" aria-hidden="true">
                          <i />
                          <i />
                          <i />
                        </span>
                        <span className="ui-win__crumb">
                          isauthrisk <i>/</i> <b>prod-eu</b>
                        </span>
                        <span className="ui-spacer" />
                        <span className="ui-win__search" aria-hidden="true">
                          <span className="ui-win__ph">Filter environment</span>
                          <span className="ui-kbd">/</span>
                        </span>
                      </div>
                      <div className="ui-win__body">
                        <nav className="ui-win__side" aria-hidden="true">
                          <span className="ui-win__nav is-on">
                            Org Trees<em>14</em>
                          </span>
                          <span className="ui-win__nav">
                            OAuth Apps<em>9</em>
                          </span>
                          <span className="ui-win__nav">
                            SAML &amp; LDAP<em>3</em>
                          </span>
                          <span className="ui-win__nav">Audit Chain</span>
                          <span className="ui-win__label">Environments</span>
                          <span className="ui-win__nav">
                            <span className="ui-win__hash">#</span>prod-eu
                          </span>
                          <span className="ui-win__nav">
                            <span className="ui-win__hash">#</span>stage-us
                          </span>
                        </nav>
                        <div className="ui-win__main">
                          <div className="ui-win__cols" aria-hidden="true">
                            <span>Node</span>
                            <span>Policy</span>
                            <span>State</span>
                            <span>Depth</span>
                          </div>
                          <ul className="ui-win__rows">
                            <li className="ui-win__row" data-row="">
                              <span className="ui-avatar" data-tone="1">
                                KF
                              </span>
                              <span className="ui-win__who">Karo Freight</span>
                              <span className="ui-win__sub">Subtree admin · Passkey</span>
                              <span className="ui-win__st is-done" data-st="">
                                Active
                              </span>
                              <span className="ui-win__age">L0</span>
                            </li>
                            <li className="ui-win__row" data-row="">
                              <span className="ui-avatar" data-tone="3">
                                EM
                              </span>
                              <span className="ui-win__who">EMEA Region</span>
                              <span className="ui-win__sub">PKCE S256 · DPoP ES256</span>
                              <span className="ui-win__st is-done" data-st="">
                                Active
                              </span>
                              <span className="ui-win__age">L1</span>
                            </li>
                            <li className="ui-win__row" data-row="">
                              <span className="ui-avatar" data-tone="4">
                                PY
                              </span>
                              <span className="ui-win__who">Payments Unit</span>
                              <span className="ui-win__sub">Step-up ACR loa:2</span>
                              <span className="ui-win__st" data-st="">
                                Enforced
                              </span>
                              <span className="ui-win__age">L2</span>
                            </li>
                            <li className="ui-win__row" data-row="">
                              <span className="ui-avatar" data-tone="2">
                                BI
                              </span>
                              <span className="ui-win__who">Billing Ops</span>
                              <span className="ui-win__sub">SCIM 2.0 · SAML IdP</span>
                              <span className="ui-win__st is-done" data-st="">
                                Synced
                              </span>
                              <span className="ui-win__age">L3</span>
                            </li>
                            <li className="ui-win__row" data-row="">
                              <span className="ui-avatar" data-tone="5">
                                AU
                              </span>
                              <span className="ui-win__who">Audit Checkpoint</span>
                              <span className="ui-win__sub">Ed25519 · SHA-256 chain</span>
                              <span className="ui-win__st is-done" data-st="">
                                Sealed
                              </span>
                              <span className="ui-win__age">L0</span>
                            </li>
                            <li className="ui-win__row" data-row="">
                              <span className="ui-avatar" data-tone="1">
                                PK
                              </span>
                              <span className="ui-win__who">Passkey FIDO2</span>
                              <span className="ui-win__sub">WebAuthn Conditional UI</span>
                              <span className="ui-win__st is-done" data-st="">
                                Active
                              </span>
                              <span className="ui-win__age">L1</span>
                            </li>
                            <li className="ui-win__row" data-row="">
                              <span className="ui-avatar" data-tone="3">
                                TX
                              </span>
                              <span className="ui-win__who">Token Exchange</span>
                              <span className="ui-win__sub">RFC 8693 · Allowlisted</span>
                              <span className="ui-win__st" data-st="">
                                Scoped
                              </span>
                              <span className="ui-win__age">L2</span>
                            </li>
                          </ul>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
                <div className="ly-float">
                  <div className="ly-float__row">
                    <span className="ly-live">v1.0.0 · SeaORM 2.0</span>
                    <span>PG 17</span>
                  </div>
                  <div className="ly-float__title">114 migrations and 127 typed entities</div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Screen 2: Local stack workbench (5/7 split with live terminal-run) */}
        <section className="section" id="workbench" aria-labelledby="workbench-h">
          <div className="wrap">
            <div className="grid">
              <div className="span-5">
                <div className="section-head">
                  <h2 id="workbench-h">Local IAM server stack</h2>
                  <p>
                    One Docker Compose script boots PostgreSQL 17, the Rust API, admin consoles, and Grafana dashboards.
                  </p>
                </div>
                <ul className="rows">
                  <li>
                    <span className="rows__name">
                      PostgreSQL 17 database
                      <small>114 forward-only migrations and closure tables</small>
                    </span>
                    <span className="rows__value">:5432</span>
                  </li>
                  <li>
                    <span className="rows__name">
                      Rust identity API
                      <small>OIDC, SAML 2.0, SCIM, and SeaORM 2.0 migrations</small>
                    </span>
                    <span className="rows__value">:8080</span>
                  </li>
                  <li>
                    <span className="rows__name">
                      Admin and account console
                      <small>Tenant management, passkeys, and hosted login UI</small>
                    </span>
                    <span className="rows__value">:3000</span>
                  </li>
                  <li>
                    <span className="rows__name">
                      CLI and MCP server
                      <small>Zero-dependency Node 22 tooling with 21 MCP tools</small>
                    </span>
                    <span className="rows__value">stdio</span>
                  </li>
                  <li>
                    <span className="rows__name">
                      Grafana, Loki, and Tempo
                      <small>Pre-provisioned OpenTelemetry and Prometheus metrics</small>
                    </span>
                    <span className="rows__value">:3002</span>
                  </li>
                </ul>
              </div>

              <div className="span-6 start-7">
                <div className="panel panel--flush">
                  <div className="stage">
                    <div
                      className="at-rise fit"
                      style={
                        {
                          "--fit-max": "520px",
                          "--ax": "max(24px, 50% - 260px)",
                          "--ay": "32px",
                          "--ay-sm": "20px",
                        } as CSSProperties
                      }
                      data-ui-still=""
                    >
                      <div className="ui ui-panel ui-term" data-ui="terminal-run">
                        <div className="ui-term__head">
                          <span className="ui-dots" aria-hidden="true">
                            <i />
                            <i />
                            <i />
                          </span>
                          <span className="ui-term__title">isauthrisk/backend</span>
                          <span className="ui-meta">zsh</span>
                          <span className="ui-spacer" />
                          <span className="ui-chip ui-chip--plain ui-term__branch">v1.0.0</span>
                        </div>
                        <div className="ui-term__screen" data-term-screen="">
                          <div className="ui-term__track" data-term-track="">
                            <div className="ui-term__ln ui-term__cmd">
                              <span className="ui-term__cwd">~/api</span>
                              <span className="ui-term__sig">$</span>
                              <span className="ui-term__typed" data-term-cmd="">
                                cargo test --locked
                              </span>
                            </div>
                            <div className="ui-term__ln ui-term__meter" data-term-out="" data-term-meter="">
                              <span className="ui-term__bar" style={{ "--p": 1 } as CSSProperties}>
                                <i />
                              </span>
                              <span className="ui-term__count" data-term-count="">
                                5 of 5 crates
                              </span>
                            </div>
                            <div className="ui-term__ln ui-term__log" data-term-out="" data-term-step="">
                              <svg className="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true">
                                <path d="m3.5 8.4 2.8 2.8 6.2-6.4" />
                              </svg>
                              <span className="ui-term__path">identity-api</span>
                              <span className="ui-term__n">180 tests</span>
                              <span className="ui-term__t">210ms</span>
                            </div>
                            <div className="ui-term__ln ui-term__log" data-term-out="" data-term-step="">
                              <svg className="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true">
                                <path d="m3.5 8.4 2.8 2.8 6.2-6.4" />
                              </svg>
                              <span className="ui-term__path">identity-domain</span>
                              <span className="ui-term__n">10 tests</span>
                              <span className="ui-term__t">14ms</span>
                            </div>
                            <div className="ui-term__ln ui-term__log" data-term-out="" data-term-step="">
                              <svg className="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true">
                                <path d="m3.5 8.4 2.8 2.8 6.2-6.4" />
                              </svg>
                              <span className="ui-term__path">identity-action-runner</span>
                              <span className="ui-term__n">8 tests</span>
                              <span className="ui-term__t">42ms</span>
                            </div>
                            <div className="ui-term__ln ui-term__log" data-term-out="" data-term-step="">
                              <svg className="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true">
                                <path d="m3.5 8.4 2.8 2.8 6.2-6.4" />
                              </svg>
                              <span className="ui-term__path">identity-migration</span>
                              <span className="ui-term__n">1 test</span>
                              <span className="ui-term__t">4ms</span>
                            </div>
                            <div className="ui-term__ln ui-term__gap" data-term-out="" aria-hidden="true" />
                            <div className="ui-term__ln ui-term__sum" data-term-out="">
                              <span className="ui-term__key">Unit tests</span>
                              <span className="ui-term__val">199 passed</span>
                              <span className="ui-term__dim">(0 failed)</span>
                            </div>
                            <div className="ui-term__ln ui-term__sum" data-term-out="">
                              <span className="ui-term__key">PG 17 E2E</span>
                              <span className="ui-term__val">494 checks</span>
                              <span className="ui-term__dim">(9 suites)</span>
                            </div>
                            <div className="ui-term__ln ui-term__done" data-term-out="" data-term-done="">
                              <span className="ui-term__ok">
                                <svg viewBox="0 0 16 16" aria-hidden="true">
                                  <path d="m4.5 8.3 2.4 2.4 4.6-5" />
                                </svg>
                              </span>
                              <b>Done</b>
                              <span className="ui-term__dim">clippy -D warnings clean</span>
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Screen 3-4: 2x2 Capabilities on surface ground (surface-pairs rhythm) */}
        <section
          className="section g2 ground-surface"
          id="capabilities"
          aria-labelledby="capabilities-h"
        >
          <div className="wrap">
            <div className="group">
              <div className="section-head">
                <h2 id="capabilities-h">
                  Core IAM features.{" "}
                  <span className="muted">Every protocol boundary fails closed by default.</span>
                </h2>
              </div>

              <div className="grid">
                <article className="card card--row card--open span-6">
                  <h3>PostgreSQL organization trees</h3>
                  <p>
                    Store nested customer hierarchies with PostgreSQL closure tables, subtree role scope, and outranking guards.
                  </p>
                  <div className="panel">
                    <div className="stage stage--fade-b">
                      <div
                        className="at-rise fit"
                        style={
                          {
                            "--fit-max": "420px",
                            "--ax": "max(24px, 50% - 210px)",
                            "--ay": "36px",
                            "--ay-sm": "16px",
                          } as CSSProperties
                        }
                        data-ui-still=""
                      >
                        <div className="ui ui-notify" data-ui="notify">
                          <ul className="ui-notify__list" data-notify-list="">
                            <li className="ui-note">
                              <span className="ui-agent ui-note__av" aria-hidden="true" />
                              <span className="ui-note__text">
                                <span className="ui-note__title">
                                  Subtree role granted<time>now</time>
                                </span>
                                <span className="ui-note__body">
                                  EMEA Region inherited admin:users:manage
                                </span>
                              </span>
                              <span className="ui-btn ui-btn--sm ui-note__btn">Audit</span>
                            </li>
                            <li className="ui-note">
                              <span className="ui-avatar ui-note__av" data-tone="5">
                                PG
                              </span>
                              <span className="ui-note__text">
                                <span className="ui-note__title">
                                  Cycle reparent rejected<time>2m</time>
                                </span>
                                <span className="ui-note__body">
                                  Closure trigger blocked ancestor loop
                                </span>
                              </span>
                            </li>
                            <li className="ui-note">
                              <span className="ui-note__ico">
                                <svg className="ui-icon" viewBox="0 0 16 16" aria-hidden="true">
                                  <path d="m3.5 8.4 2.8 2.8 6.2-6.4" />
                                </svg>
                              </span>
                              <span className="ui-note__text">
                                <span className="ui-note__title">
                                  Ed25519 checkpoint signed<time>8m</time>
                                </span>
                                <span className="ui-note__body">
                                  Tenant hash chain verified offline
                                </span>
                              </span>
                            </li>
                          </ul>
                        </div>
                      </div>
                    </div>
                  </div>
                </article>

                <article className="card card--row card--open span-6">
                  <h3>OAuth 2.0 and OIDC policies</h3>
                  <p>
                    Require PKCE S256, ES256 DPoP, PAR, JAR request objects, and refresh rotation with replay revocation.
                  </p>
                  <div className="panel">
                    <div className="stage">
                      <div
                        className="at-right"
                        style={
                          {
                            "--ax": "32px",
                            "--ay": "24px",
                            "--ay-sm": "12px",
                          } as CSSProperties
                        }
                        data-ui-loop=""
                      >
                        <div className="ui ui-panel ui-toggles" data-ui="toggles">
                          <div className="ui-head">
                            <svg
                              className="ui-icon ui-toggles__ico"
                              viewBox="0 0 16 16"
                              aria-hidden="true"
                            >
                              <path d="M8 1.8 13 4v3.6c0 3-2.1 5.4-5 6.6-2.9-1.2-5-3.6-5-6.6V4z" />
                              <path d="m5.8 8 1.6 1.6 3-3.2" />
                            </svg>
                            <div className="ui-title">Environment protocol policy</div>
                            <span className="ui-spacer" />
                            <div className="ui-meta" data-tg-count="">
                              3 of 4 on
                            </div>
                          </div>
                          <ul className="ui-toggles__list">
                            <li className="ui-tg">
                              <span className="ui-tg__text">
                                <span className="ui-tg__label">Require PKCE S256</span>
                                <span className="ui-tg__sub">Reject plain or missing verifiers</span>
                              </span>
                              <button
                                className="ui-switch is-on"
                                type="button"
                                role="switch"
                                aria-checked="true"
                                aria-label="Require PKCE S256"
                              >
                                <i />
                              </button>
                            </li>
                            <li className="ui-tg">
                              <span className="ui-tg__text">
                                <span className="ui-tg__label">Sender-constrained DPoP</span>
                                <span className="ui-tg__sub">ES256 proof with replay table</span>
                              </span>
                              <button
                                className="ui-switch is-on"
                                type="button"
                                role="switch"
                                aria-checked="true"
                                aria-label="Sender-constrained DPoP"
                              >
                                <i />
                              </button>
                            </li>
                            <li className="ui-tg">
                              <span className="ui-tg__text">
                                <span className="ui-tg__label">Email-only account auto-link</span>
                                <span className="ui-tg__sub">Disabled across all external IdPs</span>
                              </span>
                              <button
                                className="ui-switch"
                                type="button"
                                role="switch"
                                aria-checked="false"
                                aria-label="Email-only account auto-link"
                              >
                                <i />
                              </button>
                            </li>
                            <li className="ui-tg">
                              <span className="ui-tg__text">
                                <span className="ui-tg__label">Signed request objects (JAR)</span>
                                <span className="ui-tg__sub">RFC 9101 composed with PAR</span>
                              </span>
                              <button
                                className="ui-switch is-on"
                                type="button"
                                role="switch"
                                aria-checked="true"
                                aria-label="Signed request objects"
                              >
                                <i />
                              </button>
                            </li>
                          </ul>
                        </div>
                      </div>
                    </div>
                  </div>
                </article>
              </div>
            </div>

            <div className="grid">
              <article className="card card--row card--open span-6">
                <h3>SAML 2.0, LDAP, and Kerberos</h3>
                <p>
                  Verify SAML 2.0 XML signatures with xmlsec1, sync read-only LDAPS directories, and accept SPNEGO tickets.
                </p>
                <div className="panel">
                  <div className="stage stage--fade-b">
                    <div
                      className="at-rise fit"
                      style={
                        {
                          "--fit-max": "420px",
                          "--ax": "max(24px, 50% - 210px)",
                          "--ay": "28px",
                          "--ay-sm": "14px",
                        } as CSSProperties
                      }
                      data-ui-still=""
                    >
                      <div className="ui ui-notify" data-ui="notify">
                        <ul className="ui-notify__list" data-notify-list="">
                          <li className="ui-note">
                            <span className="ui-avatar ui-note__av" data-tone="1">
                              SA
                            </span>
                            <span className="ui-note__text">
                              <span className="ui-note__title">
                                SAML 2.0 xmlsec1 verified<time>14ms</time>
                              </span>
                              <span className="ui-note__body">
                                Signed POST assertion pinned to SP cert
                              </span>
                            </span>
                            <span className="ui-btn ui-btn--sm ui-note__btn">IdP</span>
                          </li>
                          <li className="ui-note">
                            <span className="ui-avatar ui-note__av" data-tone="3">
                              LD
                            </span>
                            <span className="ui-note__text">
                              <span className="ui-note__title">
                                LDAPS paged sync complete<time>1m</time>
                              </span>
                              <span className="ui-note__body">
                                Read-only stable-ID mapping applied
                              </span>
                            </span>
                          </li>
                          <li className="ui-note">
                            <span className="ui-avatar ui-note__av" data-tone="4">
                              KR
                            </span>
                            <span className="ui-note__text">
                              <span className="ui-note__title">
                                Kerberos SPNEGO accepted<time>4m</time>
                              </span>
                              <span className="ui-note__body">
                                NTLM downgrade refused · Replay checked
                              </span>
                            </span>
                          </li>
                        </ul>
                      </div>
                    </div>
                  </div>
                </div>
              </article>

              <article className="card card--row card--open span-6">
                <h3>WebAssembly actions and API tools</h3>
                <p>
                  Execute fuel-bounded Wasmtime actions, stream HMAC-signed audit events, and script tenants with 21 MCP tools.
                </p>
                <div className="panel">
                  <div className="stage stage--fade-b">
                    <div
                      className="at-corner fit"
                      style={
                        {
                          "--fit-max": "460px",
                          "--ax": "24px",
                          "--ay": "28px",
                          "--ay-sm": "16px",
                        } as CSSProperties
                      }
                      data-ui-still=""
                    >
                      <div className="ui ui-panel ui-win" data-ui="window">
                        <div className="ui-win__bar">
                          <span className="ui-dots" aria-hidden="true">
                            <i />
                            <i />
                            <i />
                          </span>
                          <span className="ui-win__crumb">
                            packages <i>/</i> <b>mcp · 21 tools</b>
                          </span>
                        </div>
                        <div className="ui-win__body">
                          <nav className="ui-win__side" aria-hidden="true">
                            <span className="ui-win__nav is-on">
                              MCP Tools<em>21</em>
                            </span>
                            <span className="ui-win__nav">
                              WASM<em>4</em>
                            </span>
                            <span className="ui-win__nav">
                              CLI Init<em>5</em>
                            </span>
                            <span className="ui-win__nav">Streams</span>
                          </nav>
                          <div className="ui-win__main">
                            <div className="ui-win__cols" aria-hidden="true">
                              <span>Tool</span>
                              <span>Target</span>
                              <span>Guard</span>
                              <span>Mode</span>
                            </div>
                            <ul className="ui-win__rows">
                              <li className="ui-win__row" data-row="">
                                <span className="ui-avatar" data-tone="1">
                                  MC
                                </span>
                                <span className="ui-win__who">create_organization</span>
                                <span className="ui-win__sub">N-level org node</span>
                                <span className="ui-win__st is-done" data-st="">
                                  Session
                                </span>
                                <span className="ui-win__age">MCP</span>
                              </li>
                              <li className="ui-win__row" data-row="">
                                <span className="ui-avatar" data-tone="3">
                                  CL
                                </span>
                                <span className="ui-win__who">generate_integration</span>
                                <span className="ui-win__sub">Next.js PKCE S256</span>
                                <span className="ui-win__st is-done" data-st="">
                                  Verified
                                </span>
                                <span className="ui-win__age">CLI</span>
                              </li>
                              <li className="ui-win__row" data-row="">
                                <span className="ui-avatar" data-tone="4">
                                  WA
                                </span>
                                <span className="ui-win__who">claim_mapper.wasm</span>
                                <span className="ui-win__sub">0 imports · Fuel cap</span>
                                <span className="ui-win__st is-done" data-st="">
                                  Sandbox
                                </span>
                                <span className="ui-win__age">WASM</span>
                              </li>
                              <li className="ui-win__row" data-row="">
                                <span className="ui-avatar" data-tone="2">
                                  AP
                                </span>
                                <span className="ui-win__who">update_settings</span>
                                <span className="ui-win__sub">Branding &amp; lockout</span>
                                <span className="ui-win__st" data-st="">
                                  Audited
                                </span>
                                <span className="ui-win__age">API</span>
                              </li>
                              <li className="ui-win__row" data-row="">
                                <span className="ui-avatar" data-tone="5">
                                  ST
                                </span>
                                <span className="ui-win__who">siem_stream</span>
                                <span className="ui-win__sub">HMAC-SHA256 webhook</span>
                                <span className="ui-win__st is-done" data-st="">
                                  Signed
                                </span>
                                <span className="ui-win__age">Hook</span>
                              </li>
                            </ul>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* Screen 5: Architecture Bowtie Diagram + Dealt Counter-Rolls Proof Moment */}
        <section className="section" id="architecture" aria-labelledby="architecture-h">
          <div className="wrap">
            <div className="section-head">
              <h2 id="architecture-h">Rust, SeaORM 2.0, and PostgreSQL 17 architecture</h2>
              <p>
                Every token mint, organization check, and migration runs through five Rust crates with zero direct sqlx calls.
              </p>
            </div>

            <div className="panel arch-panel" data-visual="">
              <div
                className="dg"
                data-diagram={ARCHITECTURE_BOWTIE_SPEC}
                data-icon-base="/assets/icons"
              />
            </div>

            <div className="grid proof-row" data-moment="counter-rolls">
              <div className="span-3">
                <p className="t-stat">199</p>
                <p className="proof-label">Rust unit tests passing across 5 workspace crates</p>
              </div>
              <div className="span-3">
                <p className="t-stat">127</p>
                <p className="proof-label">Typed SeaORM 2.0 dense database entities</p>
              </div>
              <div className="span-3">
                <p className="t-stat">114</p>
                <p className="proof-label">Forward-only PostgreSQL 17 SQL migrations</p>
              </div>
              <div className="span-3">
                <p className="t-stat">494</p>
                <p className="proof-label">Live PostgreSQL E2E checks across 9 suites</p>
              </div>
            </div>
          </div>
        </section>

        {/* Screen 6: Security Status & Open FAQ (no accordion per tasteskill) */}
        <section
          className="section ground-surface"
          id="security"
          aria-labelledby="security-h"
        >
          <div className="wrap">
            <div className="section-head">
              <h2 id="security-h">Questions about v1.0.0 and security</h2>
              <p>
                Version 1.0.0 ships under Apache License 2.0 with local regression evidence and transparent audit status.
              </p>
            </div>

            <div className="grid">
              <div className="faq span-6">
                <div className="faq__item">
                  <h3>Has v1.0.0 completed a third-party security audit?</h3>
                  <p>
                    Not yet. Local protocol, xmlsec1 SAML, rate-limit, and audit-chain suites pass; review{" "}
                    <a className="link" href="/docs/security-operations">
                      Security and operations
                    </a>{" "}
                    before exposing an instance on the public internet.
                  </p>
                </div>
                <div className="faq__item">
                  <h3>How do IAM organizations enforce access?</h3>
                  <p>
                    PostgreSQL stores each tree as an adjacency list plus closure table with cycle-prevention triggers, local or subtree role scope, and delegated admin outranking checks.
                  </p>
                </div>
                <div className="faq__item">
                  <h3>Can existing databases upgrade to SeaORM 2.0?</h3>
                  <p>
                    Yes. Startup automatically adopts legacy _sqlx_migrations rows into seaql_migrations after verifying no prior migration is in a failed state.
                  </p>
                </div>
                <div className="faq__item">
                  <h3>What CLI, MCP, and API tools ship in v1.0.0?</h3>
                  <p>
                    Zero-dependency Node 22 packages provide a workspace CLI, a 21-tool stdio MCP server, and an agent plugin bundle under plugins/isauthrisk.
                  </p>
                </div>
              </div>

              <div className="span-6 start-7 stack-card" data-visual="">
                <p className="t-label">v1.0.0 verified stack</p>
                <div className="stack-icons">
                  {STACK_ICONS.map((item) => (
                    <div key={item.name} className="stack-icon-tile">
                      <img
                        src={`/assets/icons/${item.file}`}
                        alt={item.name}
                        width={28}
                        height={28}
                        loading="lazy"
                      />
                      <span>{item.name}</span>
                    </div>
                  ))}
                </div>
                <a className="link" href="/docs/security-operations">
                  Read security status
                </a>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Screen 7: Dealt Footer Closing (footer--dark + close--word) */}
      <footer
        className="footer closing footer--dark ground-inverse"
        id="contact"
        aria-labelledby="close-h"
      >
        <div className="wrap">
          <div className="closing__cta close--word">
            <div className="section-head--split">
              <div>
                <h2 id="close-h">Start with isauthrisk.com v1.0.0</h2>
                <p className="t-lead">
                  Apache-2.0 source code, Docker quickstart, and 9 developer guides.
                </p>
              </div>
              <a className="btn btn--primary" href="/docs/quickstart">
                Get v1.0
                <ArrowGlyph />
              </a>
            </div>
            <p className="close__word" aria-hidden="true">
              isauthrisk.com
            </p>
          </div>

          <div className="closing__links">
            <div className="grid">
              <div className="span-4 stack-4">
                <a className="nav__logo" href="#top">
                  <span className="mark mark--initial" aria-hidden="true">
                    i
                  </span>
                  isauthrisk.com
                </a>
                <p className="footer__lede">
                  Open-source Rust IAM with OIDC, SAML 2.0, passkeys, SeaORM 2.0, and N-level organizations.
                </p>
              </div>
              <div className="span-2 start-7 footer__col">
                <h3>Documentation</h3>
                <ul>
                  <li>
                    <a href="/docs/quickstart">Quickstart</a>
                  </li>
                  <li>
                    <a href="/docs/oidc-oauth">OAuth and OIDC</a>
                  </li>
                  <li>
                    <a href="/docs/cli-mcp-plugin">CLI and MCP</a>
                  </li>
                </ul>
              </div>
              <div className="span-2 footer__col">
                <h3>Architecture</h3>
                <ul>
                  <li>
                    <a href="/docs/concepts">Organizations</a>
                  </li>
                  <li>
                    <a href="/docs/federation-scim">SAML and SCIM</a>
                  </li>
                  <li>
                    <a href="/docs/security-operations">Security status</a>
                  </li>
                </ul>
              </div>
              <div className="span-2 footer__col">
                <h3>Project</h3>
                <ul>
                  <li>
                    <a href={RELEASE_URL} target="_blank" rel="noreferrer">
                      Release v1.0.0
                    </a>
                  </li>
                  <li>
                    <a href={GITHUB_URL} target="_blank" rel="noreferrer">
                      GitHub source
                    </a>
                  </li>
                  <li>
                    <a href={`${GITHUB_URL}/blob/main/LICENSE`} target="_blank" rel="noreferrer">
                      Apache-2.0 License
                    </a>
                  </li>
                </ul>
              </div>
            </div>
            <div className="footer__legal">
              <span>&copy; 2026 isauthrisk.com · Apache License 2.0</span>
              <span className="t-small muted">
                Product names and logos are trademarks of their owners
              </span>
            </div>
          </div>
        </div>
      </footer>
    </>
  );
}
