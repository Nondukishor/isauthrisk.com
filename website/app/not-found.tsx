import { SiteNav } from "./components/site-nav";

export default function NotFoundPage() {
  return (
    <>
      <SiteNav current="home" />
      <main id="top" className="docs-page">
        <div className="wrap" style={{ maxWidth: 680 }}>
          <p className="t-label" style={{ color: "var(--accent)", margin: 0 }}>
            404 · Page not found
          </p>
          <h1
            style={{
              fontFamily: "var(--font-display)",
              fontWeight: "var(--display-weight)",
              fontSize: "clamp(32px, 4vw, 52px)",
              lineHeight: 1.08,
              letterSpacing: "var(--display-tracking)",
              margin: "16px 0",
            }}
          >
            This route does not exist on isauthrisk.com
          </h1>
          <p className="t-lead muted" style={{ margin: "0 0 28px" }}>
            Open the v1.0.0 homepage or browse all 9 developer guides in the documentation portal.
          </p>
          <div className="btn-row">
            <a className="btn btn--primary" href="/">
              Return home
            </a>
            <a className="btn btn--secondary" href="/docs">
              Read the docs
            </a>
          </div>
        </div>
      </main>
    </>
  );
}
