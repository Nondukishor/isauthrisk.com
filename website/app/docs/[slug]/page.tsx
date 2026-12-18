import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DOC_GUIDES, DOC_TRACKS, findDocGuide } from "@/content/docs";
import { CopyCodeBlock } from "@/app/components/docs-client";
import { SiteNav } from "@/app/components/site-nav";

type Params = Promise<{ slug: string }>;

export function generateStaticParams() {
  return DOC_GUIDES.map((g) => ({ slug: g.slug }));
}

export async function generateMetadata({ params }: { params: Params }): Promise<Metadata> {
  const { slug } = await params;
  const guide = findDocGuide(slug);
  if (!guide) {
    return { title: "Guide not found" };
  }
  return {
    title: guide.title,
    description: guide.summary,
    alternates: {
      canonical: `https://isauthrisk.com/docs/${guide.slug}`,
    },
  };
}

export default async function DocGuidePage({ params }: { params: Params }) {
  const { slug } = await params;
  const guide = findDocGuide(slug);
  if (!guide) notFound();

  const idx = DOC_GUIDES.findIndex((g) => g.slug === guide.slug);
  const prev = idx > 0 ? DOC_GUIDES[idx - 1] : null;
  const next = idx < DOC_GUIDES.length - 1 ? DOC_GUIDES[idx + 1] : null;

  return (
    <>
      <SiteNav current="docs" />
      <main id="top" className="docs-page">
        <div className="wrap">
          <div className="guide-shell">
            <aside className="guide-side" aria-label="Documentation guides">
              <div className="guide-side__group">
                <a href="/docs" className="t-small" style={{ color: "var(--accent)", fontWeight: 500 }}>
                  ← All 9 guides
                </a>
              </div>
              {DOC_TRACKS.map((track) => (
                <div key={track} className="guide-side__group">
                  <p className="guide-side__label">{track}</p>
                  <ul>
                    {DOC_GUIDES.filter((g) => g.track === track).map((item) => (
                      <li key={item.slug}>
                        <a
                          href={`/docs/${item.slug}`}
                          aria-current={item.slug === guide.slug ? "page" : undefined}
                        >
                          {item.title}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </aside>

            <article className="guide-article">
              <p className="t-label" style={{ color: "var(--accent)", margin: 0 }}>
                {guide.track} · {guide.readTime} · v1.0.0
              </p>
              <h1>{guide.title}</h1>
              <p className="t-lead muted" style={{ marginBottom: 28 }}>
                {guide.summary}
              </p>

              {guide.blocks.map((block, i) => {
                if (block.kind === "h") {
                  return <h2 key={i}>{block.text}</h2>;
                }
                if (block.kind === "p") {
                  return <p key={i}>{block.text}</p>;
                }
                if (block.kind === "list") {
                  return (
                    <ul key={i}>
                      {block.items.map((item, j) => (
                        <li key={j}>{item}</li>
                      ))}
                    </ul>
                  );
                }
                if (block.kind === "code") {
                  return (
                    <CopyCodeBlock
                      key={i}
                      title={block.title}
                      language={block.language}
                      code={block.code}
                    />
                  );
                }
                if (block.kind === "table") {
                  return (
                    <div key={i} className="guide-table-wrap">
                      <table className="guide-table">
                        <thead>
                          <tr>
                            {block.headers.map((h) => (
                              <th key={h}>{h}</th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {block.rows.map((row, r) => (
                            <tr key={r}>
                              {row.map((cell, c) => (
                                <td key={c}>{cell}</td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  );
                }
                if (block.kind === "note") {
                  return (
                    <div
                      key={i}
                      className={`guide-note${block.tone === "warn" ? " guide-note--warn" : ""}`}
                    >
                      {block.text}
                    </div>
                  );
                }
                return null;
              })}

              <p className="t-small muted" style={{ marginTop: 32 }}>
                Canonical repository reference:{" "}
                <a className="link" href={guide.sourceDoc} target="_blank" rel="noreferrer">
                  View source Markdown on GitHub
                </a>
              </p>

              <nav className="guide-pager" aria-label="Guide pagination">
                {prev ? (
                  <a className="btn btn--secondary" href={`/docs/${prev.slug}`}>
                    ← {prev.title}
                  </a>
                ) : (
                  <span />
                )}
                {next ? (
                  <a className="btn btn--primary" href={`/docs/${next.slug}`}>
                    {next.title} →
                  </a>
                ) : (
                  <a className="btn btn--primary" href="/docs">
                    Back to all guides
                  </a>
                )}
              </nav>
            </article>
          </div>
        </div>
      </main>
      <footer className="docs-footer-mini">
        <div className="wrap" style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 16 }}>
          <span>&copy; 2026 isauthrisk.com · v1.0.0 · Apache License 2.0</span>
          <div style={{ display: "flex", gap: 20 }}>
            <a href="/">Home</a>
            <a href="/docs">Docs</a>
            <a href="/docs/security-operations">Security status</a>
          </div>
        </div>
      </footer>
    </>
  );
}
