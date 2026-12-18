"use client";

import { useMemo, useState } from "react";
import type { DocGuide } from "@/content/docs";
import { DOC_TRACKS } from "@/content/docs";

export function DocsSearchGrid({ guides }: { guides: DocGuide[] }) {
  const [query, setQuery] = useState("");
  const needle = query.trim().toLowerCase();

  const filtered = useMemo(() => {
    if (!needle) return guides;
    return guides.filter((g) => {
      const hay = `${g.title} ${g.summary} ${g.track} ${g.slug}`.toLowerCase();
      return hay.includes(needle);
    });
  }, [guides, needle]);

  return (
    <>
      <div className="docs-search">
        <label htmlFor="docs-filter" className="t-small muted" style={{ display: "block", marginBottom: 8 }}>
          Filter guides by topic or protocol
        </label>
        <input
          id="docs-filter"
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search OIDC, SAML, passkeys, SeaORM, MCP..."
        />
      </div>

      {filtered.length === 0 ? (
        <p className="t-body muted" style={{ marginTop: 32 }}>
          No guide matches &ldquo;{query}&rdquo;. Clear the filter to view all 9 v1.0.0 guides.
        </p>
      ) : (
        DOC_TRACKS.map((track) => {
          const items = filtered.filter((g) => g.track === track);
          if (items.length === 0) return null;
          return (
            <section key={track} className="docs-track" aria-label={track}>
              <h2 className="docs-track__title">{track}</h2>
              <div className="docs-grid">
                {items.map((guide) => (
                  <a key={guide.slug} className="doc-card" href={`/docs/${guide.slug}`}>
                    <span className="doc-card__meta">
                      /docs/{guide.slug} · {guide.readTime}
                    </span>
                    <h3>{guide.title}</h3>
                    <p>{guide.summary}</p>
                    <span className="doc-card__cta">Open guide →</span>
                  </a>
                ))}
              </div>
            </section>
          );
        })
      )}
    </>
  );
}

export function CopyCodeBlock({
  title,
  language,
  code,
}: {
  title?: string;
  language: string;
  code: string;
}) {
  const [copied, setCopied] = useState(false);

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="guide-code">
      <div className="guide-code__bar">
        <span>{title ?? language}</span>
        <button type="button" className="guide-code__copy" onClick={onCopy}>
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre>
        <code>{code}</code>
      </pre>
    </div>
  );
}
