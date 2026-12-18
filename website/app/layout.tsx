import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import { TasteRuntime } from "./components/taste-runtime";

const TITLE = "isauthrisk.com: Open-source Rust IAM for multi-tenant SaaS";
const DESCRIPTION =
  "Apache-2.0 Rust identity server with OAuth 2.0, OpenID Connect, SAML 2.0, SCIM 2.0, passkeys, SeaORM 2.0, and unlimited-depth organization trees.";

export const metadata: Metadata = {
  metadataBase: new URL("https://isauthrisk.com"),
  title: {
    default: TITLE,
    template: "%s · isauthrisk.com",
  },
  description: DESCRIPTION,
  alternates: {
    canonical: "https://isauthrisk.com/",
  },
  openGraph: {
    type: "website",
    url: "https://isauthrisk.com/",
    siteName: "isauthrisk.com",
    title: TITLE,
    description: DESCRIPTION,
    images: [{ url: "/share.jpg", width: 1440, height: 900, alt: "isauthrisk.com v1.0.0" }],
  },
  twitter: {
    card: "summary_large_image",
    title: TITLE,
    description: DESCRIPTION,
    images: ["/share.jpg"],
  },
  icons: {
    icon: [{ url: "/favicon.svg", type: "image/svg+xml" }],
  },
};

export const viewport: Viewport = {
  themeColor: "#fafcfa",
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
};

const BRAND_TOKENS_CSS = `:root {
  --p-bg: #fafcfa; --p-surface: #f0f7f2; --p-ink: #102b20; --p-muted: #536b5e;
  --p-accent: #087a4e; --p-accent-ink: #fafcfa; --p-action: #087a4e; --p-action-ink: #fafcfa;
  --p-inv-bg: #102b20; --p-inv-surface: #1f382d; --p-inv-ink: #fafcfa; --p-inv-muted: #9aa69f;
  --p-inv-accent: #fafcfa; --p-inv-accent-ink: #102b20; --p-inv-action: #fafcfa; --p-inv-action-ink: #102b20;
  --font-display: "Host Grotesk", system-ui, sans-serif;
  --font-text: "Host Grotesk", system-ui, sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  --display-weight: 500;
  --display-tracking: -0.035em;
  --display-tracking-xl: -0.04em;
  --ly-scale: 0.9;
}`;

const BOOT_SCRIPTS = `document.documentElement.classList.add('m-enter');setTimeout(()=>document.documentElement.classList.add('m-enter-done'),700);document.documentElement.classList.add('mo-js');setTimeout(()=>document.documentElement.classList.add('mo-safe'),2500);`;

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html
      lang="en"
      data-type="software"
      data-radius="sharp"
      data-ground="sand"
      data-buttons="solid"
      data-motion=""
      suppressHydrationWarning
    >
      <head>
        <meta name="site-kind" content="software" />
        <meta name="page-type" content="software" />
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=Host+Grotesk:wght@400..700&family=JetBrains+Mono:wght@400..500&display=swap"
          rel="stylesheet"
        />
        <link rel="stylesheet" href="/assets/system.css" />
        <link rel="stylesheet" href="/assets/ui/cards.css" />
        <link rel="stylesheet" href="/assets/motion/motion.css" />
        <link rel="stylesheet" href="/assets/backgrounds/backgrounds.css" />
        <link rel="stylesheet" href="/assets/layout/layout.css" />
        <link rel="stylesheet" href="/assets/icons/icon.css" />
        <link rel="stylesheet" href="/assets/ui/base.css" />
        <link rel="stylesheet" href="/assets/ui/window/fragment.css" />
        <link rel="stylesheet" href="/assets/ui/terminal-run/fragment.css" />
        <link rel="stylesheet" href="/assets/ui/toggles/fragment.css" />
        <link rel="stylesheet" href="/assets/ui/notify/fragment.css" />
        <link rel="stylesheet" href="/assets/diagrams/diagram.css" />
        <style dangerouslySetInnerHTML={{ __html: BRAND_TOKENS_CSS }} />
        <link rel="stylesheet" href="/site.css" />
        <script dangerouslySetInnerHTML={{ __html: BOOT_SCRIPTS }} />
        <script src="/assets/backgrounds/backgrounds.js" />
        <link rel="modulepreload" href="/assets/moments/moments.js" />
        <link rel="modulepreload" href="/assets/moments/lib.js" />
        <link rel="modulepreload" href="/assets/moments/counter-rolls/moment.js" />
      </head>
      <body suppressHydrationWarning>
        {children}
        <TasteRuntime />
      </body>
    </html>
  );
}
