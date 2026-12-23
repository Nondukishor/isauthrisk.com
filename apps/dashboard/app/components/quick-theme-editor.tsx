"use client";

import { useText } from "@identity/i18n/text";
import { identityColors } from "@identity/ui/tokens";
import { contrastTextColor } from "@identity/ui/utils/color";
import AddRounded from "@mui/icons-material/AddRounded";
import AutoFixHighRounded from "@mui/icons-material/AutoFixHighRounded";
import CloseRounded from "@mui/icons-material/CloseRounded";
import DeleteOutlineRounded from "@mui/icons-material/DeleteOutlineRounded";
import DownloadRounded from "@mui/icons-material/DownloadRounded";
import PublishRounded from "@mui/icons-material/PublishRounded";
import UploadFileRounded from "@mui/icons-material/UploadFileRounded";
import {
  Alert,
  Box,
  Button,
  Chip,
  IconButton,
  MenuItem,
  Stack,
  TextField,
} from "@mui/material";
import { useMemo, useState } from "react";

export type ThemeLayoutKind = "keycloak.v2" | "split";

export type ThemePackage = {
  name: string;
  version: string;
  type: "login";
  properties?: {
    primary_color?: string;
    background_color?: string;
    layout?: ThemeLayoutKind;
  };
  css?: string;
  messages?: Record<string, Record<string, string>>;
  logo?: string;
  favicon?: string;
};

type PreviewPageType =
  | "login"
  | "register"
  | "reset"
  | "otp"
  | "webauthn"
  | "consent"
  | "error"
  | "info"
  | "update-profile"
  | "terms";

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const VERSION_RE = /^\d{1,4}\.\d{1,4}\.\d{1,6}$/;
const HEX_COLOR_RE = /^#[0-9A-Fa-f]{6}$/;
const LOCALE_RE = /^[a-z]{2}(-[A-Z]{2})?$/;
const BASE64_RE = /^[A-Za-z0-9+/=\s]+$/;

const MAX_CSS_CHARS = 65_536;
const MAX_LOGO_BYTES = 1024 * 1024;
const MAX_FAVICON_BYTES = 256 * 1024;
const MAX_LOCALES = 20;
const MAX_MESSAGES_PER_LOCALE = 500;

const DISALLOWED_CSS_TOKENS = [
  "<script",
  "</style",
  "javascript:",
  "expression(",
  "@import",
  "behavior:",
  "-moz-binding",
];

const PREVIEW_PAGES: Array<{
  id: PreviewPageType;
  label: string;
  eyebrow: string;
  title: string;
  subtitle: string;
  primaryButton: string;
  secondaryButton?: string;
  fields: Array<{ label: string; placeholder: string; secret?: boolean }>;
  notice?: string;
}> = [
  {
    id: "login",
    label: "Login",
    eyebrow: "ACCOUNT ACCESS",
    title: "Sign in to your workspace",
    subtitle: "Use your account credentials or a passkey to continue.",
    primaryButton: "Sign in",
    secondaryButton: "Use passkey",
    fields: [
      { label: "Username", placeholder: "alex@acme.example" },
      { label: "Password", placeholder: "••••••••••••", secret: true },
    ],
  },
  {
    id: "register",
    label: "Register",
    eyebrow: "ACCOUNT ACCESS",
    title: "Create an account",
    subtitle: "Choose a username and a strong password to get started.",
    primaryButton: "Create account",
    fields: [
      { label: "Username", placeholder: "alex" },
      { label: "Password", placeholder: "••••••••••••", secret: true },
    ],
  },
  {
    id: "reset",
    label: "Reset password",
    eyebrow: "ACCOUNT RECOVERY",
    title: "Forgot your password?",
    subtitle: "Enter your username or verified email to receive a reset link.",
    primaryButton: "Send reset link",
    fields: [{ label: "Username or email", placeholder: "alex@acme.example" }],
  },
  {
    id: "otp",
    label: "OTP / MFA",
    eyebrow: "TWO-FACTOR VERIFICATION",
    title: "Enter your verification code",
    subtitle: "Open your authenticator app and enter the 6-digit code.",
    primaryButton: "Verify",
    fields: [{ label: "One-time code", placeholder: "123456" }],
  },
  {
    id: "webauthn",
    label: "WebAuthn passkey",
    eyebrow: "STRONG AUTHENTICATION",
    title: "Add a passkey",
    subtitle: "Register a hardware security key or device passkey.",
    primaryButton: "Register passkey",
    fields: [],
  },
  {
    id: "consent",
    label: "Consent",
    eyebrow: "APPLICATION ACCESS",
    title: "Authorize application",
    subtitle: "Requested scope: openid profile email",
    primaryButton: "Approve",
    secondaryButton: "Deny",
    fields: [],
  },
  {
    id: "update-profile",
    label: "Update profile",
    eyebrow: "REQUIRED ACTION",
    title: "Update profile",
    subtitle: "Review and confirm your account profile details.",
    primaryButton: "Save",
    fields: [
      { label: "Email", placeholder: "alex@acme.example" },
      { label: "First name", placeholder: "Alex" },
    ],
  },
  {
    id: "terms",
    label: "Terms",
    eyebrow: "REQUIRED ACTION",
    title: "Terms and conditions",
    subtitle: "You must accept the terms and conditions of this service to continue.",
    primaryButton: "Accept",
    secondaryButton: "Decline",
    fields: [],
  },
  {
    id: "info",
    label: "Info",
    eyebrow: "ACCOUNT NOTICE",
    title: "Check your email",
    subtitle: "Follow the verification link sent to your inbox to continue.",
    primaryButton: "Back to sign in",
    fields: [],
  },
  {
    id: "error",
    label: "Error",
    eyebrow: "AUTHENTICATION ERROR",
    title: "Access was declined",
    subtitle: "The request could not be completed. Return to the application and try again.",
    primaryButton: "Back to sign in",
    fields: [],
    notice: "Request refused by policy.",
  },
];

const COMMON_MESSAGE_KEYS = [
  "Sign in to your workspace",
  "Sign in",
  "Username",
  "Password",
  "Use passkey",
  "Create an account",
  "Create account",
  "Forgot your password?",
  "Enter your verification code",
  "Add a passkey",
  "Approve",
  "Deny",
  "Update profile",
  "Terms and conditions",
  "Check your email",
  "Access was declined",
];

export function checkThemeCss(css: string): string | null {
  if (css.length > MAX_CSS_CHARS) {
    return "Theme CSS exceeds 65,536 characters.";
  }
  const lower = css.toLowerCase();
  for (const token of DISALLOWED_CSS_TOKENS) {
    if (lower.includes(token)) {
      return `Theme CSS cannot contain "${token}". Templates, external imports, and scripts are prohibited.`;
    }
  }
  return null;
}

function bumpPatchVersion(version: string): string {
  const parts = version.split(".");
  if (parts.length !== 3) return "1.0.0";
  const patch = Number.parseInt(parts[2] ?? "0", 10);
  if (!Number.isFinite(patch)) return "1.0.0";
  return `${parts[0]}.${parts[1]}.${Math.min(patch + 1, 999999)}`;
}

function hasDisallowedControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if ((code < 0x20 && code !== 0x0a) || code === 0x7f) return true;
  }
  return false;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function detectFaviconMime(base64: string): "image/png" | "image/x-icon" {
  const trimmed = base64.trim();
  // ICO header 00 00 01 00 base64-encodes to AAABAA...
  if (trimmed.startsWith("AAABAA")) return "image/x-icon";
  return "image/png";
}

function toDataUrl(base64: string | null, kind: "logo" | "favicon"): string | null {
  if (!base64 || !BASE64_RE.test(base64)) return null;
  const clean = base64.replace(/\s+/g, "");
  if (!clean) return null;
  const mime = kind === "logo" ? "image/png" : detectFaviconMime(clean);
  return `data:${mime};base64,${clean}`;
}

async function readAssetBase64(file: File, kind: "logo" | "favicon"): Promise<string> {
  const maxBytes = kind === "logo" ? MAX_LOGO_BYTES : MAX_FAVICON_BYTES;
  if (file.size === 0) {
    throw new Error("Selected image file is empty.");
  }
  if (file.size > maxBytes) {
    throw new Error(
      kind === "logo"
        ? "Logo PNG must be at most 1 MiB."
        : "Favicon PNG or ICO must be at most 256 KiB.",
    );
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const isPng =
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a;
  const isIco =
    bytes.length >= 4 &&
    bytes[0] === 0x00 &&
    bytes[1] === 0x00 &&
    bytes[2] === 0x01 &&
    bytes[3] === 0x00;
  if (kind === "logo" && !isPng) {
    throw new Error("Logo must be a valid PNG image.");
  }
  if (kind === "favicon" && !isPng && !isIco) {
    throw new Error("Favicon must be a valid PNG or ICO image.");
  }
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function lookupOverride(
  messages: Record<string, Record<string, string>>,
  locale: string,
  source: string,
): string {
  const exact = messages[locale]?.[source];
  if (exact) return exact;
  const base = locale.split("-")[0] ?? locale;
  return messages[base]?.[source] ?? source;
}

function buildPreviewHtml(opts: {
  pageType: PreviewPageType;
  layout: ThemeLayoutKind;
  primaryColor: string;
  backgroundColor: string | null;
  css: string;
  logoDataUrl: string | null;
  messages: Record<string, Record<string, string>>;
  locale: string;
  brandLabel: string;
}): string {
  const spec = PREVIEW_PAGES.find((p) => p.id === opts.pageType) ?? PREVIEW_PAGES[0]!;
  const t = (key: string) => escapeHtml(lookupOverride(opts.messages, opts.locale, key));
  const primary = HEX_COLOR_RE.test(opts.primaryColor) ? opts.primaryColor : identityColors.primary;
  const primaryText = contrastTextColor(primary);
  const bg = opts.backgroundColor && HEX_COLOR_RE.test(opts.backgroundColor) ? opts.backgroundColor : null;
  const canvas = bg ?? (opts.layout === "split" ? "#F8FAFC" : "#0A0D14");
  const lightCanvas = bg ? contrastTextColor(bg) === identityColors.ink : opts.layout === "split";
  const safeCss = checkThemeCss(opts.css) === null ? opts.css : "";
  const brandHtml = opts.logoDataUrl
    ? `<img class="kc-login-logo" src="${opts.logoDataUrl}" alt="${escapeHtml(opts.brandLabel)}" />`
    : `<span class="kc-brand-pill"><span class="kc-brand-dot"></span><span>${escapeHtml(opts.brandLabel)}</span></span>`;

  const fieldsHtml = spec.fields
    .map(
      (f) => `
      <div class="kc-field">
        <label class="kc-label">${t(f.label)}</label>
        <div class="kc-input">${escapeHtml(f.placeholder)}</div>
      </div>`,
    )
    .join("");

  const noticeHtml = spec.notice
    ? `<div class="kc-notice" role="status">${t(spec.notice)}</div>`
    : "";

  const secondaryHtml = spec.secondaryButton
    ? `<div class="kc-btn kc-btn-secondary">${t(spec.secondaryButton)}</div>`
    : "";

  const cardInner = `
    <div class="pf-v5-c-login__main-header kc-login-main-header">
      <h1 class="pf-v5-c-title kc-login-title">${t(spec.title)}</h1>
      <p class="kc-login-subtitle">${t(spec.subtitle)}</p>
    </div>
    <div class="pf-v5-c-login__main-body kc-login-body">
      ${noticeHtml}
      ${fieldsHtml}
      <div class="kc-actions">
        <div class="kc-btn kc-btn-primary">${t(spec.primaryButton)}</div>
        ${secondaryHtml}
      </div>
    </div>
  `;

  const bodyHtml =
    opts.layout === "split"
      ? `
    <main class="kc-login kc-layout-split" data-kc-theme="keycloak.v2" data-kc-layout="split" data-kc-page="${spec.id}">
      <aside class="brand-panel kc-login-aside">
        <div>${brandHtml}</div>
        <div>
          <p class="kc-login-eyebrow">${t(spec.eyebrow)}</p>
          <p class="kc-split-tagline">${t(spec.title)}</p>
        </div>
      </aside>
      <section class="login-main">
        <div class="kc-login-card">${cardInner}</div>
      </section>
    </main>`
      : `
    <main class="pf-v5-c-login kc-login" data-kc-theme="keycloak.v2" data-kc-layout="keycloak.v2" data-kc-page="${spec.id}">
      <div class="pf-v5-c-login__container kc-login-container">
        <header class="pf-v5-c-login__header kc-login-header">
          ${brandHtml}
          <p class="kc-login-eyebrow">${t(spec.eyebrow)}</p>
        </header>
        <section class="pf-v5-c-login__main login-main kc-login-card">
          ${cardInner}
        </section>
      </div>
    </main>`;

  return `<!doctype html>
<html lang="${escapeHtml(opts.locale)}">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline';" />
<style>
  :root {
    --login-primary: ${primary};
    --login-primary-text: ${primaryText};
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    color: #0f172a;
  }
  main.kc-login {
    position: relative;
    overflow: hidden;
    min-height: 440px;
    background-color: ${canvas};
    ${
      !bg && opts.layout === "keycloak.v2"
        ? "background-image: radial-gradient(ellipse 78% 54% at 50% -8%, color-mix(in srgb, var(--login-primary) 34%, transparent) 0%, transparent 62%), radial-gradient(circle at 14% 84%, rgba(26, 75, 224, 0.22), transparent 46%), radial-gradient(circle at 86% 24%, rgba(90, 185, 252, 0.16), transparent 44%), linear-gradient(180deg, #070A10 0%, #0B111D 52%, #090E17 100%);"
        : ""
    }
    display: flex;
    flex-direction: column;
    justify-content: center;
    padding: 28px 18px;
  }
  main.kc-layout-split {
    display: grid;
    grid-template-columns: 42% 58%;
    padding: 0;
  }
  .kc-login-aside {
    position: relative;
    overflow: hidden;
    background-color: #0A0D14;
    background-image: radial-gradient(ellipse 85% 60% at 15% 15%, color-mix(in srgb, var(--login-primary) 34%, transparent), transparent 62%), radial-gradient(ellipse 70% 55% at 90% 90%, rgba(90, 185, 252, 0.2), transparent 64%), linear-gradient(155deg, #070A10 0%, #0D1422 52%, #0A101B 100%);
    border-right: 1px solid #242E42;
    color: #ffffff;
    padding: 22px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .kc-split-tagline {
    margin: 10px 0 0;
    font-size: 1.4rem;
    font-weight: 700;
    letter-spacing: -0.03em;
    line-height: 1.12;
  }
  .kc-layout-split .login-main {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 20px;
    ${
      !bg
        ? "background-image: radial-gradient(rgba(15, 23, 42, 0.065) 1px, transparent 1px); background-size: 20px 20px;"
        : ""
    }
  }
  .kc-login-container {
    position: relative;
    z-index: 1;
    width: 100%;
    max-width: 26rem;
    margin: 0 auto;
  }
  .kc-login-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
    color: ${lightCanvas ? "#0f172a" : "#E9EDF3"};
  }
  .kc-brand-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-weight: 700;
    font-size: 0.95rem;
    letter-spacing: -0.02em;
  }
  .kc-brand-dot {
    width: 12px;
    height: 12px;
    border-radius: 50%;
    background: var(--login-primary);
    box-shadow: 0 0 0 3px color-mix(in srgb, var(--login-primary) 24%, transparent);
    display: inline-block;
  }
  .kc-login-logo {
    max-height: 28px;
    max-width: 140px;
    object-fit: contain;
  }
  .kc-login-eyebrow {
    margin: 0;
    display: inline-flex;
    align-items: center;
    padding: 4px 10px;
    border-radius: 9999px;
    border: 1px solid ${lightCanvas ? "rgba(15, 23, 42, 0.14)" : "rgba(233, 237, 243, 0.18)"};
    background: ${lightCanvas ? "rgba(255, 255, 255, 0.72)" : "rgba(255, 255, 255, 0.06)"};
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.62rem;
    font-weight: 600;
    letter-spacing: 0.12em;
    text-transform: uppercase;
  }
  .pf-v5-c-login__main.kc-login-card,
  .kc-layout-split .kc-login-card {
    background: #ffffff;
    border-radius: 12px;
    border: 1px solid ${lightCanvas ? "#E2E8F0" : "rgba(255, 255, 255, 0.22)"};
    border-top: 4px solid var(--login-primary);
    padding: 24px;
    box-shadow: ${lightCanvas ? "0 14px 34px -12px rgba(15,23,42,0.12)" : "0 24px 56px -12px rgba(0,0,0,0.6), 0 0 0 1px rgba(255,255,255,0.08)"};
  }
  .kc-layout-split .kc-login-card {
    width: 100%;
    max-width: 22rem;
  }
  .kc-login-main-header {
    padding-bottom: 14px;
    border-bottom: 1px solid #EEF2F6;
  }
  .kc-login-title {
    margin: 0;
    font-size: 1.35rem;
    font-weight: 700;
    letter-spacing: -0.025em;
    color: #0f172a;
  }
  .kc-login-subtitle {
    margin: 6px 0 0;
    font-size: 0.84rem;
    line-height: 1.45;
    color: #475569;
  }
  .kc-login-body {
    margin-top: 16px;
  }
  .kc-field {
    margin-bottom: 12px;
  }
  .kc-label {
    display: block;
    font-size: 0.78rem;
    font-weight: 600;
    margin-bottom: 4px;
    color: #1e293b;
  }
  .kc-input {
    height: 38px;
    border-radius: 8px;
    border: 1px solid #E2E8F0;
    padding: 0 12px;
    display: flex;
    align-items: center;
    font-size: 0.8rem;
    color: #64748b;
    background: #F8FAFC;
  }
  .kc-notice {
    margin-bottom: 12px;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid #f59e0b;
    background: #fffbeb;
    color: #92400e;
    font-size: 0.8rem;
  }
  .kc-actions {
    margin-top: 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .kc-btn {
    min-height: 40px;
    border-radius: 9px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 0.84rem;
    font-weight: 600;
    padding: 0 14px;
  }
  .kc-btn-primary {
    background-color: var(--login-primary);
    color: var(--login-primary-text);
  }
  .kc-btn-secondary {
    border: 1px solid var(--login-primary);
    color: var(--login-primary);
    background: transparent;
  }
</style>
<style id="kc-quick-theme-custom-css">${safeCss}</style>
</head>
<body>${bodyHtml}</body>
</html>`;
}

export function QuickThemeEditor({
  initialPackage,
  busy,
  onClose,
  onInstall,
}: {
  initialPackage?: ThemePackage | null;
  busy: boolean;
  onClose: () => void;
  onInstall: (pkg: ThemePackage, applyNow: boolean) => Promise<void>;
}) {
  const tx = useText();

  const [name, setName] = useState(() => initialPackage?.name ?? "custom-login");
  const [version, setVersion] = useState(() =>
    initialPackage ? bumpPatchVersion(initialPackage.version) : "1.0.0",
  );
  const [layout, setLayout] = useState<ThemeLayoutKind>(
    () => initialPackage?.properties?.layout ?? "keycloak.v2",
  );
  const [primaryColor, setPrimaryColor] = useState(
    () => initialPackage?.properties?.primary_color ?? "#0066CC",
  );
  const [backgroundColor, setBackgroundColor] = useState(
    () => initialPackage?.properties?.background_color ?? "",
  );
  const [css, setCss] = useState(() => initialPackage?.css ?? "");
  const [logoBase64, setLogoBase64] = useState<string | null>(() => initialPackage?.logo ?? null);
  const [faviconBase64, setFaviconBase64] = useState<string | null>(
    () => initialPackage?.favicon ?? null,
  );
  const [messages, setMessages] = useState<Record<string, Record<string, string>>>(() => {
    const seed = initialPackage?.messages ?? {};
    return Object.keys(seed).length > 0 ? structuredClone(seed) : { en: {} };
  });

  const [activeLocale, setActiveLocale] = useState<string>(() => {
    const first = Object.keys(initialPackage?.messages ?? {})[0];
    return first ?? "en";
  });
  const [newLocaleInput, setNewLocaleInput] = useState("");
  const [overrideKey, setOverrideKey] = useState(COMMON_MESSAGE_KEYS[0]!);
  const [overrideValue, setOverrideValue] = useState("");
  const [previewPage, setPreviewPage] = useState<PreviewPageType>("login");
  const [localError, setLocalError] = useState("");
  const [localNotice, setLocalNotice] = useState("");

  const cssError = checkThemeCss(css);
  const nameValid = NAME_RE.test(name);
  const versionValid = VERSION_RE.test(version);
  const primaryValid = !primaryColor || HEX_COLOR_RE.test(primaryColor);
  const backgroundValid = !backgroundColor || HEX_COLOR_RE.test(backgroundColor);

  const logoDataUrl = useMemo(() => toDataUrl(logoBase64, "logo"), [logoBase64]);
  const faviconDataUrl = useMemo(() => toDataUrl(faviconBase64, "favicon"), [faviconBase64]);

  const previewHtml = useMemo(
    () =>
      buildPreviewHtml({
        pageType: previewPage,
        layout,
        primaryColor: primaryColor || identityColors.primary,
        backgroundColor: backgroundColor || null,
        css,
        logoDataUrl,
        messages,
        locale: activeLocale,
        brandLabel: name || "Identity",
      }),
    [activeLocale, backgroundColor, css, layout, logoDataUrl, messages, name, previewPage, primaryColor],
  );

  const buildValidatedPackage = (): ThemePackage => {
    const trimmedName = name.trim();
    const trimmedVersion = version.trim();
    if (!NAME_RE.test(trimmedName)) {
      throw new Error(
        tx("Theme name must use lowercase letters, digits, and dashes (up to 63 characters)."),
      );
    }
    if (!VERSION_RE.test(trimmedVersion)) {
      throw new Error(tx("Version must follow MAJOR.MINOR.PATCH (for example 1.0.0)."));
    }
    if (primaryColor && !HEX_COLOR_RE.test(primaryColor)) {
      throw new Error(tx("Primary color must be a 6-digit hex value (#RRGGBB)."));
    }
    if (backgroundColor && !HEX_COLOR_RE.test(backgroundColor)) {
      throw new Error(tx("Background color must be empty or a 6-digit hex value (#RRGGBB)."));
    }
    if (cssError) {
      throw new Error(cssError);
    }

    const cleanedMessages: Record<string, Record<string, string>> = {};
    for (const [loc, entries] of Object.entries(messages)) {
      if (!LOCALE_RE.test(loc)) {
        throw new Error(tx("Locale codes must match ll or ll-RR (for example en or fr-CA)."));
      }
      const nonEmptyEntries: Record<string, string> = {};
      for (const [k, v] of Object.entries(entries)) {
        const keyTrimmed = k.trim();
        const valTrimmed = v.trim();
        if (!keyTrimmed || !valTrimmed) continue;
        if (keyTrimmed.length > 200 || valTrimmed.length > 1000) {
          throw new Error(tx("Message keys allow up to 200 characters and values up to 1,000 characters."));
        }
        nonEmptyEntries[keyTrimmed] = valTrimmed;
      }
      if (Object.keys(nonEmptyEntries).length > MAX_MESSAGES_PER_LOCALE) {
        throw new Error(tx("Each locale may override at most 500 text entries."));
      }
      if (Object.keys(nonEmptyEntries).length > 0) {
        cleanedMessages[loc] = nonEmptyEntries;
      }
    }
    if (Object.keys(cleanedMessages).length > MAX_LOCALES) {
      throw new Error(tx("A theme may override at most 20 locales."));
    }

    const properties: ThemePackage["properties"] = { layout };
    if (primaryColor) properties.primary_color = primaryColor.toLowerCase();
    if (backgroundColor) properties.background_color = backgroundColor.toLowerCase();

    const pkg: ThemePackage = {
      name: trimmedName,
      version: trimmedVersion,
      type: "login",
      properties,
      css: css.trim(),
      messages: cleanedMessages,
    };
    if (logoBase64) pkg.logo = logoBase64;
    if (faviconBase64) pkg.favicon = faviconBase64;
    return pkg;
  };

  const handleDownload = () => {
    setLocalError("");
    setLocalNotice("");
    try {
      const pkg = buildValidatedPackage();
      const blob = new Blob([JSON.stringify(pkg, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${pkg.name}-${pkg.version}.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      setLocalNotice(tx("Theme package downloaded."));
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleInstall = async (applyNow: boolean) => {
    setLocalError("");
    setLocalNotice("");
    try {
      const pkg = buildValidatedPackage();
      await onInstall(pkg, applyNow);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddLocale = () => {
    setLocalError("");
    const candidate = newLocaleInput.trim();
    if (!LOCALE_RE.test(candidate)) {
      setLocalError(tx("Locale code must match ll or ll-RR (for example fr, de, bn, pt-BR)."));
      return;
    }
    if (!messages[candidate] && Object.keys(messages).length >= MAX_LOCALES) {
      setLocalError(tx("A theme may override at most 20 locales."));
      return;
    }
    setMessages((prev) => ({ ...prev, [candidate]: prev[candidate] ?? {} }));
    setActiveLocale(candidate);
    setNewLocaleInput("");
  };

  const handleSaveOverride = () => {
    setLocalError("");
    const k = overrideKey.trim();
    const v = overrideValue.trim();
    if (!k || !v) {
      setLocalError(tx("Provide both the source text key and replacement text."));
      return;
    }
    if (k.length > 200 || v.length > 1000) {
      setLocalError(tx("Message keys allow up to 200 characters and values up to 1,000 characters."));
      return;
    }
    if (hasDisallowedControlChar(k) || hasDisallowedControlChar(v)) {
      setLocalError(tx("Message overrides must be plain text without control characters."));
      return;
    }
    setMessages((prev) => ({
      ...prev,
      [activeLocale]: {
        ...(prev[activeLocale] ?? {}),
        [k]: v,
      },
    }));
    setOverrideValue("");
  };

  const handleRemoveOverride = (keyToRemove: string) => {
    setMessages((prev) => {
      const nextLocale = { ...(prev[activeLocale] ?? {}) };
      delete nextLocale[keyToRemove];
      return { ...prev, [activeLocale]: nextLocale };
    });
  };

  const localeKeys = Object.keys(messages);
  const currentOverrides = Object.entries(messages[activeLocale] ?? {});

  return (
    <Box
      component="section"
      aria-label={tx("Quick Theme builder")}
      sx={{
        mt: 2.5,
        p: { xs: 2, sm: 2.5 },
        borderRadius: "14px",
        border: `1px solid ${identityColors.border}`,
        backgroundColor: identityColors.surface,
      }}
    >
      <Box
        sx={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 1.5,
          mb: 2,
        }}
      >
        <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
          <AutoFixHighRounded sx={{ color: identityColors.primary }} />
          <div>
            <Box component="h3" sx={{ m: 0, fontSize: "1rem", fontWeight: 600, color: identityColors.ink }}>
              {tx("Quick Theme visual editor")}
            </Box>
            <Box component="p" sx={{ m: 0, fontSize: "0.8125rem", color: identityColors.muted }}>
              {tx(
                "Configure colors, layout, logo, favicon, custom CSS, and localized text with live preview. Templates and scripts are disabled.",
              )}
            </Box>
          </div>
        </Box>
        <IconButton aria-label={tx("Close Quick Theme editor")} onClick={onClose} size="small">
          <CloseRounded />
        </IconButton>
      </Box>

      <Box
        sx={{
          display: "grid",
          gap: 3,
          alignItems: "start",
          "@media (min-width:1024px)": {
            gridTemplateColumns: "minmax(0, 1.15fr) minmax(20rem, 0.95fr)",
          },
        }}
      >
        {/* Controls Column */}
        <Stack spacing={2.5}>
          {/* 1. Identity & Layout */}
          <Box
            sx={{
              p: 2,
              borderRadius: "12px",
              backgroundColor: identityColors.paper,
              border: `1px solid ${identityColors.border}`,
              display: "grid",
              gap: 2,
              "@media (min-width:600px)": { gridTemplateColumns: "1fr 1fr 1fr" },
            }}
          >
            <TextField
              label={tx("Theme name")}
              value={name}
              onChange={(e) => setName(e.target.value)}
              error={!nameValid}
              helperText={!nameValid ? tx("Lowercase letters, digits, dashes") : undefined}
              slotProps={{ htmlInput: { maxLength: 63 } }}
              size="small"
              required
            />
            <TextField
              label={tx("Theme version")}
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              error={!versionValid}
              helperText={!versionValid ? tx("MAJOR.MINOR.PATCH") : undefined}
              slotProps={{ htmlInput: { maxLength: 16 } }}
              size="small"
              required
            />
            <TextField
              select
              label={tx("Page layout")}
              value={layout}
              onChange={(e) => setLayout(e.target.value as ThemeLayoutKind)}
              size="small"
            >
              <MenuItem value="keycloak.v2">{tx("Centered card (Login v2)")}</MenuItem>
              <MenuItem value="split">{tx("Split brand panel")}</MenuItem>
            </TextField>
          </Box>

          {/* 2. Colors */}
          <Box
            sx={{
              p: 2,
              borderRadius: "12px",
              backgroundColor: identityColors.paper,
              border: `1px solid ${identityColors.border}`,
              display: "grid",
              gap: 2,
              "@media (min-width:600px)": { gridTemplateColumns: "1fr 1fr" },
            }}
          >
            <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
              <Box
                component="input"
                type="color"
                aria-label={tx("Theme primary color picker")}
                value={HEX_COLOR_RE.test(primaryColor) ? primaryColor : "#0066cc"}
                onChange={(e) => setPrimaryColor(e.target.value.toUpperCase())}
                sx={{
                  width: 40,
                  height: 40,
                  p: 0.25,
                  border: `1px solid ${identityColors.border}`,
                  borderRadius: "8px",
                  backgroundColor: identityColors.paper,
                  cursor: "pointer",
                }}
              />
              <TextField
                label={tx("Theme primary color")}
                value={primaryColor}
                onChange={(e) => setPrimaryColor(e.target.value)}
                error={!primaryValid}
                placeholder="#0066CC"
                size="small"
                fullWidth
                slotProps={{ htmlInput: { maxLength: 7 } }}
              />
            </Stack>

            <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
              <Box
                component="input"
                type="color"
                aria-label={tx("Theme background color picker")}
                value={HEX_COLOR_RE.test(backgroundColor) ? backgroundColor : "#f4f6f9"}
                onChange={(e) => setBackgroundColor(e.target.value.toUpperCase())}
                sx={{
                  width: 40,
                  height: 40,
                  p: 0.25,
                  border: `1px solid ${identityColors.border}`,
                  borderRadius: "8px",
                  backgroundColor: identityColors.paper,
                  cursor: "pointer",
                }}
              />
              <TextField
                label={tx("Theme background color")}
                value={backgroundColor}
                onChange={(e) => setBackgroundColor(e.target.value)}
                error={!backgroundValid}
                placeholder={tx("Default dark canvas")}
                size="small"
                fullWidth
                slotProps={{ htmlInput: { maxLength: 7 } }}
              />
              {backgroundColor ? (
                <Button size="small" variant="text" onClick={() => setBackgroundColor("")}>
                  {tx("Reset")}
                </Button>
              ) : null}
            </Stack>
          </Box>

          {/* 3. Logo & Favicon */}
          <Box
            sx={{
              p: 2,
              borderRadius: "12px",
              backgroundColor: identityColors.paper,
              border: `1px solid ${identityColors.border}`,
              display: "grid",
              gap: 2,
              "@media (min-width:600px)": { gridTemplateColumns: "1fr 1fr" },
            }}
          >
            <Stack spacing={1}>
              <Box sx={{ fontSize: "0.8125rem", fontWeight: 600, color: identityColors.ink }}>
                {tx("Theme logo (PNG)")}
              </Box>
              <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }}>
                <Button component="label" size="small" variant="outlined" startIcon={<UploadFileRounded />}>
                  {tx("Choose logo")}
                  <input
                    hidden
                    type="file"
                    accept="image/png,.png"
                    aria-label={tx("Theme logo PNG file")}
                    onChange={async (e) => {
                      const file = e.target.files?.[0];
                      e.target.value = "";
                      if (!file) return;
                      setLocalError("");
                      try {
                        setLogoBase64(await readAssetBase64(file, "logo"));
                      } catch (err) {
                        setLocalError(err instanceof Error ? err.message : String(err));
                      }
                    }}
                  />
                </Button>
                {logoBase64 ? (
                  <Button
                    size="small"
                    color="error"
                    startIcon={<DeleteOutlineRounded />}
                    onClick={() => setLogoBase64(null)}
                  >
                    {tx("Clear logo")}
                  </Button>
                ) : null}
              </Stack>
              <Box sx={{ fontSize: "0.75rem", color: identityColors.muted }}>
                {logoBase64 ? tx("PNG logo attached to package.") : tx("8-bit PNG up to 2048×2048 (1 MiB).")}
              </Box>
            </Stack>

            <Stack spacing={1}>
              <Box sx={{ fontSize: "0.8125rem", fontWeight: 600, color: identityColors.ink }}>
                {tx("Theme favicon (PNG or ICO)")}
              </Box>
              <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }}>
                <Button component="label" size="small" variant="outlined" startIcon={<UploadFileRounded />}>
                  {tx("Choose favicon")}
                  <input
                    hidden
                    type="file"
                    accept="image/png,image/x-icon,.png,.ico"
                    aria-label={tx("Theme favicon file")}
                    onChange={async (e) => {
                      const file = e.target.files?.[0];
                      e.target.value = "";
                      if (!file) return;
                      setLocalError("");
                      try {
                        setFaviconBase64(await readAssetBase64(file, "favicon"));
                      } catch (err) {
                        setLocalError(err instanceof Error ? err.message : String(err));
                      }
                    }}
                  />
                </Button>
                {faviconBase64 ? (
                  <Button
                    size="small"
                    color="error"
                    startIcon={<DeleteOutlineRounded />}
                    onClick={() => setFaviconBase64(null)}
                  >
                    {tx("Clear favicon")}
                  </Button>
                ) : null}
              </Stack>
              <Box sx={{ fontSize: "0.75rem", color: identityColors.muted }}>
                {faviconBase64
                  ? tx("Favicon attached to package.")
                  : tx("PNG up to 512×512 or ICO (256 KiB).")}
              </Box>
            </Stack>
          </Box>

          {/* 4. Custom CSS */}
          <Box
            sx={{
              p: 2,
              borderRadius: "12px",
              backgroundColor: identityColors.paper,
              border: `1px solid ${identityColors.border}`,
              display: "flex",
              flexDirection: "column",
              gap: 1.25,
            }}
          >
            <TextField
              label={tx("Theme CSS")}
              multiline
              minRows={3}
              maxRows={8}
              value={css}
              onChange={(e) => setCss(e.target.value)}
              error={Boolean(cssError)}
              helperText={
                cssError ??
                tx(
                  "Target .kc-login-card, .kc-login-title, or [data-kc-page='consent']. No @import, scripts, or templates.",
                )
              }
              placeholder=".kc-login-card { border-radius: 16px; }"
              fullWidth
            />
            <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap", rowGap: 1 }}>
              {[
                { label: tx("Rounded card"), snippet: ".kc-login-card { border-radius: 18px; }" },
                { label: tx("Compact title"), snippet: ".kc-login-title { letter-spacing: -0.03em; }" },
                {
                  label: tx("Consent accent"),
                  snippet: "[data-kc-page='consent'] .kc-login-card { border-top-width: 6px; }",
                },
              ].map((preset) => (
                <Chip
                  key={preset.label}
                  label={preset.label}
                  size="small"
                  variant="outlined"
                  onClick={() =>
                    setCss((prev) => (prev.trim() ? `${prev.trim()}\n${preset.snippet}` : preset.snippet))
                  }
                />
              ))}
            </Stack>
          </Box>

          {/* 5. Localized Message Overrides */}
          <Box
            sx={{
              p: 2,
              borderRadius: "12px",
              backgroundColor: identityColors.paper,
              border: `1px solid ${identityColors.border}`,
              display: "flex",
              flexDirection: "column",
              gap: 1.75,
            }}
          >
            <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 1.5 }}>
              <Box sx={{ fontSize: "0.875rem", fontWeight: 600, color: identityColors.ink }}>
                {tx("Localized text overrides")}
              </Box>
              <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }}>
                <TextField
                  select
                  size="small"
                  label={tx("Locale")}
                  value={activeLocale}
                  onChange={(e) => setActiveLocale(e.target.value)}
                  sx={{ minWidth: 100 }}
                >
                  {localeKeys.map((loc) => (
                    <MenuItem key={loc} value={loc}>
                      {loc}
                    </MenuItem>
                  ))}
                </TextField>
                <TextField
                  size="small"
                  label={tx("Add locale")}
                  placeholder="fr"
                  value={newLocaleInput}
                  onChange={(e) => setNewLocaleInput(e.target.value)}
                  sx={{ width: 112 }}
                  slotProps={{ htmlInput: { maxLength: 5 } }}
                />
                <Button size="small" variant="outlined" startIcon={<AddRounded />} onClick={handleAddLocale}>
                  {tx("Add")}
                </Button>
              </Stack>
            </Box>

            <Box
              sx={{
                display: "grid",
                gap: 1.25,
                "@media (min-width:600px)": { gridTemplateColumns: "1fr 1fr auto" },
                alignItems: "start",
              }}
            >
              <TextField
                size="small"
                label={tx("Source phrase")}
                value={overrideKey}
                onChange={(e) => setOverrideKey(e.target.value)}
                slotProps={{ htmlInput: { list: "kc-quick-theme-keys", maxLength: 200 } }}
              />
              <datalist id="kc-quick-theme-keys">
                {COMMON_MESSAGE_KEYS.map((k) => (
                  <option key={k} value={k} />
                ))}
              </datalist>
              <TextField
                size="small"
                label={tx("Custom text")}
                value={overrideValue}
                onChange={(e) => setOverrideValue(e.target.value)}
                placeholder={tx("Continue to Acme")}
                slotProps={{ htmlInput: { maxLength: 1000 } }}
              />
              <Button variant="outlined" onClick={handleSaveOverride} sx={{ minHeight: 40 }}>
                {tx("Set text")}
              </Button>
            </Box>

            {currentOverrides.length > 0 ? (
              <Box
                component="ul"
                aria-label={tx("Configured text overrides")}
                sx={{ listStyle: "none", m: 0, p: 0, display: "flex", flexDirection: "column", gap: 0.75 }}
              >
                {currentOverrides.map(([k, v]) => (
                  <Box
                    component="li"
                    key={k}
                    sx={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 1,
                      px: 1.25,
                      py: 0.75,
                      borderRadius: "8px",
                      backgroundColor: identityColors.surface,
                      fontSize: "0.8125rem",
                    }}
                  >
                    <Box sx={{ minWidth: 0, overflowWrap: "anywhere" }}>
                      <Box component="span" sx={{ fontWeight: 600, color: identityColors.ink }}>
                        {k}
                      </Box>
                      {" → "}
                      <Box component="span" sx={{ color: identityColors.muted }}>
                        {v}
                      </Box>
                    </Box>
                    <IconButton
                      size="small"
                      aria-label={`${tx("Remove text override")} ${k}`}
                      onClick={() => handleRemoveOverride(k)}
                    >
                      <DeleteOutlineRounded fontSize="small" />
                    </IconButton>
                  </Box>
                ))}
              </Box>
            ) : (
              <Box sx={{ fontSize: "0.75rem", color: identityColors.muted }}>
                {tx("No text overrides for this locale yet. Default translations will be used.")}
              </Box>
            )}
          </Box>

          {/* 6. Package Actions */}
          <Stack direction="row" spacing={1.25} sx={{ flexWrap: "wrap", rowGap: 1 }}>
            <Button
              variant="contained"
              startIcon={<PublishRounded />}
              disabled={busy || Boolean(cssError)}
              onClick={() => void handleInstall(true)}
            >
              {tx("Install & apply theme")}
            </Button>
            <Button
              variant="outlined"
              disabled={busy || Boolean(cssError)}
              onClick={() => void handleInstall(false)}
            >
              {tx("Install only")}
            </Button>
            <Button
              variant="outlined"
              startIcon={<DownloadRounded />}
              disabled={busy || Boolean(cssError)}
              onClick={handleDownload}
            >
              {tx("Download package (.json)")}
            </Button>
          </Stack>

          {localNotice ? (
            <Alert severity="success" role="status">
              {localNotice}
            </Alert>
          ) : null}
          {localError ? (
            <Alert severity="error" role="alert">
              {localError}
            </Alert>
          ) : null}
        </Stack>

        {/* Live Preview Column */}
        <Box
          sx={{
            borderRadius: "14px",
            border: `1px solid ${identityColors.border}`,
            backgroundColor: identityColors.paper,
            overflow: "hidden",
            "@media (min-width:1024px)": { position: "sticky", top: 16 },
          }}
        >
          <Box
            sx={{
              p: 1.5,
              borderBottom: `1px solid ${identityColors.border}`,
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 1,
              backgroundColor: identityColors.surface,
            }}
          >
            <Box sx={{ display: "flex", alignItems: "center", gap: 1, minWidth: 0 }}>
              {faviconDataUrl ? (
                <Box
                  component="img"
                  src={faviconDataUrl}
                  alt={tx("Theme favicon preview")}
                  sx={{ width: 16, height: 16, objectFit: "contain", borderRadius: "2px" }}
                />
              ) : (
                <Box
                  aria-hidden="true"
                  sx={{
                    width: 12,
                    height: 12,
                    borderRadius: "50%",
                    backgroundColor: HEX_COLOR_RE.test(primaryColor) ? primaryColor : identityColors.primary,
                  }}
                />
              )}
              <Box sx={{ fontSize: "0.8125rem", fontWeight: 600, color: identityColors.ink }}>
                {tx("Live preview")} · {activeLocale}
              </Box>
            </Box>
            <TextField
              select
              size="small"
              label={tx("Preview page")}
              value={previewPage}
              onChange={(e) => setPreviewPage(e.target.value as PreviewPageType)}
              sx={{ minWidth: 168 }}
            >
              {PREVIEW_PAGES.map((p) => (
                <MenuItem key={p.id} value={p.id}>
                  {tx(p.label)}
                </MenuItem>
              ))}
            </TextField>
          </Box>

          <Box
            component="iframe"
            title={tx("Live login theme preview")}
            sandbox="allow-same-origin"
            srcDoc={previewHtml}
            sx={{
              display: "block",
              width: "100%",
              height: 452,
              border: 0,
              backgroundColor: "#151515",
            }}
          />
        </Box>
      </Box>
    </Box>
  );
}
