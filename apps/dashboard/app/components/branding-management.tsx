"use client";

import { api, DashboardError } from "@/lib/buyer-api";
import { useText } from "@identity/i18n/text";
import { identityColors } from "@identity/ui/tokens";
import { contrastTextColor } from "@identity/ui/utils/color";
import {
  Alert,
  Box,
  Button,
  Chip,
  MenuItem,
  Skeleton,
  TextField,
} from "@mui/material";
import CheckCircleRounded from "@mui/icons-material/CheckCircleRounded";
import ContentCopyRounded from "@mui/icons-material/ContentCopyRounded";
import DeleteOutlineRounded from "@mui/icons-material/DeleteOutlineRounded";
import ScheduleRounded from "@mui/icons-material/ScheduleRounded";
import UploadFileRounded from "@mui/icons-material/UploadFileRounded";
import { useEffect, useState } from "react";
import { EmailBrandingSection } from "./email-branding";
import { LoginThemesSection } from "./login-themes";

const HEX_COLOR_RE = /^#[0-9A-Fa-f]{6}$/;

export type LoginBranding = {
  brand_name: string;
  welcome_message: string;
  primary_color: string;
  logo_url: string | null;
  favicon_url?: string | null;
  background_color?: string | null;
  custom_css?: string | null;
};

export type BrandingTarget = { id: string; name: string };
export type BrandingScopeData = {
  applications: BrandingTarget[];
  organizations: BrandingTarget[];
};

export type CustomDomain = {
  id: string;
  domain: string;
  verification_token: string;
  challenge_url: string;
  verified: boolean;
  created_at: string;
  verified_at: string | null;
};

export type BrandingLevel = "realm" | "application" | "organization";

export const DEFAULT_BRANDING: LoginBranding = {
  brand_name: "Identity",
  welcome_message:
    "Use your account credentials or a passkey to continue to your organization.",
  primary_color: identityColors.primary,
  logo_url: null,
  favicon_url: null,
  background_color: null,
  custom_css: null,
};

export function BrandingManagementPage({ realm }: { realm: string }) {
  const tx = useText();

  const [branding, setBranding] = useState<LoginBranding | null>(null);
  const [realmBranding, setRealmBranding] = useState<LoginBranding>(DEFAULT_BRANDING);
  const [scopeData, setScopeData] = useState<BrandingScopeData | null>(null);
  const [scope, setScope] = useState<BrandingLevel>("realm");
  const [targetId, setTargetId] = useState("");
  const [hasOverride, setHasOverride] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [loadingTarget, setLoadingTarget] = useState(false);

  // Logo state
  const [logoFile, setLogoFile] = useState<File | null>(null);
  const [logoInputKey, setLogoInputKey] = useState(0);

  // Favicon state
  const [faviconFile, setFaviconFile] = useState<File | null>(null);
  const [faviconInputKey, setFaviconInputKey] = useState(0);

  // Domains state
  const [domains, setDomains] = useState<CustomDomain[]>([]);
  const [domainInput, setDomainInput] = useState("");
  const [domainMessage, setDomainMessage] = useState("");
  const [domainError, setDomainError] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    void Promise.all([
      api<LoginBranding>(`/realms/${realm}/buyer-api/branding`, {}, controller.signal),
      api<BrandingScopeData>(`/realms/${realm}/buyer-api/branding/scopes`, {}, controller.signal),
      api<CustomDomain[]>(`/realms/${realm}/buyer-api/domains`, {}, controller.signal),
    ])
      .then(([base, targets, configuredDomains]) => {
        setRealmBranding(base);
        setBranding(base);
        setScopeData(targets);
        setDomains(configuredDomains);
      })
      .catch((reason: unknown) => {
        if (reason instanceof DOMException && reason.name === "AbortError") return;
        setError(
          reason instanceof DashboardError && reason.status === 403
            ? "Branding settings require workspace owner access."
            : "Sign-in branding is unavailable for this workspace.",
        );
      });
    return () => controller.abort();
  }, [realm]);

  if (error && !branding) {
    return (
      <Alert severity="error" role="alert" sx={{ maxWidth: "48rem" }}>
        {tx(error)}
      </Alert>
    );
  }

  if (!branding || !scopeData) {
    return (
      <Box
        role="status"
        aria-label={tx("Loading sign-in branding…")}
        sx={{
          maxWidth: "72rem",
          display: "grid",
          gap: 3,
          "@media (min-width:1024px)": { gridTemplateColumns: "minmax(0,1.2fr) minmax(20rem,0.85fr)" },
        }}
      >
        <Skeleton variant="rounded" height={520} sx={{ borderRadius: "16px" }} />
        <Skeleton variant="rounded" height={380} sx={{ borderRadius: "16px" }} />
      </Box>
    );
  }

  const targets =
    scope === "application"
      ? scopeData.applications
      : scope === "organization"
        ? scopeData.organizations
        : [];

  const selectTarget = async (level: Exclude<BrandingLevel, "realm">, id: string) => {
    setScope(level);
    setTargetId(id);
    setMessage("");
    setError("");
    if (!id) {
      setBranding(realmBranding);
      setHasOverride(false);
      return;
    }
    setLoadingTarget(true);
    try {
      const value = await api<LoginBranding | null>(`/realms/${realm}/buyer-api/branding/${level}/${id}`);
      setHasOverride(value !== null);
      setBranding(value ? { ...value, logo_url: value.logo_url ?? realmBranding.logo_url, favicon_url: value.favicon_url ?? realmBranding.favicon_url } : realmBranding);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Branding override could not be loaded.");
    } finally {
      setLoadingTarget(false);
    }
  };

  const selectLevel = (level: BrandingLevel) => {
    setScope(level);
    setTargetId("");
    setMessage("");
    setError("");
    setHasOverride(false);
    if (level === "realm") {
      setBranding(realmBranding);
      return;
    }
    const first = (level === "application" ? scopeData.applications : scopeData.organizations)[0];
    if (first) void selectTarget(level, first.id);
    else setBranding(realmBranding);
  };

  const targetName = targets.find((item) => item.id === targetId)?.name;
  const scopeLabel =
    scope === "realm"
      ? "Workspace default"
      : `${scope === "application" ? "Application" : "Organization"} · ${targetName ?? "Choose a target"}`;

  const primaryValid = HEX_COLOR_RE.test(branding.primary_color);
  const backgroundValid = !branding.background_color || HEX_COLOR_RE.test(branding.background_color);
  const effectivePrimary = primaryValid ? branding.primary_color : identityColors.primary;
  const hasCustomBg = Boolean(branding.background_color && HEX_COLOR_RE.test(branding.background_color));
  const previewBg = hasCustomBg ? branding.background_color! : identityColors.forest;
  const previewLightCanvas = hasCustomBg ? contrastTextColor(previewBg) === identityColors.ink : false;
  const previewHeaderInk = previewLightCanvas ? identityColors.ink : identityColors.onDark;
  const previewFooterInk = previewLightCanvas ? identityColors.muted : identityColors.onDarkMuted;

  return (
    <Box sx={{ maxWidth: "72rem", display: "flex", flexDirection: "column", gap: 4 }}>
      {/* SECTION 1: Universal Login Appearance & Preview */}
      <Box
        component="div"
        sx={{
          display: "grid",
          gap: 3,
          alignItems: "start",
          "@media (min-width:1024px)": { gridTemplateColumns: "minmax(0,1.2fr) minmax(20rem,0.85fr)" },
        }}
      >
        <Box
          component="form"
          sx={{
            "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2 },
            borderRadius: "16px",
            borderWidth: "1px",
            borderStyle: "solid",
            borderColor: identityColors.border,
            backgroundColor: identityColors.paper,
            p: 2.5,
            "@media (min-width:600px)": { p: 3 },
          }}
          onSubmit={async (event) => {
            event.preventDefault();
            setSaving(true);
            setMessage("");
            setError("");
            try {
              if (scope === "realm") {
                await api(`/realms/${realm}/buyer-api/branding`, {
                  method: "PUT",
                  body: JSON.stringify(branding),
                });
                setRealmBranding(branding);
                setMessage("Workspace branding saved and audited.");
              } else {
                if (!targetId) throw new Error(`Select an ${scope} to customize.`);
                await api(`/realms/${realm}/buyer-api/branding/${scope}/${targetId}`, {
                  method: "PUT",
                  body: JSON.stringify(branding),
                });
                setHasOverride(true);
                setMessage(
                  `${scope === "application" ? "Application" : "Organization"} branding saved and audited.`,
                );
              }
            } catch (reason) {
              setError(reason instanceof Error ? reason.message : "Branding update failed.");
            } finally {
              setSaving(false);
            }
          }}
        >
          <div>
            <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
              {tx("Sign-in appearance")}
            </Box>
            <Box
              component="p"
              sx={{ mt: 0.5, fontSize: "0.875rem", lineHeight: "1.5rem", color: identityColors.muted }}
            >
              {tx(
                "Organization overrides take precedence over application overrides, which take precedence over this workspace default. Organization context changes appearance only; membership and authorization remain server-enforced separately.",
              )}
            </Box>
          </div>

          <TextField
            select
            label={tx("Branding level")}
            value={scope}
            onChange={(event) => selectLevel(event.target.value as BrandingLevel)}
          >
            <MenuItem value="realm">{tx("Workspace default")}</MenuItem>
            <MenuItem value="application">{tx("Application override")}</MenuItem>
            <MenuItem value="organization">{tx("Organization override")}</MenuItem>
          </TextField>

          {scope !== "realm" ? (
            <TextField
              select
              label={tx(scope === "application" ? "Application" : "Organization")}
              value={targetId}
              onChange={(event) => void selectTarget(scope, event.target.value)}
            >
              {targets.map((target) => (
                <MenuItem value={target.id} key={target.id}>
                  {target.name}
                </MenuItem>
              ))}
            </TextField>
          ) : null}

          {scope !== "realm" ? (
            <Box component="p" sx={{ fontSize: "0.75rem", color: identityColors.muted }}>
              {hasOverride
                ? tx("This target has its own override.")
                : tx("This target inherits workspace branding until you save an override.")}
            </Box>
          ) : null}

          {loadingTarget ? (
            <Box component="p" role="status" sx={{ fontSize: "0.875rem", color: identityColors.muted }}>
              {tx("Loading selected override…")}
            </Box>
          ) : null}

          <TextField
            fullWidth
            label={tx("Brand name")}
            required
            value={branding.brand_name}
            slotProps={{ htmlInput: { maxLength: 80 } }}
            helperText={`${branding.brand_name.length}/80`}
            onChange={(event) => setBranding({ ...branding, brand_name: event.target.value })}
          />

          <TextField
            fullWidth
            label={tx("Welcome message")}
            required
            multiline
            minRows={3}
            value={branding.welcome_message}
            slotProps={{ htmlInput: { maxLength: 180 } }}
            helperText={`${branding.welcome_message.length}/180`}
            onChange={(event) => setBranding({ ...branding, welcome_message: event.target.value })}
          />

          <Box
            sx={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 120px", gap: 1.5, alignItems: "start" }}
          >
            <TextField
              label={tx("Primary color hex value")}
              required
              error={!primaryValid}
              value={branding.primary_color}
              slotProps={{ htmlInput: { pattern: "#[0-9A-Fa-f]{6}", maxLength: 7 } }}
              helperText={
                primaryValid
                  ? tx("Use a six-digit hex color, such as #087A4E.")
                  : tx("Enter a valid six-digit hex color starting with #, e.g. #087A4E.")
              }
              onChange={(event) => setBranding({ ...branding, primary_color: event.target.value })}
            />
            <TextField
              label={tx("Choose primary color")}
              type="color"
              value={effectivePrimary}
              onChange={(event) =>
                setBranding({ ...branding, primary_color: event.target.value.toUpperCase() })
              }
            />
          </Box>

          {/* Background Color Customization */}
          <Box
            sx={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 120px", gap: 1.5, alignItems: "start" }}
          >
            <TextField
              label={tx("Background color hex value")}
              error={!backgroundValid}
              value={branding.background_color ?? ""}
              slotProps={{ htmlInput: { pattern: "#[0-9A-Fa-f]{6}", maxLength: 7 } }}
              helperText={
                backgroundValid
                  ? tx("Optional custom login background color, e.g. #0F172A.")
                  : tx("Enter a valid six-digit hex color starting with #, or leave blank.")
              }
              placeholder="#FFFFFF"
              onChange={(event) =>
                setBranding({
                  ...branding,
                  background_color: event.target.value.trim() ? event.target.value : null,
                })
              }
            />
            <TextField
              label={tx("Choose background color")}
              type="color"
              value={
                branding.background_color && HEX_COLOR_RE.test(branding.background_color)
                  ? branding.background_color
                  : "#FFFFFF"
              }
              onChange={(event) =>
                setBranding({ ...branding, background_color: event.target.value.toUpperCase() })
              }
            />
          </Box>

          {/* Custom CSS */}
          <TextField
            label={tx("Custom CSS")}
            multiline
            minRows={2}
            value={branding.custom_css ?? ""}
            slotProps={{ htmlInput: { maxLength: 8192 } }}
            helperText={tx("Optional CSS styling for login page elements (max 8 KiB). Script/import directives are rejected.")}
            placeholder=".login-layout { font-family: sans-serif; }"
            onChange={(event) =>
              setBranding({
                ...branding,
                custom_css: event.target.value.trim() ? event.target.value : null,
              })
            }
          />

          {/* Logo upload section */}
          <Box
            component="section"
            sx={{
              "& > :not([hidden]) ~ :not([hidden])": { marginTop: 1.5 },
              borderRadius: "12px",
              borderWidth: "1px",
              borderStyle: "solid",
              borderColor: identityColors.border,
              p: 2,
            }}
            aria-label={tx("Logo upload")}
          >
            <div>
              <Box component="h3" sx={{ fontSize: "0.875rem", fontWeight: 600, color: identityColors.ink }}>
                {tx("Sign-in logo")}
              </Box>
              <Box
                component="p"
                sx={{ mt: 0.5, fontSize: "0.75rem", lineHeight: "1.25rem", color: identityColors.muted }}
              >
                {tx(
                  "Upload a PNG logo up to 1 MiB. It is served from this identity service and appears on the sign-in page.",
                )}
              </Box>
            </div>
            {branding.logo_url ? (
              <Box
                component="img"
                src={branding.logo_url}
                alt={`${branding.brand_name} logo`}
                sx={{ maxHeight: 10, maxWidth: 28, borderRadius: "4px", objectFit: "contain" }}
              />
            ) : (
              <Box component="p" sx={{ fontSize: "0.875rem", color: identityColors.muted }}>
                {tx("No logo uploaded.")}
              </Box>
            )}
            <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1.5 }}>
              <Button component="label" variant="outlined" size="small" startIcon={<UploadFileRounded />}>
                {tx("Choose PNG logo")}
                <input
                  hidden
                  key={logoInputKey}
                  type="file"
                  accept="image/png,.png"
                  onChange={(event) => setLogoFile(event.target.files?.[0] ?? null)}
                />
              </Button>
              {logoFile ? (
                <Chip
                  size="small"
                  label={`${logoFile.name} (${Math.max(1, Math.round(logoFile.size / 1024))} KiB)`}
                  onDelete={() => {
                    setLogoFile(null);
                    setLogoInputKey((value) => value + 1);
                  }}
                />
              ) : null}
            </Box>
            <Box component="div" sx={{ display: "flex", flexWrap: "wrap", gap: 1 }}>
              <Button
                type="button"
                size="small"
                disabled={!logoFile || saving || loadingTarget}
                onClick={async () => {
                  if (!logoFile) return;
                  setSaving(true);
                  setError("");
                  setMessage("");
                  try {
                    if (logoFile.type !== "image/png" || logoFile.size > 1_048_576)
                      throw new Error("Choose a PNG file no larger than 1 MiB.");
                    const bytes = new Uint8Array(await logoFile.arrayBuffer());
                    let binary = "";
                    for (let offset = 0; offset < bytes.length; offset += 0x8000)
                      binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
                    const endpoint =
                      scope === "realm"
                        ? `/realms/${realm}/buyer-api/branding/logo`
                        : `/realms/${realm}/buyer-api/branding/${scope}/${targetId}/logo`;
                    const result = await api<{ logo_url: string }>(endpoint, {
                      method: "PUT",
                      body: JSON.stringify({ data_base64: btoa(binary) }),
                    });
                    setBranding({ ...branding, logo_url: result.logo_url });
                    if (scope === "realm") {
                      setRealmBranding({ ...realmBranding, logo_url: result.logo_url });
                    }
                    setLogoFile(null);
                    setLogoInputKey((value) => value + 1);
                    setMessage("Logo uploaded and audited.");
                  } catch (reason) {
                    setError(reason instanceof Error ? reason.message : "Logo upload failed.");
                  } finally {
                    setSaving(false);
                  }
                }}
                variant="contained"
                disableElevation
              >
                {tx("Upload logo")}
              </Button>
              {branding.logo_url ? (
                <Button
                  type="button"
                  size="small"
                  color="error"
                  startIcon={<DeleteOutlineRounded />}
                  disabled={saving || loadingTarget}
                  onClick={async () => {
                    setSaving(true);
                    setError("");
                    setMessage("");
                    try {
                      const endpoint =
                        scope === "realm"
                          ? `/realms/${realm}/buyer-api/branding/logo`
                          : `/realms/${realm}/buyer-api/branding/${scope}/${targetId}/logo`;
                      await api(endpoint, { method: "DELETE" });
                      setBranding({ ...branding, logo_url: null });
                      if (scope === "realm") {
                        setRealmBranding({ ...realmBranding, logo_url: null });
                      }
                      setMessage("Logo cleared and audited.");
                    } catch (reason) {
                      setError(reason instanceof Error ? reason.message : "Logo could not be cleared.");
                    } finally {
                      setSaving(false);
                    }
                  }}
                  variant="outlined"
                >
                  {tx("Remove logo")}
                </Button>
              ) : null}
            </Box>
          </Box>

          {/* Favicon upload section */}
          <Box
            component="section"
            sx={{
              "& > :not([hidden]) ~ :not([hidden])": { marginTop: 1.5 },
              borderRadius: "12px",
              borderWidth: "1px",
              borderStyle: "solid",
              borderColor: identityColors.border,
              p: 2,
            }}
            aria-label={tx("Favicon upload")}
          >
            <div>
              <Box component="h3" sx={{ fontSize: "0.875rem", fontWeight: 600, color: identityColors.ink }}>
                {tx("Browser favicon")}
              </Box>
              <Box
                component="p"
                sx={{ mt: 0.5, fontSize: "0.75rem", lineHeight: "1.25rem", color: identityColors.muted }}
              >
                {tx(
                  "Upload a PNG or ICO favicon up to 256 KiB (max 512x512). It appears on the browser tab during sign-in.",
                )}
              </Box>
            </div>
            {branding.favicon_url ? (
              <Box
                component="img"
                src={branding.favicon_url}
                alt={`${branding.brand_name} favicon`}
                sx={{ maxHeight: 8, maxWidth: 8, borderRadius: "2px", objectFit: "contain" }}
              />
            ) : (
              <Box component="p" sx={{ fontSize: "0.875rem", color: identityColors.muted }}>
                {tx("No favicon uploaded.")}
              </Box>
            )}
            <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1.5 }}>
              <Button component="label" variant="outlined" size="small" startIcon={<UploadFileRounded />}>
                {tx("Choose favicon")}
                <input
                  hidden
                  key={faviconInputKey}
                  type="file"
                  accept="image/png,image/x-icon,.png,.ico"
                  onChange={(event) => setFaviconFile(event.target.files?.[0] ?? null)}
                />
              </Button>
              {faviconFile ? (
                <Chip
                  size="small"
                  label={`${faviconFile.name} (${Math.max(1, Math.round(faviconFile.size / 1024))} KiB)`}
                  onDelete={() => {
                    setFaviconFile(null);
                    setFaviconInputKey((value) => value + 1);
                  }}
                />
              ) : null}
            </Box>
            <Box component="div" sx={{ display: "flex", flexWrap: "wrap", gap: 1 }}>
              <Button
                type="button"
                size="small"
                disabled={!faviconFile || saving || loadingTarget}
                onClick={async () => {
                  if (!faviconFile) return;
                  setSaving(true);
                  setError("");
                  setMessage("");
                  try {
                    if (faviconFile.size > 262_144)
                      throw new Error("Choose a favicon file no larger than 256 KiB.");
                    const bytes = new Uint8Array(await faviconFile.arrayBuffer());
                    let binary = "";
                    for (let offset = 0; offset < bytes.length; offset += 0x8000)
                      binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
                    const endpoint =
                      scope === "realm"
                        ? `/realms/${realm}/buyer-api/branding/favicon`
                        : `/realms/${realm}/buyer-api/branding/${scope}/${targetId}/favicon`;
                    const result = await api<{ favicon_url: string }>(endpoint, {
                      method: "PUT",
                      body: JSON.stringify({ data_base64: btoa(binary) }),
                    });
                    setBranding({ ...branding, favicon_url: result.favicon_url });
                    if (scope === "realm") {
                      setRealmBranding({ ...realmBranding, favicon_url: result.favicon_url });
                    }
                    setFaviconFile(null);
                    setFaviconInputKey((value) => value + 1);
                    setMessage("Favicon uploaded and audited.");
                  } catch (reason) {
                    setError(reason instanceof Error ? reason.message : "Favicon upload failed.");
                  } finally {
                    setSaving(false);
                  }
                }}
                variant="contained"
                disableElevation
              >
                {tx("Upload favicon")}
              </Button>
              {branding.favicon_url ? (
                <Button
                  type="button"
                  size="small"
                  color="error"
                  startIcon={<DeleteOutlineRounded />}
                  disabled={saving || loadingTarget}
                  onClick={async () => {
                    setSaving(true);
                    setError("");
                    setMessage("");
                    try {
                      const endpoint =
                        scope === "realm"
                          ? `/realms/${realm}/buyer-api/branding/favicon`
                          : `/realms/${realm}/buyer-api/branding/${scope}/${targetId}/favicon`;
                      await api(endpoint, { method: "DELETE" });
                      setBranding({ ...branding, favicon_url: null });
                      if (scope === "realm") {
                        setRealmBranding({ ...realmBranding, favicon_url: null });
                      }
                      setMessage("Favicon cleared and audited.");
                    } catch (reason) {
                      setError(reason instanceof Error ? reason.message : "Favicon could not be cleared.");
                    } finally {
                      setSaving(false);
                    }
                  }}
                  variant="outlined"
                >
                  {tx("Remove favicon")}
                </Button>
              ) : null}
            </Box>
          </Box>

          {message ? (
            <Alert severity="success" role="status">
              {tx(message)}
            </Alert>
          ) : null}
          {error ? (
            <Alert severity="error" role="alert">
              {tx(error)}
            </Alert>
          ) : null}

          <Box component="div" sx={{ display: "flex", flexWrap: "wrap", gap: 1.5, pt: 0.5 }}>
            <Button
              disabled={saving || loadingTarget || !primaryValid || !backgroundValid}
              type="submit"
              variant="contained"
              disableElevation
              sx={{ minHeight: 44, px: 3 }}
            >
              {saving ? tx("Saving…") : `Save ${scope === "realm" ? "workspace default" : "override"}`}
            </Button>
            {scope !== "realm" && hasOverride ? (
              <Button
                disabled={saving || loadingTarget}
                color="error"
                onClick={async () => {
                  setSaving(true);
                  setError("");
                  setMessage("");
                  try {
                    await api(`/realms/${realm}/buyer-api/branding/${scope}/${targetId}`, { method: "DELETE" });
                    setBranding(realmBranding);
                    setHasOverride(false);
                    setMessage("Override cleared. This target now inherits workspace branding.");
                  } catch (reason) {
                    setError(reason instanceof Error ? reason.message : "Override could not be cleared.");
                  } finally {
                    setSaving(false);
                  }
                }}
                type="button"
                variant="outlined"
                sx={{ minHeight: 44 }}
              >
                {tx("Clear override")}
              </Button>
            ) : null}
          </Box>
        </Box>

        {/* Interactive Live Sign-in Preview */}
        <Box
          component="section"
          aria-label={tx("Sign-in page preview")}
          sx={{
            borderRadius: "16px",
            borderWidth: "1px",
            borderStyle: "solid",
            borderColor: identityColors.border,
            backgroundColor: identityColors.paper,
            p: 2.5,
            "@media (min-width:600px)": { p: 3 },
            "@media (min-width:1024px)": { position: "sticky", top: 24 },
          }}
        >
          <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 1 }}>
            <Box
              component="p"
              sx={{
                fontSize: "0.75rem",
                fontWeight: 600,
                textTransform: "uppercase",
                letterSpacing: ".025em",
                color: identityColors.muted,
              }}
            >
              {tx("Preview · ")}
              {scopeLabel}
            </Box>
            <Chip
              size="small"
              variant="outlined"
              label={
                branding.custom_css?.trim() ? tx("Custom CSS active") : tx("Live theme")
              }
            />
          </Box>

          {/* Browser tab bar showing favicon + title */}
          <Box
            sx={{
              mt: 2,
              borderRadius: "12px",
              border: `1px solid ${identityColors.border}`,
              overflow: "hidden",
            }}
          >
            <Box
              sx={{
                display: "flex",
                alignItems: "center",
                gap: 1,
                px: 1.5,
                py: 1,
                backgroundColor: identityColors.surface,
                borderBottom: `1px solid ${identityColors.border}`,
              }}
            >
              {branding.favicon_url ? (
                <Box
                  component="img"
                  src={branding.favicon_url}
                  alt=""
                  sx={{ width: 16, height: 16, borderRadius: "2px", objectFit: "contain" }}
                />
              ) : (
                <Box
                  sx={{
                    width: 14,
                    height: 14,
                    borderRadius: "50%",
                    backgroundColor: effectivePrimary,
                  }}
                  aria-hidden="true"
                />
              )}
              <Box
                component="span"
                sx={{
                  fontSize: "0.75rem",
                  fontWeight: 600,
                  color: identityColors.ink,
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                {`${branding.brand_name || "Identity"} — ${tx("Sign in")}`}
              </Box>
            </Box>

            <Box
              component="div"
              sx={{
                position: "relative",
                overflow: "hidden",
                backgroundColor: previewBg,
                backgroundImage: hasCustomBg
                  ? "none"
                  : `radial-gradient(ellipse 90% 58% at 50% -10%, color-mix(in srgb, ${effectivePrimary} 36%, transparent) 0%, transparent 65%), radial-gradient(circle at 12% 85%, rgba(26, 75, 224, 0.22), transparent 50%), radial-gradient(circle at 88% 22%, rgba(90, 185, 252, 0.18), transparent 46%), linear-gradient(180deg, #070A10 0%, #0B111D 100%)`,
                px: 2.5,
                py: 3,
                transition: "background-color 180ms ease",
              }}
            >
              {!hasCustomBg ? (
                <Box
                  aria-hidden="true"
                  sx={{
                    position: "absolute",
                    inset: 0,
                    pointerEvents: "none",
                    backgroundImage:
                      "linear-gradient(rgba(148, 163, 184, 0.08) 1px, transparent 1px), linear-gradient(90deg, rgba(148, 163, 184, 0.08) 1px, transparent 1px)",
                    backgroundSize: "32px 32px",
                    maskImage: "radial-gradient(ellipse 85% 75% at 50% 45%, #000 20%, transparent 100%)",
                    WebkitMaskImage: "radial-gradient(ellipse 85% 75% at 50% 45%, #000 20%, transparent 100%)",
                  }}
                />
              ) : null}

              <Box sx={{ position: "relative", zIndex: 1 }}>
                {/* Header row mirroring AuthShell */}
                <Box
                  sx={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 1.5,
                    mb: 1.75,
                  }}
                >
                  <Box sx={{ display: "inline-flex", alignItems: "center", gap: 1, minWidth: 0 }}>
                    {branding.logo_url ? (
                      <Box
                        component="img"
                        src={branding.logo_url}
                        alt=""
                        sx={{ display: "block", maxHeight: 24, maxWidth: 112, objectFit: "contain" }}
                      />
                    ) : (
                      <>
                        <Box
                          sx={{
                            width: 18,
                            height: 18,
                            borderRadius: "50%",
                            border: `2px solid ${previewHeaderInk}`,
                            display: "inline-flex",
                            alignItems: "center",
                            justifyContent: "center",
                            flexShrink: 0,
                          }}
                          aria-hidden="true"
                        >
                          <Box
                            sx={{
                              width: 5,
                              height: 5,
                              borderRadius: "50%",
                              backgroundColor: effectivePrimary,
                            }}
                          />
                        </Box>
                        <Box
                          component="span"
                          sx={{
                            fontSize: "0.9rem",
                            fontWeight: 650,
                            letterSpacing: "-0.02em",
                            color: previewHeaderInk,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {branding.brand_name || "Brand name"}
                        </Box>
                      </>
                    )}
                  </Box>
                  <Box
                    component="span"
                    sx={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 0.65,
                      px: 1,
                      py: 0.35,
                      borderRadius: "9999px",
                      border: previewLightCanvas
                        ? "1px solid rgba(15, 23, 42, 0.14)"
                        : "1px solid rgba(233, 237, 243, 0.18)",
                      backgroundColor: previewLightCanvas
                        ? "rgba(255, 255, 255, 0.72)"
                        : "rgba(255, 255, 255, 0.06)",
                      fontFamily: 'var(--font-mono), "JetBrains Mono", ui-monospace, monospace',
                      fontSize: "0.6rem",
                      fontWeight: 600,
                      letterSpacing: "0.1em",
                      textTransform: "uppercase",
                      color: previewHeaderInk,
                      flexShrink: 0,
                    }}
                  >
                    <Box
                      component="span"
                      aria-hidden="true"
                      sx={{
                        width: 5,
                        height: 5,
                        borderRadius: "50%",
                        backgroundColor: previewLightCanvas ? effectivePrimary : identityColors.secondary,
                      }}
                    />
                    {tx("ACCOUNT ACCESS")}
                  </Box>
                </Box>

                {/* Elevated sign-in card */}
                <Box
                  sx={{
                    backgroundColor: identityColors.paper,
                    borderRadius: "12px",
                    border: previewLightCanvas
                      ? `1px solid ${identityColors.border}`
                      : "1px solid rgba(255, 255, 255, 0.22)",
                    borderTop: `4px solid ${effectivePrimary}`,
                    boxShadow: previewLightCanvas
                      ? "0 10px 26px -10px rgba(15, 23, 42, 0.14)"
                      : "0 20px 44px -12px rgba(0, 0, 0, 0.6)",
                    p: 2.5,
                    transition: "border-top-color 180ms ease",
                  }}
                >
                  <Box sx={{ pb: 1.5, borderBottom: "1px solid #EEF2F6" }}>
                    <Box
                      component="h3"
                      sx={{
                        m: 0,
                        fontSize: "1.25rem",
                        fontWeight: 700,
                        letterSpacing: "-0.025em",
                        color: identityColors.ink,
                      }}
                    >
                      {tx("Sign in")}
                    </Box>
                    <Box
                      component="p"
                      sx={{
                        m: 0,
                        mt: 0.75,
                        minHeight: 38,
                        fontSize: "0.8125rem",
                        lineHeight: "1.35rem",
                        color: identityColors.muted,
                      }}
                    >
                      {branding.welcome_message || "Your welcome message appears here."}
                    </Box>
                  </Box>
                  <Box component="div" sx={{ mt: 2, "& > :not([hidden]) ~ :not([hidden])": { marginTop: 1.25 } }}>
                    <Box
                      component="span"
                      sx={{
                        display: "flex",
                        alignItems: "center",
                        px: 1.5,
                        height: 40,
                        borderRadius: "8px",
                        border: `1px solid ${identityColors.border}`,
                        backgroundColor: "#F8FAFC",
                        fontSize: "0.75rem",
                        color: identityColors.muted,
                      }}
                      aria-hidden="true"
                    >
                      name@company.com
                    </Box>
                    <Box
                      component="span"
                      sx={{
                        display: "flex",
                        alignItems: "center",
                        px: 1.5,
                        height: 40,
                        borderRadius: "8px",
                        border: `1px solid ${identityColors.border}`,
                        backgroundColor: "#F8FAFC",
                        fontSize: "0.75rem",
                        color: identityColors.muted,
                      }}
                      aria-hidden="true"
                    >
                      ••••••••••••
                    </Box>
                    <Box
                      component="span"
                      sx={{
                        display: "flex",
                        minHeight: 42,
                        alignItems: "center",
                        justifyContent: "center",
                        borderRadius: "8px",
                        px: 2,
                        fontSize: "0.875rem",
                        fontWeight: 600,
                        transition: "background-color 180ms ease, color 180ms ease",
                      }}
                      style={{
                        backgroundColor: effectivePrimary,
                        color: contrastTextColor(effectivePrimary),
                      }}
                    >
                      {tx("Sign in")}
                    </Box>
                  </Box>
                </Box>

                {/* Trust footer */}
                <Box
                  sx={{
                    mt: 1.75,
                    textAlign: "center",
                    fontFamily: 'var(--font-mono), "JetBrains Mono", ui-monospace, monospace',
                    fontSize: "0.625rem",
                    letterSpacing: "0.08em",
                    color: previewFooterInk,
                  }}
                >
                  OIDC · PKCE S256 · WebAuthn
                </Box>
              </Box>
            </Box>
          </Box>
          <Box
            component="p"
            sx={{ mt: 1.5, fontSize: "0.75rem", lineHeight: "1.25rem", color: identityColors.muted }}
          >
            {tx("Preview uses the same brand name, welcome text, background, and button contrast as browser sign-in.")}
          </Box>
        </Box>
      </Box>

      {/* SECTION 2: Custom Domains */}
      <Box
        component="section"
        sx={{
          "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2 },
          borderRadius: "16px",
          borderWidth: "1px",
          borderStyle: "solid",
          borderColor: identityColors.border,
          backgroundColor: identityColors.paper,
          p: 2.5,
          "@media (min-width:600px)": { p: 3 },
        }}
        aria-label={tx("Custom login domains")}
      >
        <div>
          <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
            {tx("Custom login domains")}
          </Box>
          <Box
            component="p"
            sx={{ mt: 0.5, fontSize: "0.875rem", lineHeight: "1.5rem", color: identityColors.muted }}
          >
            {tx(
              "Add a hostname, publish its challenge file over HTTPS, then verify public DNS resolution and a valid TLS certificate. Redirects and private network destinations are rejected.",
            )}
          </Box>
        </div>
        <Box
          component="form"
          sx={{ display: "flex", flexWrap: "wrap", gap: 1.5 }}
          onSubmit={async (event) => {
            event.preventDefault();
            setSaving(true);
            setDomainError("");
            setDomainMessage("");
            try {
              const created = await api<CustomDomain>(`/realms/${realm}/buyer-api/domains`, {
                method: "POST",
                body: JSON.stringify({ domain: domainInput }),
              });
              setDomains((current) => [...current, created].sort((a, b) => a.domain.localeCompare(b.domain)));
              setDomainInput("");
              setDomainMessage("Domain added. Publish the HTTPS challenge response before verifying.");
            } catch (reason) {
              setDomainError(reason instanceof Error ? reason.message : "Domain could not be added.");
            } finally {
              setSaving(false);
            }
          }}
        >
          <TextField
            required
            label={tx("Domain hostname")}
            sx={{ minWidth: "240px", flex: "1 1 0%" }}
            slotProps={{ htmlInput: { maxLength: 253 } }}
            value={domainInput}
            onChange={(event) => setDomainInput(event.target.value)}
            placeholder={tx("login.example.com")}
          />
          <Button
            disabled={saving}
            sx={{ alignSelf: "center", minHeight: 44, px: 2.5 }}
            type="submit"
            variant="contained"
            disableElevation
          >
            {tx("Add domain")}
          </Button>
        </Box>
        {domains.length ? (
          <Box
            component="ul"
            sx={{
              listStyle: "none",
              p: 0,
              m: 0,
              "& > :not([hidden]) ~ :not([hidden])": { marginTop: 1.5 },
            }}
          >
            {domains.map((domain) => (
              <Box
                component="li"
                key={domain.id}
                sx={{
                  borderRadius: "12px",
                  borderWidth: "1px",
                  borderStyle: "solid",
                  borderColor: identityColors.border,
                  p: 2,
                }}
              >
                <Box
                  component="div"
                  sx={{
                    display: "flex",
                    flexWrap: "wrap",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 1.5,
                  }}
                >
                  <div>
                    <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1 }}>
                      <Box component="p" sx={{ m: 0, fontWeight: 600, color: identityColors.ink }}>
                        {domain.domain}
                      </Box>
                      <Chip
                        size="small"
                        color={domain.verified ? "success" : "warning"}
                        variant="outlined"
                        icon={domain.verified ? <CheckCircleRounded /> : <ScheduleRounded />}
                        label={
                          domain.verified ? tx("Verified") : tx("Pending HTTPS check")
                        }
                      />
                    </Box>
                    <Box component="p" sx={{ mt: 0.5, mb: 0, fontSize: "0.875rem", color: identityColors.muted }}>
                      {domain.verified
                        ? `DNS and TLS verified${domain.verified_at ? ` · ${domain.verified_at}` : ""}`
                        : tx("Publish the challenge file over HTTPS, then verify DNS and TLS.")}
                    </Box>
                  </div>
                  <Box component="div" sx={{ display: "flex", flexWrap: "wrap", gap: 1 }}>
                    <Button
                      type="button"
                      size="small"
                      disabled={saving}
                      onClick={async () => {
                        setSaving(true);
                        setDomainError("");
                        setDomainMessage("");
                        try {
                          await api(`/realms/${realm}/buyer-api/domains/${domain.id}/verify`, {
                            method: "POST",
                          });
                          setDomains(await api<CustomDomain[]>(`/realms/${realm}/buyer-api/domains`));
                          setDomainMessage(`${domain.domain} DNS and TLS ownership verified.`);
                        } catch (reason) {
                          setDomainError(
                            reason instanceof Error
                              ? reason.message
                              : "Domain verification failed. Check the challenge file, public DNS, and certificate.",
                          );
                        } finally {
                          setSaving(false);
                        }
                      }}
                      variant="outlined"
                    >
                      {tx("Verify DNS and TLS")}
                    </Button>
                    <Button
                      type="button"
                      size="small"
                      color="error"
                      startIcon={<DeleteOutlineRounded />}
                      disabled={saving}
                      onClick={async () => {
                        setSaving(true);
                        setDomainError("");
                        setDomainMessage("");
                        try {
                          await api(`/realms/${realm}/buyer-api/domains/${domain.id}`, { method: "DELETE" });
                          setDomains((current) => current.filter((item) => item.id !== domain.id));
                          setDomainMessage("Custom domain removed and audited.");
                        } catch (reason) {
                          setDomainError(
                            reason instanceof Error ? reason.message : "Domain could not be removed.",
                          );
                        } finally {
                          setSaving(false);
                        }
                      }}
                      variant="outlined"
                    >
                      {tx("Remove")}
                    </Button>
                  </Box>
                </Box>
                {!domain.verified ? (
                  <Box
                    component="div"
                    sx={{
                      mt: 1.5,
                      borderRadius: "8px",
                      backgroundColor: identityColors.surface,
                      p: 1.5,
                      fontSize: "0.875rem",
                    }}
                  >
                    <Box component="p" sx={{ m: 0 }}>
                      {tx(
                        "Serve this exact URL over HTTPS with a successful response whose plain-text body is the token shown below:",
                      )}
                    </Box>
                    {[
                      { key: `${domain.id}:url`, label: tx("Challenge URL"), value: domain.challenge_url },
                      { key: `${domain.id}:tok`, label: tx("Token"), value: domain.verification_token },
                    ].map((entry) => (
                      <Box
                        key={entry.key}
                        sx={{
                          mt: 1,
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 1,
                          flexWrap: "wrap",
                        }}
                      >
                        <Box
                          component="code"
                          sx={{ overflowWrap: "anywhere", fontSize: "0.75rem", color: identityColors.ink }}
                        >
                          {entry.value}
                        </Box>
                        <Button
                          type="button"
                          size="small"
                          variant="text"
                          startIcon={<ContentCopyRounded />}
                          onClick={async () => {
                            try {
                              await navigator.clipboard.writeText(entry.value);
                              setCopiedKey(entry.key);
                              setTimeout(() => setCopiedKey(null), 2000);
                            } catch {
                              // Clipboard unavailable
                            }
                          }}
                        >
                          {copiedKey === entry.key ? tx("Copied") : tx("Copy")}
                        </Button>
                      </Box>
                    ))}
                  </Box>
                ) : null}
              </Box>
            ))}
          </Box>
        ) : (
          <Box
            component="p"
            sx={{
              borderRadius: "12px",
              borderWidth: "1px",
              borderStyle: "dashed",
              borderColor: identityColors.border,
              p: 2,
              fontSize: "0.875rem",
              color: identityColors.muted,
            }}
          >
            {tx("No custom login domains are configured.")}
          </Box>
        )}
        <Box component="p" sx={{ fontSize: "0.75rem", lineHeight: "1.25rem", color: identityColors.muted }}>
          {tx(
            "Verification proves domain control and a valid TLS endpoint. It does not route sign-in traffic: the deployment ingress must be configured for the domain and its certificate before users can access sign-in there.",
          )}
        </Box>
        {domainMessage ? (
          <Alert severity="success" role="status">
            {domainMessage}
          </Alert>
        ) : null}
        {domainError ? (
          <Alert severity="error" role="alert">
            {domainError}
          </Alert>
        ) : null}
      </Box>

      <Box sx={{ width: "100%" }}>
        <LoginThemesSection realm={realm} />
      </Box>

      {/* SECTION 3: Email Branding & Templates */}
      <Box sx={{ width: "100%" }}>
        <EmailBrandingSection realm={realm} />
      </Box>
    </Box>
  );
}
