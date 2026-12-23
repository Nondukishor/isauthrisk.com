import { Box } from "@mui/material";
import type { CSSProperties, ReactNode } from "react";
import { identityColors } from "../tokens";
import { contrastTextColor } from "../utils/color";
import { BrandMark } from "./brand-mark";

export type LoginPageType =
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

export type LoginThemeLayout = "keycloak.v1" | "keycloak.v2" | "split";

export type AuthShellProps = {
  eyebrow: ReactNode;
  title: ReactNode;
  description: ReactNode;
  /** Large statement on the brand panel (split layout desktop only). */
  tagline?: ReactNode;
  brandName?: string;
  primaryColor?: string;
  brandLogo?: string | null;
  faviconUrl?: string | null;
  backgroundColor?: string | null;
  customCss?: string | null;
  pageType?: LoginPageType;
  layout?: LoginThemeLayout;
  children: ReactNode;
};

const MONO_FONT = 'var(--font-mono), "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace';

const PROTOCOL_BADGES = ["OIDC · SAML 2.0", "WebAuthn", "PKCE S256"] as const;

const themedControlStyles = {
  "& .MuiButton-containedPrimary:not(.Mui-disabled), & .MuiButton-contained.MuiButton-colorPrimary:not(.Mui-disabled)": {
    backgroundColor: "var(--login-primary)",
    color: "var(--login-primary-text)",
    minHeight: 46,
    borderRadius: "10px",
    fontWeight: 600,
    fontSize: "0.9375rem",
    letterSpacing: "-0.01em",
    boxShadow: "0 8px 22px -6px color-mix(in srgb, var(--login-primary) 55%, rgba(10, 13, 20, 0.35))",
    transition: "transform 150ms ease, filter 150ms ease, box-shadow 150ms ease",
  },
  "& .MuiButton-containedPrimary:not(.Mui-disabled):hover, & .MuiButton-contained.MuiButton-colorPrimary:not(.Mui-disabled):hover": {
    backgroundColor: "var(--login-primary)",
    filter: "brightness(0.95)",
    transform: "translateY(-1px)",
    boxShadow: "0 12px 26px -6px color-mix(in srgb, var(--login-primary) 65%, rgba(10, 13, 20, 0.42))",
  },
  "& .MuiButton-containedPrimary:not(.Mui-disabled):active, & .MuiButton-contained.MuiButton-colorPrimary:not(.Mui-disabled):active": {
    transform: "translateY(0)",
    filter: "brightness(0.9)",
  },
  "& .MuiButton-outlinedPrimary:not(.Mui-disabled), & .MuiButton-outlined.MuiButton-colorPrimary:not(.Mui-disabled)": {
    borderColor: "var(--login-primary)",
    color: "var(--login-primary)",
    minHeight: 44,
    borderRadius: "10px",
  },
  "& .MuiButton-textPrimary:not(.Mui-disabled), & .MuiButton-text.MuiButton-colorPrimary:not(.Mui-disabled), & a:not(.MuiButton-root)": {
    color: "var(--login-primary)",
  },
  "& .MuiOutlinedInput-root": {
    borderRadius: "10px",
    backgroundColor: "#FFFFFF",
    boxShadow: "0 1px 2px rgba(15, 23, 42, 0.035)",
    transition: "border-color 150ms ease, box-shadow 150ms ease",
    "&:hover .MuiOutlinedInput-notchedOutline": {
      borderColor: "#94A3B8",
    },
    "&.Mui-focused": {
      backgroundColor: "#FFFFFF",
      boxShadow: "0 0 0 3px color-mix(in srgb, var(--login-primary) 16%, transparent)",
    },
    "&.Mui-focused .MuiOutlinedInput-notchedOutline": {
      borderColor: "var(--login-primary)",
      borderWidth: "1.5px",
    },
  },
  "& .MuiInputLabel-root.Mui-focused": {
    color: "var(--login-primary)",
  },
} as const;

/** Architectural concentric security ring motif echoing the product BrandMark. */
function BackdropRings({ variant }: { variant: "centered" | "split" }) {
  const isSplit = variant === "split";
  return (
    <Box
      component="svg"
      aria-hidden="true"
      viewBox="0 0 640 640"
      fill="none"
      sx={{
        position: "absolute",
        pointerEvents: "none",
        userSelect: "none",
        ...(isSplit
          ? {
              width: 560,
              height: 560,
              right: -210,
              bottom: -170,
              opacity: 0.72,
            }
          : {
              width: 820,
              height: 820,
              left: "50%",
              top: "50%",
              transform: "translate(-50%, -50%)",
              opacity: 0.78,
            }),
      }}
    >
      <circle cx="320" cy="320" r="145" stroke="rgba(148, 163, 184, 0.16)" strokeWidth="1" />
      <circle cx="320" cy="320" r="218" stroke="rgba(148, 163, 184, 0.15)" strokeWidth="1" strokeDasharray="4 10" />
      <circle cx="320" cy="320" r="286" stroke="rgba(148, 163, 184, 0.12)" strokeWidth="1" />
      <path
        d="M320 34a286 286 0 0 1 247.7 143"
        stroke="var(--login-primary)"
        strokeWidth="2.25"
        strokeLinecap="round"
        opacity="0.72"
      />
      <path
        d="M102 440a218 218 0 0 0 218 98"
        stroke={identityColors.secondary}
        strokeWidth="1.75"
        strokeLinecap="round"
        opacity="0.52"
      />
      <circle cx="567.7" cy="177" r="4.5" fill={identityColors.secondary} opacity="0.82" />
      <circle cx="132" cy="210" r="3.5" fill="var(--login-primary)" opacity="0.88" />
    </Box>
  );
}

/** Quiet lock icon + cryptographic protocol trust caption below the sign-in card. */
function SecurityTrustFooter({ light }: { light: boolean }) {
  const color = light ? identityColors.muted : identityColors.onDarkMuted;
  return (
    <Box
      component="footer"
      className="kc-login-footer"
      sx={{
        mt: 2,
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        justifyContent: "center",
        gap: 1,
        fontFamily: MONO_FONT,
        fontSize: "0.7rem",
        fontWeight: 500,
        letterSpacing: "0.06em",
        color,
      }}
    >
      <Box
        component="svg"
        aria-hidden="true"
        viewBox="0 0 16 16"
        fill="none"
        sx={{ width: 13, height: 13, flexShrink: 0 }}
      >
        <rect x="3" y="7" width="10" height="7" rx="1.75" stroke="currentColor" strokeWidth="1.4" />
        <path
          d="M5.25 7V5a2.75 2.75 0 0 1 5.5 0v2"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinecap="round"
        />
      </Box>
      <Box component="span">OIDC · PKCE S256 · WebAuthn</Box>
    </Box>
  );
}

/** Monospace eyebrow pill with subtle brand-tinted status indicator dot. */
function EyebrowPill({ light, children }: { light: boolean; children: ReactNode }) {
  return (
    <Box
      component="p"
      className="kc-login-eyebrow"
      sx={{
        m: 0,
        display: "inline-flex",
        alignItems: "center",
        gap: 1,
        px: 1.5,
        py: 0.6,
        borderRadius: "9999px",
        border: light
          ? "1px solid rgba(15, 23, 42, 0.14)"
          : "1px solid rgba(233, 237, 243, 0.16)",
        backgroundColor: light
          ? "rgba(255, 255, 255, 0.72)"
          : "rgba(255, 255, 255, 0.055)",
        fontFamily: MONO_FONT,
        fontSize: "0.6875rem",
        fontWeight: 600,
        lineHeight: 1.2,
        textTransform: "uppercase",
        letterSpacing: "0.14em",
        color: light ? identityColors.ink : identityColors.onDark,
      }}
    >
      <Box
        component="span"
        aria-hidden="true"
        className="ts-pulse-dot"
        sx={{
          width: 6,
          height: 6,
          borderRadius: "50%",
          flexShrink: 0,
          backgroundColor: light ? "var(--login-primary)" : identityColors.secondary,
          boxShadow: light
            ? "0 0 0 2px color-mix(in srgb, var(--login-primary) 22%, transparent)"
            : "0 0 10px rgba(90, 185, 252, 0.8)",
        }}
      />
      <span>{children}</span>
    </Box>
  );
}

/**
 * Login Theme v2 layout: defaults to Keycloak 26 PatternFly 5 (`keycloak.v2`) centered card look,
 * with optional two-column `split` layout. Exposes stable `.pf-v5-c-login`, `.kc-login-card`,
 * `.login-main` and `data-kc-page` hooks so installed themes can style every login page type.
 */
export function AuthShell({
  eyebrow,
  title,
  description,
  tagline,
  brandName = "Identity",
  primaryColor = identityColors.primary,
  brandLogo = null,
  faviconUrl = null,
  backgroundColor = null,
  customCss = null,
  pageType = "login",
  layout = "keycloak.v2",
  children,
}: AuthShellProps) {
  const cssVars = {
    "--login-primary": primaryColor,
    "--login-primary-text": contrastTextColor(primaryColor),
  } as CSSProperties;

  if (layout === "split") {
    return (
      <Box
        component="main"
        className="kc-login"
        data-kc-theme="keycloak.v2"
        data-kc-layout="split"
        data-kc-page={pageType}
        style={cssVars}
        sx={{
          display: "grid",
          minHeight: "calc(100svh - 48px)",
          gridTemplateRows: "auto 1fr",
          overflowX: "clip",
          backgroundColor: backgroundColor || identityColors.background,
          "@media (min-width:900px)": {
            gridTemplateColumns: "minmax(0, 44%) minmax(0, 56%)",
            gridTemplateRows: "repeat(1, minmax(0, 1fr))",
          },
          ...themedControlStyles,
        }}
      >
        {faviconUrl ? <link rel="icon" href={faviconUrl} /> : null}
        {customCss ? <style dangerouslySetInnerHTML={{ __html: customCss }} /> : null}
        <Box
          component="aside"
          className="brand-panel kc-login-aside"
          sx={{
            position: "relative",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            overflow: "hidden",
            backgroundColor: identityColors.forest,
            backgroundImage:
              "radial-gradient(ellipse 85% 60% at 15% 15%, color-mix(in srgb, var(--login-primary) 34%, transparent), transparent 62%), radial-gradient(ellipse 70% 55% at 90% 90%, rgba(90, 185, 252, 0.2), transparent 64%), linear-gradient(155deg, #070A10 0%, #0D1422 52%, #0A101B 100%)",
            borderBottom: `1px solid ${identityColors.borderOnDark}`,
            px: 3,
            py: 2.5,
            color: identityColors.paper,
            "@media (min-width:900px)": {
              minHeight: "calc(100svh - 48px)",
              p: 5,
              borderBottom: "none",
              borderRight: `1px solid ${identityColors.borderOnDark}`,
            },
            "@media (min-width:1536px)": { p: 7 },
          }}
        >
          {/* Architectural grid texture */}
          <Box
            aria-hidden="true"
            sx={{
              position: "absolute",
              inset: 0,
              pointerEvents: "none",
              backgroundImage:
                "linear-gradient(rgba(148, 163, 184, 0.08) 1px, transparent 1px), linear-gradient(90deg, rgba(148, 163, 184, 0.08) 1px, transparent 1px)",
              backgroundSize: "48px 48px",
              maskImage: "radial-gradient(ellipse 90% 80% at 35% 45%, #000 35%, transparent 100%)",
              WebkitMaskImage: "radial-gradient(ellipse 90% 80% at 35% 45%, #000 35%, transparent 100%)",
            }}
          />
          <BackdropRings variant="split" />

          <Box sx={{ position: "relative", zIndex: 1 }}>
            {brandLogo ? (
              <Box
                component="img"
                className="kc-login-logo"
                src={brandLogo}
                alt={brandName}
                sx={{
                  display: "block",
                  maxHeight: 32,
                  maxWidth: 160,
                  objectFit: "contain",
                  objectPosition: "left",
                }}
              />
            ) : (
              <BrandMark inverse label={brandName} />
            )}
          </Box>

          <Box
            className="ts-enter"
            sx={{
              position: "relative",
              zIndex: 1,
              display: "none",
              pb: "4vh",
              pt: 8,
              "@media (min-width:900px)": { display: "block" },
            }}
          >
            <EyebrowPill light={false}>{eyebrow}</EyebrowPill>
            {tagline ? (
              <Box
                component="p"
                sx={{
                  m: 0,
                  mt: 2.5,
                  fontSize: "clamp(2.25rem, 4.1vw, 4.1rem)",
                  fontWeight: 700,
                  lineHeight: "1.04",
                  letterSpacing: "-0.048em",
                  color: identityColors.paper,
                }}
              >
                {tagline}
              </Box>
            ) : null}
            <Box
              sx={{
                mt: 4,
                display: "flex",
                flexWrap: "wrap",
                gap: 1,
              }}
            >
              {PROTOCOL_BADGES.map((badge) => (
                <Box
                  component="span"
                  key={badge}
                  sx={{
                    px: 1.25,
                    py: 0.6,
                    borderRadius: "6px",
                    border: "1px solid rgba(233, 237, 243, 0.14)",
                    backgroundColor: "rgba(255, 255, 255, 0.045)",
                    fontFamily: MONO_FONT,
                    fontSize: "0.7rem",
                    fontWeight: 500,
                    letterSpacing: "0.04em",
                    color: identityColors.onDarkMuted,
                  }}
                >
                  {badge}
                </Box>
              ))}
            </Box>
          </Box>
        </Box>
        <Box
          component="section"
          className="login-main"
          sx={{
            position: "relative",
            display: "flex",
            flexDirection: "column",
            minWidth: 0,
            alignItems: "center",
            justifyContent: "center",
            px: { xs: 2, sm: 3, md: 5 },
            py: { xs: 4, md: 7 },
            backgroundImage: backgroundColor
              ? "none"
              : "radial-gradient(rgba(15, 23, 42, 0.065) 1px, transparent 1px)",
            backgroundSize: "24px 24px",
          }}
        >
          <Box
            className="kc-login-card ts-enter"
            sx={{
              width: "100%",
              maxWidth: "28rem",
              backgroundColor: identityColors.paper,
              borderRadius: "14px",
              borderTop: "4px solid var(--login-primary)",
              borderLeft: `1px solid ${identityColors.border}`,
              borderRight: `1px solid ${identityColors.border}`,
              borderBottom: `1px solid ${identityColors.border}`,
              boxShadow: "0 18px 46px -14px rgba(15, 23, 42, 0.12), 0 2px 6px rgba(15, 23, 42, 0.04)",
              p: { xs: 3, sm: 4.5 },
              minWidth: 0,
            }}
          >
            <Box
              sx={{
                pb: 2.5,
                borderBottom: "1px solid #EEF2F6",
              }}
            >
              <Box
                component="h1"
                className="kc-login-title"
                sx={{
                  m: 0,
                  fontSize: "clamp(1.75rem, 3.8vw, 2.25rem)",
                  fontWeight: 700,
                  lineHeight: 1.12,
                  letterSpacing: "-0.035em",
                  color: identityColors.ink,
                }}
              >
                {title}
              </Box>
              {description ? (
                <Box
                  component="p"
                  className="kc-login-subtitle"
                  sx={{
                    m: 0,
                    mt: 1.25,
                    fontSize: "0.9375rem",
                    lineHeight: "1.52rem",
                    color: identityColors.muted,
                  }}
                >
                  {description}
                </Box>
              ) : null}
            </Box>
            <Box className="kc-login-body" sx={{ mt: 3 }}>
              {children}
            </Box>
          </Box>
          <SecurityTrustFooter light />
        </Box>
      </Box>
    );
  }

  const canvasColor = backgroundColor || identityColors.forest;
  const lightCanvas = backgroundColor ? contrastTextColor(backgroundColor) === identityColors.ink : false;

  return (
    <Box
      component="main"
      className="pf-v5-c-login kc-login"
      data-kc-theme="keycloak.v2"
      data-kc-layout="keycloak.v2"
      data-kc-page={pageType}
      style={cssVars}
      sx={{
        position: "relative",
        minHeight: "calc(100svh - 48px)",
        display: "flex",
        flexDirection: "column",
        justifyContent: "center",
        overflow: "hidden",
        backgroundColor: canvasColor,
        backgroundImage: backgroundColor
          ? "none"
          : "radial-gradient(ellipse 80% 56% at 50% -4%, color-mix(in srgb, var(--login-primary) 42%, transparent) 0%, transparent 62%), radial-gradient(circle at 12% 84%, rgba(26, 75, 224, 0.24), transparent 46%), radial-gradient(circle at 88% 20%, rgba(90, 185, 252, 0.2), transparent 44%), linear-gradient(180deg, #070A10 0%, #0B111D 52%, #090E17 100%)",
        px: { xs: 2, sm: 3 },
        py: { xs: 3, sm: 3.5 },
        ...themedControlStyles,
      }}
    >
      {faviconUrl ? <link rel="icon" href={faviconUrl} /> : null}
      {customCss ? <style dangerouslySetInnerHTML={{ __html: customCss }} /> : null}

      {!backgroundColor ? (
        <>
          <Box
            aria-hidden="true"
            sx={{
              position: "absolute",
              inset: 0,
              pointerEvents: "none",
              backgroundImage:
                "linear-gradient(rgba(148, 163, 184, 0.085) 1px, transparent 1px), linear-gradient(90deg, rgba(148, 163, 184, 0.085) 1px, transparent 1px)",
              backgroundSize: "48px 48px",
              maskImage: "radial-gradient(ellipse 72% 68% at 50% 44%, #000 18%, transparent 100%)",
              WebkitMaskImage: "radial-gradient(ellipse 72% 68% at 50% 44%, #000 18%, transparent 100%)",
            }}
          />
          <BackdropRings variant="centered" />
        </>
      ) : null}

      <Box
        className="pf-v5-c-login__container kc-login-container ts-enter"
        sx={{
          position: "relative",
          zIndex: 1,
          width: "100%",
          maxWidth: "32.5rem",
          mx: "auto",
          minWidth: 0,
        }}
      >
        <Box
          component="header"
          className="pf-v5-c-login__header kc-login-header"
          sx={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 1.5,
            mb: 1.75,
            px: 0.25,
            color: lightCanvas ? identityColors.ink : identityColors.paper,
          }}
        >
          {brandLogo ? (
            <Box
              component="img"
              className="kc-login-logo"
              src={brandLogo}
              alt={brandName}
              sx={{
                maxHeight: 34,
                maxWidth: 168,
                objectFit: "contain",
                objectPosition: "left",
              }}
            />
          ) : (
            <BrandMark inverse={!lightCanvas} label={brandName} />
          )}
          <EyebrowPill light={lightCanvas}>{eyebrow}</EyebrowPill>
        </Box>
        <Box
          component="section"
          className="pf-v5-c-login__main login-main kc-login-card"
          sx={{
            backgroundColor: identityColors.paper,
            borderRadius: "12px",
            borderTop: "4px solid var(--login-primary)",
            borderLeft: lightCanvas ? `1px solid ${identityColors.border}` : "1px solid rgba(255, 255, 255, 0.22)",
            borderRight: lightCanvas ? `1px solid ${identityColors.border}` : "1px solid rgba(255, 255, 255, 0.22)",
            borderBottom: lightCanvas ? `1px solid ${identityColors.border}` : "1px solid rgba(255, 255, 255, 0.22)",
            boxShadow: lightCanvas
              ? "0 14px 36px -12px rgba(15, 23, 42, 0.12), 0 2px 6px rgba(15, 23, 42, 0.04)"
              : "0 30px 76px -12px rgba(0, 0, 0, 0.62), 0 0 0 1px rgba(255, 255, 255, 0.08), 0 0 80px -20px color-mix(in srgb, var(--login-primary) 38%, transparent)",
            p: { xs: 3, sm: 3.75 },
            minWidth: 0,
          }}
        >
          <Box
            className="pf-v5-c-login__main-header kc-login-main-header"
            sx={{
              pb: 2,
              borderBottom: "1px solid #EEF2F6",
            }}
          >
            <Box
              component="h1"
              className="pf-v5-c-title kc-login-title"
              sx={{
                m: 0,
                fontSize: "clamp(1.625rem, 3.8vw, 2rem)",
                fontWeight: 700,
                lineHeight: 1.15,
                letterSpacing: "-0.032em",
                color: identityColors.ink,
              }}
            >
              {title}
            </Box>
            {description ? (
              <Box
                component="p"
                className="kc-login-subtitle"
                sx={{
                  mt: 0.75,
                  mb: 0,
                  fontSize: "0.9375rem",
                  lineHeight: "1.45rem",
                  color: identityColors.muted,
                }}
              >
                {description}
              </Box>
            ) : null}
          </Box>
          <Box className="pf-v5-c-login__main-body kc-login-body" sx={{ mt: 2.25 }}>
            {children}
          </Box>
        </Box>
        <SecurityTrustFooter light={lightCanvas} />
      </Box>
    </Box>
  );
}
