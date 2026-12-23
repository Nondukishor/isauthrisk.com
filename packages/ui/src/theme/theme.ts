import { createTheme, alpha } from "@mui/material/styles";

import { identityColors as colors } from "../tokens";

const ink = colors.ink;
const accent = colors.primary;
const sky = colors.secondary;

export const identityTheme = createTheme({
  cssVariables: true,
  palette: {
    mode: "light",
    primary: {
      main: accent,
      dark: colors.primaryDark,
      light: colors.primaryLight,
      contrastText: colors.paper,
    },
    secondary: {
      main: sky,
      dark: colors.secondaryDark,
      light: colors.primaryLight,
      contrastText: colors.ink,
    },
    info: { main: colors.primary, light: colors.primaryLight, dark: colors.primaryDark },
    success: { main: colors.success, light: colors.successLight, dark: colors.success },
    warning: { main: colors.warning, light: colors.warningLight, dark: colors.warning },
    error: { main: colors.error, light: colors.errorLight, dark: colors.error },
    background: { default: colors.background, paper: colors.paper },
    text: { primary: ink, secondary: colors.muted, disabled: colors.disabled },
    divider: colors.border,
    action: {
      hover: alpha(accent, 0.05),
      selected: alpha(accent, 0.09),
      focus: alpha(accent, 0.14),
    },
  },
  typography: {
    fontFamily:
      'var(--font-sans), "Plus Jakarta Sans", Inter, "Noto Sans Bengali", "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
    h1: {
      fontSize: "clamp(2.5rem, 5vw, 4.5rem)",
      fontWeight: 600,
      letterSpacing: "-0.045em",
      lineHeight: 1.03,
    },
    h2: {
      fontSize: "clamp(1.65rem, 3vw, 2.35rem)",
      fontWeight: 600,
      letterSpacing: "-0.035em",
      lineHeight: 1.12,
    },
    h3: { fontSize: "1.25rem", fontWeight: 600, letterSpacing: "-0.025em", lineHeight: 1.25 },
    h4: { fontSize: "1.0625rem", fontWeight: 600, letterSpacing: "-0.015em", lineHeight: 1.3 },
    subtitle1: { fontSize: "1rem", fontWeight: 600, letterSpacing: "-0.01em" },
    body1: { lineHeight: 1.62 },
    body2: { lineHeight: 1.58 },
    button: { fontWeight: 550, letterSpacing: "-0.01em" },
    overline: {
      fontFamily: 'var(--font-mono), "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: "0.72rem",
      fontWeight: 600,
      letterSpacing: "0.1em",
      lineHeight: 1.5,
    },
  },
  shape: { borderRadius: 8 },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        "html, body": { minHeight: "100%" },
        "a:not(.MuiButtonBase-root):not(.MuiChip-root)": {
          color: colors.primary,
          textUnderlineOffset: "3px",
        },
        "a:not(.MuiButtonBase-root):not(.MuiChip-root):visited": {
          color: colors.primary,
        },
        body: {
          backgroundColor: colors.background,
          color: ink,
          fontSize: 16,
          WebkitFontSmoothing: "antialiased",
          MozOsxFontSmoothing: "grayscale",
        },
        "code, pre, kbd, samp": {
          fontFamily: 'var(--font-mono), "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
        },
        "a:focus-visible, input:focus-visible:not(.MuiOutlinedInput-input), select:focus-visible, textarea:focus-visible":
          {
            outline: `2px solid ${accent}`,
            outlineOffset: 3,
          },
        "::selection": { background: colors.primaryLight, color: ink },
        "@media (prefers-reduced-motion: reduce)": {
          "*, *::before, *::after": {
            scrollBehavior: "auto !important",
            animationDuration: "0.01ms !important",
            transitionDuration: "0.01ms !important",
          },
        },
      },
    },
    MuiPaper: {
      styleOverrides: {
        rounded: { borderRadius: 10 },
        outlined: { borderColor: colors.border },
      },
    },
    MuiCard: {
      styleOverrides: {
        root: {
          borderRadius: 10,
          border: `1px solid ${colors.border}`,
          boxShadow: colors.shadowCard,
          transition: "transform 160ms ease, border-color 160ms ease, box-shadow 160ms ease",
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: {
          textTransform: "none",
          borderRadius: 8,
          fontWeight: 550,
          minHeight: 40,
          transition: "transform 140ms ease, background-color 140ms ease, border-color 140ms ease, box-shadow 140ms ease",
          "&:active:not(.Mui-disabled)": {
            transform: "translateY(1px)",
          },
        },
        contained: {
          boxShadow: "none",
          "&:hover": {
            boxShadow: "0 4px 12px rgba(26,75,224,0.22)",
          },
        },
        outlined: {
          borderColor: colors.border,
          "&:hover": {
            borderColor: colors.primary,
            backgroundColor: alpha(accent, 0.04),
          },
        },
      },
    },
    MuiTextField: { defaultProps: { size: "medium" } },
    MuiOutlinedInput: {
      styleOverrides: {
        root: {
          borderRadius: 8,
          backgroundColor: colors.paper,
          "& .MuiOutlinedInput-notchedOutline": { borderColor: colors.border },
          "&:hover .MuiOutlinedInput-notchedOutline": { borderColor: "#CBD5E1" },
        },
      },
    },
    MuiAppBar: {
      styleOverrides: {
        root: {
          backgroundImage: "none",
          boxShadow: "none",
        },
      },
    },
    MuiChip: {
      styleOverrides: {
        root: {
          fontWeight: 600,
          borderRadius: 6,
          fontSize: "0.78rem",
        },
      },
    },
    MuiTableCell: {
      styleOverrides: {
        head: {
          fontWeight: 600,
          fontSize: "0.75rem",
          textTransform: "uppercase",
          letterSpacing: "0.06em",
          color: colors.muted,
          backgroundColor: colors.surface,
          borderBottomColor: colors.border,
        },
        body: {
          borderBottomColor: colors.border,
          fontVariantNumeric: "tabular-nums",
        },
      },
    },
    MuiTabs: {
      styleOverrides: {
        indicator: { height: 2, borderRadius: 2 },
      },
    },
    MuiTab: {
      styleOverrides: {
        root: {
          textTransform: "none",
          fontWeight: 550,
          minHeight: 44,
        },
      },
    },
    MuiAlert: {
      styleOverrides: {
        root: { borderRadius: 8, alignItems: "flex-start", border: "1px solid transparent" },
      },
    },
  },
});

export const identityBrand = { ink, green: accent, mint: sky } as const;
