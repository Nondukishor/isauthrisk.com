import { getText } from "@identity/i18n/server";
import { withOverrides } from "@identity/i18n/text";
import { identityColors } from "@identity/ui/tokens";
import { Box, TextField } from "@mui/material";
import type { Metadata } from "next";
import { AuthShell } from "@/app/components/auth-shell";
import { BrowserForm } from "@/app/components/browser-form";
import { resolveBrowserTheme } from "@/lib/browser-theme";
import { getLoginConfig, type LoginConfig } from "@/lib/identity-api";

export const metadata: Metadata = { title: "Create an account" };

type Props = {
  searchParams: Promise<{ return_to?: string | string[]; realm_id?: string | string[] }>;
};

export default async function SignupPage({ searchParams }: Props) {
  const baseText = await getText();
  const query = await searchParams;
  const returnTo = typeof query.return_to === "string" ? query.return_to : "";
  let config: LoginConfig | null = null;
  let enabled = false;
  let message = "Sign-up is unavailable for this organization.";

  if (returnTo) {
    try {
      config = await getLoginConfig(returnTo);
      enabled = config.signup_enabled;
    } catch (error) {
      message = error instanceof Error ? error.message : "Identity service is unavailable.";
    }
  }

  const fallbackTheme = config ? null : await resolveBrowserTheme(query);
  const branding = config?.branding ?? fallbackTheme?.branding ?? null;
  const messages = config?.messages ?? fallbackTheme?.messages;
  const layout = config?.theme_layout ?? fallbackTheme?.theme_layout ?? "keycloak.v2";
  const tx = withOverrides(baseText, messages);

  return (
    <AuthShell
      eyebrow="ACCOUNT ACCESS"
      title="Create an account"
      description="Choose a username and a strong password to get started."
      pageType="register"
      layout={layout}
      branding={branding}
      textOverrides={messages}
    >
      {enabled ? (
        <>
          <BrowserForm
            action="/browser/signup"
            sx={{ "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2.5 } }}
            submitLabel={tx("Create account")}
            messages={messages}
          >
            <input type="hidden" name="return_to" value={returnTo} />
            <TextField
              id="signup-name"
              label={tx("Username")}
              autoComplete="username"
              fullWidth
              slotProps={{ htmlInput: { maxLength: 200, autoCapitalize: "none", spellCheck: false } }}
              name="username"
              required
            />
            <div>
              <TextField
                id="signup-password"
                label={tx("Password")}
                autoComplete="new-password"
                fullWidth
                slotProps={{ htmlInput: { maxLength: 1024, minLength: 12 } }}
                name="password"
                required
                type="password"
              />
              <Box component="p" sx={{ mt: 1, fontSize: "0.875rem", color: identityColors.muted }}>
                {tx("Use at least 12 characters.")}
              </Box>
            </div>
            <TextField
              id="signup-confirm"
              label={tx("Confirm password")}
              autoComplete="new-password"
              fullWidth
              slotProps={{ htmlInput: { maxLength: 1024, minLength: 12 } }}
              name="password_confirm"
              required
              type="password"
            />
          </BrowserForm>
          <Box
            component="p"
            sx={{
              mt: 3,
              borderTopWidth: "1px",
              borderStyle: "solid",
              borderColor: identityColors.border,
              pt: 2.5,
              textAlign: "center",
              fontSize: "0.875rem",
              color: identityColors.muted,
            }}
          >
            {tx("Already registered?")}{tx(" ")}
            <Box
              component="a"
              sx={{
                fontWeight: 600,
                color: "var(--login-primary)",
                textUnderlineOffset: "4px",
                "&:hover": { textDecoration: "underline" },
              }}
              href={`/login?${new URLSearchParams({ return_to: returnTo })}`}
            >
              {tx("Sign in")}
            </Box>
          </Box>
        </>
      ) : (
        <Box component="div" sx={{ "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2 } }}>
          <Box
            component="p"
            sx={{
              borderRadius: "12px",
              borderWidth: "1px",
              borderStyle: "solid",
              borderColor: identityColors.warning,
              backgroundColor: identityColors.warningLight,
              p: 2,
              fontSize: "0.875rem",
              lineHeight: "1.5rem",
              color: "#92400E",
            }}
            role="status"
          >
            {tx(message)}
          </Box>
          {returnTo ? (
            <Box
              component="a"
              sx={{
                display: "inline-flex",
                minHeight: 5.5,
                alignItems: "center",
                fontWeight: 600,
                color: "var(--login-primary)",
                textUnderlineOffset: "4px",
                "&:hover": { textDecoration: "underline" },
              }}
              href={`/login?${new URLSearchParams({ return_to: returnTo })}`}
            >
              {tx("Back to sign in")}
            </Box>
          ) : null}
        </Box>
      )}
    </AuthShell>
  );
}
