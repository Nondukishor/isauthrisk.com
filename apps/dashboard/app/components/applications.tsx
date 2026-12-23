"use client";

import { useText } from "@identity/i18n/text";
import { identityColors } from "@identity/ui/tokens";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Divider,
  FormControl,
  FormControlLabel,
  FormHelperText,
  FormLabel,
  IconButton,
  InputAdornment,
  ListItemIcon,
  ListItemText,
  Menu,
  MenuItem,
  Radio,
  RadioGroup,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
  Tooltip,
  Typography,
} from "@mui/material";
import AddRounded from "@mui/icons-material/AddRounded";
import ArrowBackRounded from "@mui/icons-material/ArrowBackRounded";
import ContentCopyRounded from "@mui/icons-material/ContentCopyRounded";
import DeleteOutlineRounded from "@mui/icons-material/DeleteOutlineRounded";
import DnsRounded from "@mui/icons-material/DnsRounded";
import LanguageRounded from "@mui/icons-material/LanguageRounded";
import MoreHorizRounded from "@mui/icons-material/MoreHorizRounded";
import PhoneIphoneRounded from "@mui/icons-material/PhoneIphoneRounded";
import SearchRounded from "@mui/icons-material/SearchRounded";
import SettingsRounded from "@mui/icons-material/SettingsRounded";
import WebRounded from "@mui/icons-material/WebRounded";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, type MouseEvent, type ReactNode, useId, useState } from "react";
import { api, type Application, type ApplicationType, type Summary } from "@/lib/buyer-api";

const PAGE_SIZE = 10;
const NAME_MAX = 100;

export const applicationTypes: {
  id: ApplicationType;
  label: string;
  description: string;
  example: string;
  icon: ReactNode;
}[] = [
  {
    id: "native",
    label: "Native",
    description: "Mobile, desktop, or CLI apps that run on the user's device.",
    example: "e.g. iOS, Android, Electron",
    icon: <PhoneIphoneRounded />,
  },
  {
    id: "spa",
    label: "Single Page App",
    description: "JavaScript front ends that run in the browser.",
    example: "e.g. React, Vue, Angular",
    icon: <WebRounded />,
  },
  {
    id: "regular_web",
    label: "Regular Web App",
    description: "Server-rendered web apps that can keep a client secret.",
    example: "e.g. Next.js server, Rails, Django, ASP.NET",
    icon: <LanguageRounded />,
  },
  {
    id: "machine_to_machine",
    label: "Machine-to-Machine",
    description: "Back-end services, daemons, or scripts with no user sign-in.",
    example: "e.g. cron jobs, internal APIs, CI pipelines",
    icon: <DnsRounded />,
  },
];
const typeInfo = (type: ApplicationType) => applicationTypes.find((item) => item.id === type)!;
const isConfidential = (type: ApplicationType) => type === "regular_web" || type === "machine_to_machine";

const THIRD_PARTY_RULES =
  "Third-party applications must use the authorization code flow with PKCE (S256), cannot use the implicit flow, always ask the user for consent, and receive 5-minute access tokens and 1-day refresh tokens.";

const readLines = (value: string) =>
  value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

const panel = {
  borderRadius: "16px",
  border: `1px solid ${identityColors.border}`,
  backgroundColor: identityColors.paper,
  p: 2.5,
  "@media (min-width:600px)": { p: 3 },
} as const;

function message(error: unknown, fallback: string) {
  return error instanceof Error && error.message ? error.message : fallback;
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const tx = useText();
  const [copied, setCopied] = useState<"" | "copied" | "failed">("");
  const copy = async (event: MouseEvent) => {
    event.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied("copied");
    } catch {
      setCopied("failed");
    }
    window.setTimeout(() => setCopied(""), 2000);
  };
  return (
    <>
      <Tooltip
        title={copied === "copied" ? tx("Copied") : copied === "failed" ? tx("Copy failed") : tx(label)}
      >
        <IconButton size="small" aria-label={tx(label)} onClick={(event) => void copy(event)}>
          <ContentCopyRounded fontSize="inherit" />
        </IconButton>
      </Tooltip>
      <Box component="span" role="status" aria-live="polite" sx={visuallyHidden}>
        {copied === "copied" ? tx("Copied to clipboard") : copied === "failed" ? tx("Copy failed") : ""}
      </Box>
    </>
  );
}

const visuallyHidden = {
  position: "absolute",
  width: 1,
  height: 1,
  overflow: "hidden",
  clip: "rect(0 0 0 0)",
  whiteSpace: "nowrap",
} as const;

function Mono({ children }: { children: ReactNode }) {
  return (
    <Box
      component="code"
      sx={{
        fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
        fontSize: "0.8125rem",
        wordBreak: "break-all",
      }}
    >
      {children}
    </Box>
  );
}

/** A credential shown once, with a copy action. */
function CredentialField({ label, value, secret }: { label: string; value: string; secret?: boolean }) {
  const tx = useText();
  const id = useId();
  return (
    <TextField
      id={id}
      label={tx(label)}
      value={value}
      fullWidth
      slotProps={{
        htmlInput: { readOnly: true, spellCheck: false, "data-secret": secret ? "true" : undefined },
        input: {
          sx: { fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace" },
          endAdornment: (
            <InputAdornment position="end">
              <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} />
            </InputAdornment>
          ),
        },
      }}
    />
  );
}

/** Dialog that displays freshly issued credentials exactly once. Closing discards them. */
function CredentialsDialog({
  title,
  clientId,
  secret,
  onDone,
}: {
  title: string;
  clientId: string;
  secret: string | null;
  onDone: () => void;
}) {
  const tx = useText();
  const titleId = useId();
  return (
    <Dialog open onClose={onDone} aria-labelledby={titleId} fullWidth maxWidth="sm">
      <DialogTitle id={titleId}>{tx(title)}</DialogTitle>
      <DialogContent sx={{ display: "grid", gap: 2, pt: "8px !important" }}>
        <CredentialField label="Client ID" value={clientId} />
        {secret ? (
          <>
            <Alert severity="warning" role="alert">
              <Typography sx={{ fontWeight: 700 }}>{tx("Copy the client secret now")}</Typography>
              {tx(
                "This is the only time the secret is shown. It is stored hashed and cannot be viewed again; if you lose it, rotate the secret.",
              )}
            </Alert>
            <CredentialField label="Client secret" value={secret} secret />
          </>
        ) : (
          <DialogContentText>
            {tx("This is a public client. It has no client secret and must use PKCE.")}
          </DialogContentText>
        )}
      </DialogContent>
      <DialogActions>
        <Button variant="contained" onClick={onDone}>
          {secret ? tx("I have stored the secret") : tx("Done")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

/** Confirmation for destructive actions; `confirmText` must be typed exactly when given. */
function ConfirmDialog({
  title,
  body,
  confirmLabel,
  confirmText,
  destructive,
  onConfirm,
  onClose,
}: {
  title: string;
  body: ReactNode;
  confirmLabel: string;
  confirmText?: string;
  destructive?: boolean;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}) {
  const tx = useText();
  const titleId = useId();
  const [typed, setTyped] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const ready = !confirmText || typed === confirmText;
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!ready || pending) return;
    setPending(true);
    setError("");
    try {
      await onConfirm();
    } catch (caught) {
      setError(message(caught, "The action failed."));
      setPending(false);
    }
  };
  return (
    <Dialog open onClose={pending ? undefined : onClose} aria-labelledby={titleId} fullWidth maxWidth="xs">
      <Box component="form" onSubmit={(event) => void submit(event)}>
        <DialogTitle id={titleId}>{tx(title)}</DialogTitle>
        <DialogContent sx={{ display: "grid", gap: 2 }}>
          <DialogContentText component="div">{body}</DialogContentText>
          {confirmText ? (
            <TextField
              autoFocus
              required
              fullWidth
              label={tx(`Type ${confirmText} to confirm`)}
              value={typed}
              onChange={(event) => setTyped(event.target.value)}
              slotProps={{ htmlInput: { autoComplete: "off", spellCheck: false } }}
            />
          ) : null}
          {error ? (
            <Alert severity="error" role="alert">
              {error}
            </Alert>
          ) : null}
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose} disabled={pending}>
            {tx("Cancel")}
          </Button>
          <Button
            type="submit"
            variant="contained"
            color={destructive ? "error" : "primary"}
            disabled={!ready || pending}
            startIcon={pending ? <CircularProgress size={16} color="inherit" /> : undefined}
          >
            {tx(confirmLabel)}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}

function TypeBadge({ type }: { type: ApplicationType }) {
  const tx = useText();
  return <Chip size="small" variant="outlined" label={tx(typeInfo(type).label)} />;
}

function formatDate(value: string, locale: string) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf())
    ? ""
    : new Intl.DateTimeFormat(locale, { dateStyle: "medium" }).format(date);
}

function deleteApplication(realm: string, app: Application) {
  return api(`/realms/${realm}/buyer-api/applications/${app.id}/lifecycle`, {
    method: "POST",
    body: JSON.stringify({
      action: "delete",
      expected_revision: app.revision,
      confirm_client_id: app.client_id,
    }),
  });
}

function DeleteDialog({
  realm,
  app,
  onClose,
  onDeleted,
}: {
  realm: string;
  app: Application;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const tx = useText();
  return (
    <ConfirmDialog
      title={`Delete ${app.name}?`}
      destructive
      confirmLabel="Delete application"
      confirmText={app.name}
      body={tx(
        "Users can no longer sign in to this application, its client secret stops working, and existing tokens are revoked. This cannot be undone.",
      )}
      onClose={onClose}
      onConfirm={async () => {
        await deleteApplication(realm, app);
        onDeleted();
      }}
    />
  );
}

type Quota = { used: number; limit: number | null; remaining: number | null };
function quotaOf(summary: Summary): Quota {
  const limit = summary.application_limit;
  return {
    used: summary.applications,
    limit,
    remaining: limit === null ? null : Math.max(0, limit - summary.applications),
  };
}

function PlanBanner({ summary, billingHref }: { summary: Summary; billingHref: string }) {
  const tx = useText();
  const [now] = useState(() => Date.now());
  const quota = quotaOf(summary);
  const trialEnds = summary.trial_ends_at ? Date.parse(summary.trial_ends_at) : NaN;
  const trialDays = Number.isNaN(trialEnds) ? null : Math.max(0, Math.ceil((trialEnds - now) / 86_400_000));
  return (
    <>
      {trialDays !== null ? (
        <Alert
          severity="info"
          action={
            <Button component={Link} href={billingHref} color="inherit" size="small">
              {tx("Upgrade")}
            </Button>
          }
        >
          {trialDays === 1 ? tx("Your trial ends in 1 day.") : tx(`Your trial ends in ${trialDays} days.`)}{" "}
          {tx("Upgrade to keep your plan's applications and limits.")}
        </Alert>
      ) : null}
      {quota.remaining === 0 ? (
        <Alert
          severity="warning"
          action={
            <Button component={Link} href={billingHref} color="inherit" size="small">
              {tx("Upgrade plan")}
            </Button>
          }
        >
          {tx(
            `You have reached the ${quota.limit} application limit of the ${summary.effective_plan} plan. Delete an application or upgrade to add more.`,
          )}
        </Alert>
      ) : null}
    </>
  );
}

function ApplicationsList({
  realm,
  applications,
  summary,
  applicationHref,
  billingHref,
  reload,
}: {
  realm: string;
  applications: Application[];
  summary: Summary;
  applicationHref: (id: string) => string;
  billingHref: string;
  reload: () => Promise<void>;
}) {
  const tx = useText();
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [visible, setVisible] = useState(PAGE_SIZE);
  const [creating, setCreating] = useState(false);
  const [menu, setMenu] = useState<{ anchor: HTMLElement; app: Application } | null>(null);
  const [deleting, setDeleting] = useState<Application | null>(null);
  const quota = quotaOf(summary);
  const atLimit = quota.remaining === 0;
  const term = query.trim().toLowerCase();
  const matches = term
    ? applications.filter(
        (app) => app.name.toLowerCase().includes(term) || app.client_id.toLowerCase().includes(term),
      )
    : applications;
  const shown = matches.slice(0, visible);
  const create = (
    <Button
      variant="contained"
      startIcon={<AddRounded />}
      onClick={() => setCreating(true)}
      disabled={atLimit}
      aria-describedby="application-quota"
    >
      {tx("Create Application")}
    </Button>
  );
  return (
    <Box sx={{ display: "grid", gap: 2.5 }}>
      <PlanBanner summary={summary} billingHref={billingHref} />
      <Box component="section" sx={panel} aria-labelledby="applications-heading">
        <Box
          sx={{
            display: "flex",
            flexWrap: "wrap",
            gap: 2,
            alignItems: "flex-start",
            justifyContent: "space-between",
          }}
        >
          <Box sx={{ minWidth: 0 }}>
            <Typography
              id="applications-heading"
              component="h2"
              sx={{ fontSize: "1.125rem", fontWeight: 600 }}
            >
              {tx("Applications")}
            </Typography>
            <Typography sx={{ mt: 0.5, fontSize: "0.875rem", color: identityColors.muted }}>
              {tx("Set up the applications that use this environment for authentication.")}
            </Typography>
            <Typography id="application-quota" sx={{ mt: 1, fontSize: "0.875rem", fontWeight: 600 }}>
              {quota.limit === null
                ? tx(`${quota.used} applications · unlimited on your plan`)
                : tx(
                    `${quota.used} of ${quota.limit} applications used · ${quota.remaining} remaining across all environments`,
                  )}
            </Typography>
          </Box>
          {create}
        </Box>
        {applications.length > 0 ? (
          <TextField
            type="search"
            label={tx("Search applications")}
            placeholder={tx("Search by name or client ID")}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setVisible(PAGE_SIZE);
            }}
            fullWidth
            size="small"
            sx={{ mt: 2.5 }}
            slotProps={{
              input: {
                startAdornment: (
                  <InputAdornment position="start">
                    <SearchRounded fontSize="small" />
                  </InputAdornment>
                ),
              },
            }}
          />
        ) : null}
        {applications.length === 0 ? (
          <Box
            sx={{
              mt: 3,
              py: 5,
              textAlign: "center",
              border: `1px dashed ${identityColors.border}`,
              borderRadius: 2,
            }}
          >
            <Typography component="h3" sx={{ fontWeight: 600 }}>
              {tx("No applications yet")}
            </Typography>
            <Typography sx={{ mt: 0.5, mb: 2, fontSize: "0.875rem", color: identityColors.muted }}>
              {tx("Create your first application to start signing users in.")}
            </Typography>
            {create}
          </Box>
        ) : matches.length === 0 ? (
          <Box role="status" sx={{ mt: 3, py: 4, textAlign: "center" }}>
            <Typography>{tx(`No applications match "${query.trim()}".`)}</Typography>
            <Button sx={{ mt: 1 }} onClick={() => setQuery("")}>
              {tx("Clear search")}
            </Button>
          </Box>
        ) : (
          <>
            <TableContainer sx={{ mt: 2, overflowX: "auto" }}>
              <Table size="small" aria-label={tx("Applications")}>
                <TableHead>
                  <TableRow>
                    <TableCell>{tx("Name")}</TableCell>
                    <TableCell>{tx("Type")}</TableCell>
                    <TableCell>{tx("Client ID")}</TableCell>
                    <TableCell sx={{ display: { xs: "none", md: "table-cell" } }}>{tx("Created")}</TableCell>
                    <TableCell align="right">
                      <Box component="span" sx={visuallyHidden}>
                        {tx("Actions")}
                      </Box>
                    </TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {shown.map((app) => (
                    <TableRow
                      key={app.id}
                      hover
                      onClick={() => router.push(applicationHref(app.id))}
                      sx={{ cursor: "pointer" }}
                    >
                      <TableCell>
                        <Box sx={{ display: "flex", alignItems: "center", gap: 1.25, minWidth: 0 }}>
                          <Box aria-hidden sx={{ display: "flex", color: identityColors.primary }}>
                            {typeInfo(app.application_type).icon}
                          </Box>
                          <Box sx={{ minWidth: 0 }}>
                            <Box
                              component={Link}
                              href={applicationHref(app.id)}
                              onClick={(event: MouseEvent) => event.stopPropagation()}
                              sx={{ fontWeight: 600, color: identityColors.ink, wordBreak: "break-word" }}
                            >
                              {app.name}
                            </Box>
                            <Box sx={{ display: "flex", gap: 0.75, mt: 0.25, flexWrap: "wrap" }}>
                              {app.third_party ? <Chip size="small" label={tx("Third party")} /> : null}
                              {app.enabled ? null : (
                                <Chip size="small" color="warning" label={tx("Disabled")} />
                              )}
                            </Box>
                          </Box>
                        </Box>
                      </TableCell>
                      <TableCell>
                        <TypeBadge type={app.application_type} />
                      </TableCell>
                      <TableCell>
                        <Box
                          sx={{ display: "flex", alignItems: "center", gap: 0.5, minWidth: 0, maxWidth: 260 }}
                        >
                          <Mono>{app.client_id}</Mono>
                          <CopyButton value={app.client_id} label={`Copy client ID for ${app.name}`} />
                        </Box>
                      </TableCell>
                      <TableCell sx={{ display: { xs: "none", md: "table-cell" }, whiteSpace: "nowrap" }}>
                        {formatDate(app.created_at, tx.locale)}
                      </TableCell>
                      <TableCell align="right">
                        <IconButton
                          aria-label={tx(`Actions for ${app.name}`)}
                          aria-haspopup="menu"
                          onClick={(event) => {
                            event.stopPropagation();
                            setMenu({ anchor: event.currentTarget, app });
                          }}
                        >
                          <MoreHorizRounded />
                        </IconButton>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
            <Box
              sx={{
                display: "flex",
                flexWrap: "wrap",
                gap: 1,
                alignItems: "center",
                justifyContent: "space-between",
                mt: 2,
              }}
            >
              <Typography role="status" sx={{ fontSize: "0.875rem", color: identityColors.muted }}>
                {tx(`Showing ${shown.length} of ${matches.length}`)}
              </Typography>
              {matches.length > shown.length ? (
                <Button variant="outlined" onClick={() => setVisible((count) => count + PAGE_SIZE)}>
                  {tx("Show more")}
                </Button>
              ) : null}
            </Box>
          </>
        )}
      </Box>
      <Menu anchorEl={menu?.anchor} open={Boolean(menu)} onClose={() => setMenu(null)}>
        <MenuItem
          component={Link}
          href={menu ? applicationHref(menu.app.id) : "#"}
          onClick={() => setMenu(null)}
        >
          <ListItemIcon>
            <SettingsRounded fontSize="small" />
          </ListItemIcon>
          <ListItemText>{tx("Settings")}</ListItemText>
        </MenuItem>
        <MenuItem
          onClick={() => {
            if (menu) void navigator.clipboard?.writeText(menu.app.client_id).catch(() => undefined);
            setMenu(null);
          }}
        >
          <ListItemIcon>
            <ContentCopyRounded fontSize="small" />
          </ListItemIcon>
          <ListItemText>{tx("Copy client ID")}</ListItemText>
        </MenuItem>
        <MenuItem
          onClick={() => {
            setDeleting(menu?.app ?? null);
            setMenu(null);
          }}
          sx={{ color: identityColors.error }}
        >
          <ListItemIcon sx={{ color: "inherit" }}>
            <DeleteOutlineRounded fontSize="small" />
          </ListItemIcon>
          <ListItemText>{tx("Delete")}</ListItemText>
        </MenuItem>
      </Menu>
      {deleting ? (
        <DeleteDialog
          realm={realm}
          app={deleting}
          onClose={() => setDeleting(null)}
          onDeleted={() => {
            setDeleting(null);
            void reload();
          }}
        />
      ) : null}
      {creating ? (
        <CreateApplicationDialog
          realm={realm}
          existingNames={applications.map((app) => app.name)}
          onCancel={() => setCreating(false)}
          onCreated={(app) => {
            setCreating(false);
            void reload().then(() => router.push(applicationHref(app.id)));
          }}
        />
      ) : null}
    </Box>
  );
}

type Prefill = {
  name: string | null;
  application_type: ApplicationType;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
};

export function CreateApplicationDialog({
  realm,
  existingNames,
  onCancel,
  onCreated,
}: {
  realm: string;
  existingNames: string[];
  onCancel: () => void;
  onCreated: (app: Application) => void;
}) {
  const tx = useText();
  const titleId = useId();
  const [mode, setMode] = useState<"manual" | "import">("manual");
  const [name, setName] = useState("My App");
  const [type, setType] = useState<ApplicationType | "">("");
  const [thirdParty, setThirdParty] = useState(false);
  const [callbacks, setCallbacks] = useState("");
  const [logouts, setLogouts] = useState("");
  const [metadataUrl, setMetadataUrl] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [imported, setImported] = useState("");
  const [created, setCreated] = useState<{ app: Application; secret: string | null } | null>(null);

  const trimmed = name.trim();
  const duplicate = existingNames.some((existing) => existing.toLowerCase() === trimmed.toLowerCase());
  const nameError = !trimmed
    ? "Enter a name."
    : trimmed.length > NAME_MAX
      ? `Use at most ${NAME_MAX} characters.`
      : duplicate
        ? "An application with this name already exists in this environment."
        : "";
  const interactive = type !== "machine_to_machine";

  if (created)
    return (
      <CredentialsDialog
        title={`${created.app.name} created`}
        clientId={created.app.client_id}
        secret={created.secret}
        onDone={() => {
          const app = created.app;
          setCreated(null);
          onCreated(app);
        }}
      />
    );

  const importMetadata = async () => {
    setPending(true);
    setError("");
    setImported("");
    try {
      const prefill = await api<Prefill>(`/realms/${realm}/buyer-api/application-metadata`, {
        method: "POST",
        body: JSON.stringify({ url: metadataUrl.trim() }),
      });
      if (prefill.name) setName(prefill.name);
      setType(prefill.application_type);
      setThirdParty(prefill.application_type !== "machine_to_machine");
      setCallbacks(prefill.redirect_uris.join("\n"));
      setLogouts(prefill.post_logout_redirect_uris.join("\n"));
      setMode("manual");
      setImported(
        "Fields were prefilled from the metadata document. The third-party policy is on because an external document describes this client; review everything before creating.",
      );
    } catch (caught) {
      setError(message(caught, "The metadata document could not be imported."));
    } finally {
      setPending(false);
    }
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (mode === "import") {
      await importMetadata();
      return;
    }
    if (pending || nameError || !type) {
      if (!type) setError("Choose an application type.");
      return;
    }
    setPending(true);
    setError("");
    try {
      const result = await api<Application & { client_secret?: string }>(
        `/realms/${realm}/buyer-api/applications`,
        {
          method: "POST",
          body: JSON.stringify({
            name: trimmed,
            application_type: type,
            third_party: interactive && thirdParty,
            redirect_uris: interactive ? readLines(callbacks) : [],
            post_logout_redirect_uris: interactive ? readLines(logouts) : [],
          }),
        },
      );
      const { client_secret: secret, ...app } = result;
      setCreated({ app, secret: secret ?? null });
    } catch (caught) {
      setError(message(caught, "The application could not be created."));
    } finally {
      setPending(false);
    }
  };

  return (
    <Dialog
      open
      onClose={pending ? undefined : onCancel}
      aria-labelledby={titleId}
      fullWidth
      maxWidth="md"
      scroll="paper"
    >
      <Box component="form" noValidate onSubmit={(event) => void submit(event)} sx={{ display: "contents" }}>
        <DialogTitle id={titleId}>{tx("Create application")}</DialogTitle>
        <DialogContent dividers sx={{ display: "grid", gap: 2.5 }}>
          <ToggleButtonGroup
            exclusive
            color="primary"
            value={mode}
            onChange={(_, value) => value && setMode(value)}
            aria-label={tx("How to create the application")}
            size="small"
          >
            <ToggleButton value="manual">{tx("Create manually")}</ToggleButton>
            <ToggleButton value="import">{tx("Import from URL")}</ToggleButton>
          </ToggleButtonGroup>
          {imported ? (
            <Alert severity="success" role="status">
              {tx(imported)}
            </Alert>
          ) : null}
          {mode === "import" ? (
            <TextField
              autoFocus
              required
              type="url"
              label={tx("Client metadata document URL")}
              placeholder="https://app.example.com/oauth-client-metadata.json"
              value={metadataUrl}
              onChange={(event) => setMetadataUrl(event.target.value)}
              helperText={tx(
                "A public HTTPS URL serving OAuth client metadata (RFC 7591). It is fetched and validated by the identity service; nothing is created until you review and submit the form.",
              )}
            />
          ) : (
            <>
              <TextField
                autoFocus
                required
                label={tx("Name")}
                value={name}
                onChange={(event) => setName(event.target.value)}
                error={Boolean(nameError)}
                helperText={nameError ? tx(nameError) : tx(`${trimmed.length}/${NAME_MAX} characters`)}
                slotProps={{ htmlInput: { maxLength: NAME_MAX } }}
              />
              <FormControl component="fieldset" required>
                <FormLabel component="legend" sx={{ mb: 1, fontWeight: 600, color: identityColors.ink }}>
                  {tx("Application type")}
                </FormLabel>
                <RadioGroup
                  value={type}
                  onChange={(event) => {
                    const next = event.target.value as ApplicationType;
                    setType(next);
                    if (next === "machine_to_machine") setThirdParty(false);
                  }}
                  sx={{
                    display: "grid",
                    gap: 1.5,
                    gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 180px), 1fr))",
                  }}
                >
                  {applicationTypes.map((item) => (
                    <Box
                      key={item.id}
                      component="label"
                      sx={{
                        display: "grid",
                        gap: 0.5,
                        p: 1.75,
                        borderRadius: 2,
                        cursor: "pointer",
                        border: `2px solid ${type === item.id ? identityColors.primary : identityColors.border}`,
                        bgcolor: type === item.id ? identityColors.primaryLight : identityColors.paper,
                        "&:focus-within": {
                          outline: `2px solid ${identityColors.primary}`,
                          outlineOffset: 2,
                        },
                      }}
                    >
                      <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                        <Box aria-hidden sx={{ display: "flex", color: identityColors.primary }}>
                          {item.icon}
                        </Box>
                        <Radio value={item.id} size="small" sx={{ p: 0.25 }} />
                      </Box>
                      <Typography sx={{ fontWeight: 700 }}>{tx(item.label)}</Typography>
                      <Typography sx={{ fontSize: "0.8125rem", color: identityColors.muted }}>
                        {tx(item.description)}
                      </Typography>
                      <Typography
                        sx={{ fontSize: "0.75rem", color: identityColors.muted, fontStyle: "italic" }}
                      >
                        {tx(item.example)}
                      </Typography>
                    </Box>
                  ))}
                </RadioGroup>
                {type ? (
                  <FormHelperText>
                    {isConfidential(type)
                      ? tx("A client secret is generated and shown once after creation.")
                      : tx("A public client: no client secret; sign-in uses PKCE.")}
                  </FormHelperText>
                ) : null}
              </FormControl>
              <Box>
                <FormControlLabel
                  control={
                    <Switch
                      checked={thirdParty}
                      disabled={!interactive}
                      onChange={(event) => setThirdParty(event.target.checked)}
                    />
                  }
                  label={tx("This application is owned by a third party")}
                />
                <FormHelperText sx={{ ml: 0 }}>
                  {interactive
                    ? tx(THIRD_PARTY_RULES)
                    : tx("Machine-to-machine applications cannot be third-party applications.")}
                </FormHelperText>
              </Box>
              {interactive ? (
                <Box
                  sx={{
                    display: "grid",
                    gap: 2,
                    "@media (min-width:900px)": { gridTemplateColumns: "1fr 1fr" },
                  }}
                >
                  <TextField
                    multiline
                    minRows={2}
                    label={tx("Callback URLs (optional), one per line")}
                    placeholder="https://app.example.com/callback"
                    value={callbacks}
                    onChange={(event) => setCallbacks(event.target.value)}
                    helperText={tx("Exact HTTPS URLs. You can add them later in Settings.")}
                  />
                  <TextField
                    multiline
                    minRows={2}
                    label={tx("Logout URLs (optional), one per line")}
                    placeholder="https://app.example.com"
                    value={logouts}
                    onChange={(event) => setLogouts(event.target.value)}
                  />
                </Box>
              ) : null}
            </>
          )}
          {error ? (
            <Alert severity="error" role="alert">
              {tx(error)}
            </Alert>
          ) : null}
        </DialogContent>
        <DialogActions>
          <Button onClick={onCancel} disabled={pending}>
            {tx("Cancel")}
          </Button>
          <Button
            type="submit"
            variant="contained"
            disabled={pending || (mode === "import" ? !metadataUrl.trim() : Boolean(nameError) || !type)}
            startIcon={pending ? <CircularProgress size={16} color="inherit" /> : undefined}
          >
            {mode === "import" ? tx("Fetch metadata") : tx("Create")}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}

function ApplicationSettings({
  realm,
  app,
  listHref,
  reload,
  controls,
}: {
  realm: string;
  app: Application;
  listHref: string;
  reload: () => Promise<void>;
  controls: ReactNode;
}) {
  const tx = useText();
  const router = useRouter();
  const [name, setName] = useState(app.name);
  const [thirdParty, setThirdParty] = useState(app.third_party);
  const [pending, setPending] = useState(false);
  const [notice, setNotice] = useState<{ severity: "success" | "error"; text: string } | null>(null);
  const [dialog, setDialog] = useState<"rotate" | "disable" | "delete" | null>(null);
  const [rotated, setRotated] = useState<string | null>(null);
  const path = `/realms/${realm}/buyer-api/applications/${app.id}`;
  const trimmed = name.trim();
  const nameError = !trimmed
    ? "Enter a name."
    : trimmed.length > NAME_MAX
      ? `Use at most ${NAME_MAX} characters.`
      : "";
  const interactive = app.application_type !== "machine_to_machine";
  const dirty = trimmed !== app.name || thirdParty !== app.third_party;

  const save = async (event: FormEvent) => {
    event.preventDefault();
    if (nameError || !dirty || pending) return;
    setPending(true);
    setNotice(null);
    try {
      await api(path, {
        method: "PATCH",
        body: JSON.stringify({ expected_revision: app.revision, name: trimmed, third_party: thirdParty }),
      });
      await reload();
    } catch (caught) {
      setNotice({ severity: "error", text: message(caught, "Settings could not be saved.") });
      setPending(false);
    }
  };

  return (
    <Box sx={{ display: "grid", gap: 2.5 }}>
      <Box sx={{ ...panel, display: "grid", gap: 2 }}>
        <Box>
          <Button component={Link} href={listHref} startIcon={<ArrowBackRounded />} size="small" sx={{ ml: -0.75 }}>
            {tx("Back to applications")}
          </Button>
        </Box>
        <Box
          sx={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 2,
          }}
        >
          <Box sx={{ display: "flex", alignItems: "center", gap: 1.75, minWidth: 0, flex: "1 1 18rem" }}>
            <Box
              aria-hidden
              sx={{
                width: 48,
                height: 48,
                flexShrink: 0,
                display: "grid",
                placeItems: "center",
                borderRadius: "12px",
                bgcolor: identityColors.primaryLight,
                color: identityColors.primary,
              }}
            >
              {typeInfo(app.application_type).icon}
            </Box>
            <Box sx={{ minWidth: 0 }}>
              <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1 }}>
                <Typography
                  component="h2"
                  sx={{ fontSize: "1.375rem", fontWeight: 700, lineHeight: 1.25, wordBreak: "break-word" }}
                >
                  {app.name}
                </Typography>
                <TypeBadge type={app.application_type} />
                <Chip
                  size="small"
                  color={app.enabled ? "success" : "warning"}
                  variant={app.enabled ? "filled" : "outlined"}
                  label={tx(app.enabled ? "Enabled" : "Disabled")}
                />
                {app.third_party ? <Chip size="small" label={tx("Third party")} /> : null}
              </Box>
              <Box
                sx={{
                  mt: 0.5,
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  gap: 0.5,
                  color: identityColors.muted,
                }}
              >
                <Typography sx={{ fontSize: "0.8125rem" }}>{tx("Client ID:")}</Typography>
                <Mono>{app.client_id}</Mono>
                <CopyButton value={app.client_id} label="Copy client ID" />
              </Box>
            </Box>
          </Box>
          <Box sx={{ display: "flex", flexWrap: "wrap", gap: 2.5, fontSize: "0.8125rem", color: identityColors.muted }}>
            <Box>
              <Typography sx={{ fontSize: "0.7rem", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", color: identityColors.muted }}>
                {tx("Environment")}
              </Typography>
              <Typography sx={{ fontWeight: 600, color: identityColors.ink, textTransform: "capitalize" }}>
                {tx(app.environment)}
              </Typography>
            </Box>
            <Box>
              <Typography sx={{ fontSize: "0.7rem", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", color: identityColors.muted }}>
                {tx("Created")}
              </Typography>
              <Typography sx={{ fontWeight: 600, color: identityColors.ink }}>
                {formatDate(app.created_at, tx.locale)}
              </Typography>
            </Box>
            <Box>
              <Typography sx={{ fontSize: "0.7rem", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", color: identityColors.muted }}>
                {tx("Updated")}
              </Typography>
              <Typography sx={{ fontWeight: 600, color: identityColors.ink }}>
                {formatDate(app.updated_at, tx.locale)}
              </Typography>
            </Box>
          </Box>
        </Box>
      </Box>

      {notice ? (
        <Alert severity={notice.severity} role={notice.severity === "error" ? "alert" : "status"}>
          {tx(notice.text)}
        </Alert>
      ) : null}
      {!app.enabled ? (
        <Alert severity="warning">
          {tx(
            "This application is disabled. Sign-in is blocked and its settings are read-only; it can still be deleted.",
          )}
        </Alert>
      ) : null}

      <Box
        sx={{
          display: "grid",
          gap: 2.5,
          alignItems: "start",
          gridTemplateColumns: { xs: "1fr", lg: "minmax(0, 1.55fr) minmax(0, 1fr)" },
        }}
      >
        <Box component="section" sx={panel} aria-labelledby="basic-information">
          <Typography id="basic-information" component="h3" sx={{ fontSize: "1rem", fontWeight: 600, mb: 2 }}>
            {tx("Basic information")}
          </Typography>
          <Box
            component="form"
            onSubmit={(event) => void save(event)}
            sx={{ display: "grid", gap: 2 }}
          >
            <Box
              sx={{
                display: "grid",
                gap: 2,
                gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" },
                alignItems: "start",
              }}
            >
              <TextField
                required
                fullWidth
                label={tx("Name")}
                value={name}
                disabled={!app.enabled}
                onChange={(event) => setName(event.target.value)}
                error={Boolean(nameError)}
                helperText={nameError ? tx(nameError) : tx(`${trimmed.length}/${NAME_MAX} characters`)}
                slotProps={{ htmlInput: { maxLength: NAME_MAX } }}
              />
              <TextField
                fullWidth
                label={tx("Application type")}
                value={tx(typeInfo(app.application_type).label)}
                helperText={tx(typeInfo(app.application_type).description)}
                slotProps={{ htmlInput: { readOnly: true } }}
              />
            </Box>
            <TextField
              fullWidth
              label={tx("Client ID")}
              value={app.client_id}
              slotProps={{
                htmlInput: { readOnly: true, spellCheck: false },
                input: {
                  sx: { fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace" },
                  endAdornment: (
                    <InputAdornment position="end">
                      <CopyButton value={app.client_id} label="Copy client ID" />
                    </InputAdornment>
                  ),
                },
              }}
            />
            <Box
              sx={{
                p: 1.75,
                borderRadius: "10px",
                border: `1px solid ${identityColors.border}`,
                bgcolor: identityColors.background,
              }}
            >
              <FormControlLabel
                sx={{ m: 0 }}
                control={
                  <Switch
                    checked={thirdParty}
                    disabled={!app.enabled || !interactive}
                    onChange={(event) => setThirdParty(event.target.checked)}
                  />
                }
                label={
                  <Typography sx={{ fontWeight: 500, fontSize: "0.9rem" }}>
                    {tx("This application is owned by a third party")}
                  </Typography>
                }
              />
              <FormHelperText sx={{ mt: 0.75, ml: 0 }}>
                {interactive
                  ? tx(THIRD_PARTY_RULES)
                  : tx("Machine-to-machine applications cannot be third-party applications.")}
                {interactive && !app.third_party && thirdParty
                  ? ` ${tx("Saving revokes this application's existing tokens.")}`
                  : ""}
              </FormHelperText>
            </Box>
            <Divider />
            <Box sx={{ display: "flex", justifyContent: "flex-end" }}>
              <Button
                type="submit"
                variant="contained"
                disabled={!app.enabled || !dirty || Boolean(nameError) || pending}
                startIcon={pending ? <CircularProgress size={16} color="inherit" /> : undefined}
              >
                {tx("Save changes")}
              </Button>
            </Box>
          </Box>
        </Box>

        <Box component="section" sx={{ ...panel, display: "grid", gap: 2 }} aria-labelledby="credentials-heading">
          <Typography id="credentials-heading" component="h3" sx={{ fontSize: "1rem", fontWeight: 600 }}>
            {app.confidential ? tx("Credentials & security") : tx("Client security")}
          </Typography>
          <Box
            sx={{
              display: "grid",
              gap: 1.5,
              gridTemplateColumns: "1fr 1fr",
            }}
          >
            <Box sx={{ p: 1.5, borderRadius: "10px", border: `1px solid ${identityColors.border}`, bgcolor: identityColors.background }}>
              <Typography sx={{ fontSize: "0.72rem", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.05em", color: identityColors.muted }}>
                {tx("Client mode")}
              </Typography>
              <Typography sx={{ mt: 0.25, fontWeight: 600 }}>
                {app.confidential ? tx("Confidential") : tx("Public (PKCE)")}
              </Typography>
            </Box>
            <Box sx={{ p: 1.5, borderRadius: "10px", border: `1px solid ${identityColors.border}`, bgcolor: identityColors.background }}>
              <Typography sx={{ fontSize: "0.72rem", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.05em", color: identityColors.muted }}>
                {tx("Status")}
              </Typography>
              <Typography sx={{ mt: 0.25, fontWeight: 600, color: app.enabled ? identityColors.success : identityColors.warning }}>
                {app.enabled ? tx("Active") : tx("Disabled")}
              </Typography>
            </Box>
          </Box>
          <Divider />
          {app.confidential ? (
            <Box sx={{ display: "grid", gap: 1.5 }}>
              <Typography sx={{ fontWeight: 600, fontSize: "0.9rem" }}>{tx("Client secret")}</Typography>
              <Typography sx={{ fontSize: "0.85rem", color: identityColors.muted }}>
                {tx(
                  "The secret is stored hashed and was shown only once. Rotating it issues a new secret immediately; the current one stops working.",
                )}
              </Typography>
              <Box>
                <Button variant="outlined" disabled={!app.enabled} onClick={() => setDialog("rotate")}>
                  {tx("Rotate secret")}
                </Button>
              </Box>
            </Box>
          ) : (
            <Typography sx={{ fontSize: "0.85rem", color: identityColors.muted }}>
              {tx("Public clients do not hold a client secret and must authenticate users with Authorization Code + PKCE (S256).")}
            </Typography>
          )}
        </Box>
      </Box>

      {app.enabled ? controls : null}

      <Box
        component="section"
        aria-labelledby="danger-zone"
        sx={{ ...panel, borderColor: "rgba(185, 28, 28, 0.35)", backgroundColor: identityColors.paper }}
      >
        <Typography id="danger-zone" component="h3" sx={{ fontSize: "1rem", fontWeight: 600, color: identityColors.error }}>
          {tx("Danger zone")}
        </Typography>
        <Box sx={{ mt: 2, display: "grid", gap: 2 }}>
          {app.enabled ? (
            <>
              <Box
                sx={{
                  display: "flex",
                  flexWrap: "wrap",
                  gap: 2,
                  alignItems: "center",
                  justifyContent: "space-between",
                }}
              >
                <Box sx={{ minWidth: 0, flex: "1 1 18rem" }}>
                  <Typography sx={{ fontWeight: 600, fontSize: "0.9375rem" }}>{tx("Disable application")}</Typography>
                  <Typography sx={{ fontSize: "0.85rem", color: identityColors.muted }}>
                    {tx(
                      "Blocks sign-in and revokes existing grants. The application can still be deleted afterwards.",
                    )}
                  </Typography>
                </Box>
                <Button variant="outlined" color="error" onClick={() => setDialog("disable")} sx={{ minWidth: 100 }}>
                  {tx("Disable")}
                </Button>
              </Box>
              <Divider />
            </>
          ) : null}
          <Box
            sx={{
              display: "flex",
              flexWrap: "wrap",
              gap: 2,
              alignItems: "center",
              justifyContent: "space-between",
            }}
          >
            <Box sx={{ minWidth: 0, flex: "1 1 18rem" }}>
              <Typography sx={{ fontWeight: 600, fontSize: "0.9375rem" }}>{tx("Delete application")}</Typography>
              <Typography sx={{ fontSize: "0.85rem", color: identityColors.muted }}>
                {tx("Permanently removes the application. Its client ID is never reused.")}
              </Typography>
            </Box>
            <Button variant="contained" color="error" onClick={() => setDialog("delete")} sx={{ minWidth: 100 }}>
              {tx("Delete")}
            </Button>
          </Box>
        </Box>
      </Box>

      {dialog === "rotate" ? (
        <ConfirmDialog
          title="Rotate client secret?"
          confirmLabel="Rotate secret"
          body={tx(
            "A new secret is generated and shown once. The current secret stops working immediately, so update your application right away.",
          )}
          onClose={() => setDialog(null)}
          onConfirm={async () => {
            const result = await api<{ client_secret: string }>(`${path}/rotate-secret`, {
              method: "POST",
              body: JSON.stringify({ expected_revision: app.revision, confirmed: true }),
            });
            setDialog(null);
            setRotated(result.client_secret);
          }}
        />
      ) : null}
      {rotated ? (
        <CredentialsDialog
          title="New client secret"
          clientId={app.client_id}
          secret={rotated}
          onDone={() => {
            setRotated(null);
            void reload();
          }}
        />
      ) : null}
      {dialog === "disable" ? (
        <ConfirmDialog
          title={`Disable ${app.name}?`}
          destructive
          confirmLabel="Disable application"
          body={tx("Users can no longer sign in and existing tokens are revoked.")}
          onClose={() => setDialog(null)}
          onConfirm={async () => {
            await api(`${path}/lifecycle`, {
              method: "POST",
              body: JSON.stringify({
                action: "disable",
                expected_revision: app.revision,
                confirm_client_id: app.client_id,
              }),
            });
            setDialog(null);
            await reload();
          }}
        />
      ) : null}
      {dialog === "delete" ? (
        <DeleteDialog
          realm={realm}
          app={app}
          onClose={() => setDialog(null)}
          onDeleted={() => {
            setDialog(null);
            router.push(listHref);
            void reload();
          }}
        />
      ) : null}
    </Box>
  );
}

/** Applications list, creation, and per-application settings for one environment. */
export function ApplicationsPage({
  realm,
  applications,
  summary,
  selectedId,
  listHref,
  applicationHref,
  billingHref,
  reload,
  controls,
}: {
  realm: string;
  applications: Application[];
  summary: Summary;
  selectedId?: string;
  listHref: string;
  applicationHref: (id: string) => string;
  billingHref: string;
  reload: () => Promise<void>;
  controls: (app: Application) => ReactNode;
}) {
  const tx = useText();
  if (selectedId) {
    const app = applications.find((item) => item.id === selectedId);
    if (!app)
      return (
        <Box sx={panel}>
          <Typography component="h2" sx={{ fontWeight: 600 }}>
            {tx("Application not found")}
          </Typography>
          <Typography sx={{ mt: 0.5, mb: 2, color: identityColors.muted }}>
            {tx("It may have been deleted, or it belongs to another environment.")}
          </Typography>
          <Button component={Link} href={listHref} variant="outlined">
            {tx("Back to applications")}
          </Button>
        </Box>
      );
    return (
      <ApplicationSettings
        key={`${app.id}:${app.revision}`}
        realm={realm}
        app={app}
        listHref={listHref}
        reload={reload}
        controls={controls(app)}
      />
    );
  }
  return (
    <ApplicationsList
      realm={realm}
      applications={applications}
      summary={summary}
      applicationHref={applicationHref}
      billingHref={billingHref}
      reload={reload}
    />
  );
}
