"use client";
import { api, DashboardError, type Application, type Summary } from "@/lib/buyer-api";

import { landingUrl } from "@identity/ui/utils/urls";
import { useText } from "@identity/i18n/text";
import { ErrorState } from "@identity/ui/components/error-state";
import { LANGUAGE_BAR_HEIGHT } from "@identity/ui/components/language-switcher";
import { normalizeClientError } from "@identity/ui/utils/errors";

import { identityColors } from "@identity/ui/tokens";

import Link from "next/link";
import { ApplicationIntegration } from "./application-integration";
import { ActivityAnalytics, type ActivityAnalyticsData } from "./activity-analytics";
import { ActionsLibrary } from "./actions-library";
import { ActionsConsole } from "./actions-console";
import { CodeActionsConsole } from "./code-actions";
import { BrandingManagementPage } from "./branding-management";
import { EventStreamsConsole } from "./event-streams-console";
import { ExtensionsConsole } from "./extensions-console";
import { FormsConsole } from "./forms-console";
import { MarketplaceConsole } from "./marketplace-console";
import { MonitoringConsole } from "./monitoring-console";
import { ApplicationsPage } from "./applications";
import { OrganizationsPage, type OrganizationNode } from "./organizations";
import { UserManagementPage } from "./user-management";
import { RolesManagementPage } from "./roles-management";
import { PermissionsManagementPage } from "./permissions-management";
import {
  Alert,
  AppBar,
  Avatar,
  Badge,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  Collapse,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Drawer,
  FormControlLabel,
  IconButton,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Menu,
  MenuItem,
  Paper,
  Popover,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Toolbar,
  Typography,
  useMediaQuery,
} from "@mui/material";
import MenuRounded from "@mui/icons-material/MenuRounded";
import AddRounded from "@mui/icons-material/AddRounded";
import MenuBookRounded from "@mui/icons-material/MenuBookRounded";
import NotificationsNoneRounded from "@mui/icons-material/NotificationsNoneRounded";
import UnfoldMoreRounded from "@mui/icons-material/UnfoldMoreRounded";
import RefreshRounded from "@mui/icons-material/RefreshRounded";
import NavigateNextRounded from "@mui/icons-material/NavigateNextRounded";
import CheckCircleRounded from "@mui/icons-material/CheckCircleRounded";
import RadioButtonUncheckedRounded from "@mui/icons-material/RadioButtonUncheckedRounded";
import ContentCopyRounded from "@mui/icons-material/ContentCopyRounded";
import CheckRounded from "@mui/icons-material/CheckRounded";
import OpenInNewRounded from "@mui/icons-material/OpenInNewRounded";
import CloseRounded from "@mui/icons-material/CloseRounded";
import ExpandMoreRounded from "@mui/icons-material/ExpandMoreRounded";
import HomeRounded from "@mui/icons-material/HomeRounded";
import InsightsRounded from "@mui/icons-material/InsightsRounded";
import AppsRounded from "@mui/icons-material/AppsRounded";
import ApiRounded from "@mui/icons-material/ApiRounded";
import AccountTreeRounded from "@mui/icons-material/AccountTreeRounded";
import SettingsSuggestRounded from "@mui/icons-material/SettingsSuggestRounded";
import VpnKeyRounded from "@mui/icons-material/VpnKeyRounded";
import ApartmentRounded from "@mui/icons-material/ApartmentRounded";
import PeopleAltRounded from "@mui/icons-material/PeopleAltRounded";
import AdminPanelSettingsRounded from "@mui/icons-material/AdminPanelSettingsRounded";
import PaletteRounded from "@mui/icons-material/PaletteRounded";
import ShieldRounded from "@mui/icons-material/ShieldRounded";
import BoltRounded from "@mui/icons-material/BoltRounded";
import SensorsRounded from "@mui/icons-material/SensorsRounded";
import DynamicFormRounded from "@mui/icons-material/DynamicFormRounded";
import CodeRounded from "@mui/icons-material/CodeRounded";
import LibraryBooksRounded from "@mui/icons-material/LibraryBooksRounded";
import QueryStatsRounded from "@mui/icons-material/QueryStatsRounded";
import StorefrontRounded from "@mui/icons-material/StorefrontRounded";
import ExtensionRounded from "@mui/icons-material/ExtensionRounded";
import SettingsRounded from "@mui/icons-material/SettingsRounded";
import CreditCardRounded from "@mui/icons-material/CreditCardRounded";
import ManageAccountsRounded from "@mui/icons-material/ManageAccountsRounded";
import KeyRounded from "@mui/icons-material/KeyRounded";
import {
  type FormEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";

/** Browser facts that never change during a session have nothing to subscribe to. */
const subscribeNever = () => () => {};

type Scope = {
  organization_id: string;
  name: string;
  permissions: { permission: string; subtree: boolean }[];
};
type Organization = OrganizationNode;
type User = {
  id: string;
  username: string;
  email: string | null;
  enabled: boolean;
  organizations: string[];
  /** Invited and the invitation has not been accepted yet. */
  invitation_pending?: boolean;
};
type TenantSecurityPolicy = {
  password_min_bytes: number;
  session_lifetime_minutes: number;
  login_max_attempts: number;
  login_window_minutes: number;
  login_lockout_minutes: number;
  /** Distinct classes required among lowercase, uppercase, digits and symbols (1–4). */
  password_min_character_classes: number;
  /** The last N passwords, the current one included, cannot be reused (0–12; 0 is off). */
  password_history: number;
  breached_password_check: "off" | "fail_open" | "fail_closed";
};
type BuyerScope = { id: string; name: string };
type ConnectionPreset = "google" | "microsoft" | "apple" | "linkedin" | "github" | "facebook";
const connectionProviders: { value: ConnectionPreset | "custom"; label: string }[] = [
  { value: "custom", label: "Custom OpenID Connect" },
  { value: "google", label: "Google" },
  { value: "microsoft", label: "Microsoft (Entra ID)" },
  { value: "apple", label: "Apple" },
  { value: "linkedin", label: "LinkedIn" },
  { value: "github", label: "GitHub" },
  { value: "facebook", label: "Facebook" },
];
type ApplicationAction = "redirects" | "scopes";
type BuyerConnection = {
  id: string;
  alias: string;
  display_name: string;
  /** Social preset, or `null` for a custom OIDC provider. */
  preset: ConnectionPreset | null;
  issuer: string;
  client_id: string;
  enabled: boolean;
  validated: boolean;
  secret_configured: boolean;
  application_ids: string[];
  callback_uri: string | null;
};
const sections = {
  home: "Home",
  activity: "Activity",
  applications: "Applications",
  apis: "APIs",
  sso: "SSO Integration",
  "application-profile": "Application Profile",
  authentication: "Authentication",
  organizations: "Organizations",
  users: "User Management",
  roles: "Roles & Permissions",
  permissions: "Permissions",
  branding: "Branding",
  security: "Security",
  actions: "Actions",
  "action-forms": "Forms",
  "action-library": "Library",
  "action-code": "Code",
  streams: "Event Streams",
  monitoring: "Monitoring",
  marketplace: "Marketplace",
  extensions: "Extensions",
  settings: "Workspace environments",
  billing: "Usage & billing",
} as const;
type Section = keyof typeof sections;
const applicationSections = [
  { section: "applications", label: "Application", icon: <AppsRounded fontSize="small" /> },
  { section: "apis", label: "APIs", icon: <ApiRounded fontSize="small" /> },
  { section: "sso", label: "SSO Integration", icon: <AccountTreeRounded fontSize="small" /> },
  {
    section: "application-profile",
    label: "Application Profile",
    icon: <SettingsSuggestRounded fontSize="small" />,
  },
] as const;
const actionSections = [
  { section: "actions", label: "Triggers", icon: <BoltRounded fontSize="small" /> },
  { section: "action-forms", label: "Forms", icon: <DynamicFormRounded fontSize="small" /> },
  { section: "action-library", label: "Library", icon: <LibraryBooksRounded fontSize="small" /> },
  { section: "action-code", label: "Code", icon: <CodeRounded fontSize="small" /> },
] as const;
const userSections = [
  { section: "users", label: "Users", icon: <PeopleAltRounded fontSize="small" /> },
  { section: "roles", label: "Roles", icon: <AdminPanelSettingsRounded fontSize="small" /> },
  { section: "permissions", label: "Permissions", icon: <KeyRounded fontSize="small" /> },
] as const;
type SubmenuItem = { section: Section; label: string; icon: ReactNode };
/** Sidebar parents with nested pages. A parent's own section is listed as its first child. */
const submenus: Partial<Record<Section, readonly SubmenuItem[]>> = {
  applications: applicationSections,
  users: userSections,
  actions: actionSections,
};
const submenuParentOf = (target: Section) =>
  (Object.keys(submenus) as Section[]).find((parent) =>
    submenus[parent]?.some((child) => child.section === target),
  );
const sectionIcons: Record<Section, ReactNode> = {
  home: <HomeRounded />,
  activity: <InsightsRounded />,
  applications: <AppsRounded />,
  apis: <ApiRounded />,
  sso: <AccountTreeRounded />,
  "application-profile": <SettingsSuggestRounded />,
  authentication: <VpnKeyRounded />,
  organizations: <ApartmentRounded />,
  users: <PeopleAltRounded />,
  roles: <AdminPanelSettingsRounded />,
  permissions: <KeyRounded />,
  branding: <PaletteRounded />,
  security: <ShieldRounded />,
  actions: <BoltRounded />,
  "action-forms": <DynamicFormRounded />,
  "action-library": <LibraryBooksRounded />,
  "action-code": <CodeRounded />,
  streams: <SensorsRounded />,
  monitoring: <QueryStatsRounded />,
  marketplace: <StorefrontRounded />,
  extensions: <ExtensionRounded />,
  settings: <SettingsRounded />,
  billing: <CreditCardRounded />,
};
const sectionGroups: { label: string; sections: Section[] }[] = [
  { label: "OVERVIEW", sections: ["home", "activity"] },
  { label: "APPLICATIONS", sections: ["applications"] },
  {
    label: "IDENTITY & ACCESS",
    sections: ["authentication", "organizations", "users", "roles", "branding", "security"],
  },
  { label: "OPERATIONS", sections: ["actions", "streams", "monitoring"] },
  { label: "WORKSPACE", sections: ["marketplace", "extensions", "settings", "billing"] },
];

type Environment = {
  id: string;
  name: string;
  environment: "development" | "staging" | "uat" | "production";
};
type Environments = {
  tenant: string;
  workspace_id: string;
  workspace_name: string;
  can_manage: boolean;
  can_create_production: boolean;
  environments: Environment[];
};
type Workspace = {
  scope: Scope;
  organizations: Organization[];
  users: User[];
  summary: Summary | null;
  applications: Application[] | null;
  environments: Environments | null;
  catalog: BuyerScope[];
};
const plans = [
  {
    id: "free",
    name: "Free",
    quota: "25,000 draft MAU",
    detail: "$0/month USD proposed. Usage limits are not enforced.",
  },
  {
    id: "essentials",
    name: "Essentials",
    quota: "500 draft MAU",
    detail: "$35/month USD proposed. Paid features and usage limits are not active.",
  },
  {
    id: "professional",
    name: "Professional",
    quota: "500 draft MAU",
    detail: "$240/month USD proposed. Paid features and usage limits are not active.",
  },
  {
    id: "enterprise",
    name: "Enterprise",
    quota: "Custom",
    detail: "Custom pricing and terms are not configured.",
  },
] as const;
/** Shared surface for dashboard panels. */
const panel = {
  borderRadius: "12px",
  border: `1px solid ${identityColors.border}`,
  backgroundColor: identityColors.paper,
  p: { xs: 2, sm: 2.5 },
  minWidth: 0,
} as const;
const panelTitle = { m: 0, fontSize: "1rem", fontWeight: 650, color: identityColors.ink } as const;

function Metric({
  label,
  value,
  detail,
  icon,
}: {
  label: string;
  value: string;
  detail: string;
  icon?: ReactNode;
}) {
  const tx = useText();
  return (
    <Box component="article" sx={{ ...panel, p: 2 }}>
      <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
        {icon ? (
          <Box
            aria-hidden="true"
            sx={{
              display: "grid",
              placeItems: "center",
              width: 28,
              height: 28,
              borderRadius: "8px",
              bgcolor: identityColors.primaryLight,
              color: identityColors.primary,
              "& .MuiSvgIcon-root": { fontSize: 17 },
            }}
          >
            {icon}
          </Box>
        ) : null}
        <Box component="p" sx={{ m: 0, fontSize: "0.8125rem", fontWeight: 600, color: identityColors.muted }}>
          {tx(label)}
        </Box>
      </Box>
      <Box
        component="p"
        sx={{
          mt: 1.25,
          mb: 0,
          fontSize: "1.625rem",
          lineHeight: 1.2,
          fontWeight: 650,
          letterSpacing: "-.025em",
          fontVariantNumeric: "tabular-nums",
          color: identityColors.ink,
        }}
      >
        {value}
      </Box>
      <Box component="p" sx={{ mt: 0.75, mb: 0, fontSize: "0.8125rem", lineHeight: 1.5, color: identityColors.muted }}>
        {tx(detail)}
      </Box>
    </Box>
  );
}

type Discovery = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
};

/**
 * Protocol endpoints for this environment, read from its own OIDC discovery document so the
 * values shown are the ones applications will actually validate against.
 */
function EnvironmentEndpoints({ realm }: { realm: string }) {
  const tx = useText();
  const [discovery, setDiscovery] = useState<Discovery | null>(null);
  const [failed, setFailed] = useState(false);
  const [copied, setCopied] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    api<Discovery>(`/realms/${realm}/.well-known/openid-configuration`, {}, controller.signal)
      .then(setDiscovery)
      .catch((caught: unknown) => {
        if (!(caught instanceof DOMException && caught.name === "AbortError")) setFailed(true);
      });
    return () => controller.abort();
  }, [realm]);
  const rows = discovery?.issuer
    ? [
        { label: "Issuer", value: discovery.issuer },
        {
          label: "OpenID discovery document",
          value: `${discovery.issuer}/.well-known/openid-configuration`,
          open: true,
        },
        { label: "Authorization endpoint", value: discovery.authorization_endpoint },
        { label: "Token endpoint", value: discovery.token_endpoint },
        { label: "Signing keys (JWKS)", value: discovery.jwks_uri, open: true },
      ].filter((row) => typeof row.value === "string" && row.value)
    : [];
  return (
    <Box component="section" aria-labelledby="environment-endpoints-title" sx={panel}>
      <Box component="h2" id="environment-endpoints-title" sx={panelTitle}>
        {tx("Environment endpoints")}
      </Box>
      <Box component="p" sx={{ mt: 0.5, mb: 0, fontSize: "0.875rem", color: identityColors.muted }}>
        {tx("Use these values to configure applications against this environment.")}
      </Box>
      {failed ? (
        <Alert severity="warning" sx={{ mt: 1.5 }}>
          {tx("The discovery document for this environment could not be loaded.")}
        </Alert>
      ) : !discovery ? (
        <Box role="status" sx={{ mt: 1.5, fontSize: "0.875rem", color: identityColors.muted }}>
          {tx("Loading endpoints…")}
        </Box>
      ) : (
        <Box component="dl" sx={{ m: 0, mt: 1.5, display: "grid", gap: 1.25 }}>
          {rows.map((row) => (
            <Box key={row.label} sx={{ minWidth: 0 }}>
              <Box component="dt" sx={{ fontSize: "0.75rem", fontWeight: 600, color: identityColors.muted }}>
                {tx(row.label)}
              </Box>
              <Box
                component="dd"
                sx={{
                  m: 0,
                  mt: 0.25,
                  display: "flex",
                  alignItems: "center",
                  gap: 0.25,
                  pl: 1.25,
                  borderRadius: "8px",
                  border: `1px solid ${identityColors.border}`,
                  bgcolor: identityColors.background,
                }}
              >
                <Box
                  component="code"
                  title={row.value}
                  sx={{
                    flex: 1,
                    minWidth: 0,
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                    fontSize: "0.8125rem",
                    color: identityColors.ink,
                  }}
                >
                  {row.value}
                </Box>
                {row.open ? (
                  <Tooltip title={tx("Open in a new tab")}>
                    <IconButton
                      component="a"
                      href={row.value}
                      target="_blank"
                      rel="noreferrer"
                      aria-label={`${tx("Open in a new tab")}: ${tx(row.label)}`}
                      sx={{ width: 40, height: 40, color: identityColors.muted }}
                    >
                      <OpenInNewRounded sx={{ fontSize: 17 }} />
                    </IconButton>
                  </Tooltip>
                ) : null}
                <Tooltip title={copied === row.label ? tx("Copied") : tx("Copy")}>
                  <IconButton
                    aria-label={`${tx("Copy")}: ${tx(row.label)}`}
                    onClick={async () => {
                      await navigator.clipboard.writeText(row.value);
                      setCopied(row.label);
                      window.setTimeout(() => setCopied(""), 1500);
                    }}
                    sx={{ width: 40, height: 40, color: identityColors.muted }}
                  >
                    {copied === row.label ? (
                      <CheckRounded sx={{ fontSize: 17, color: identityColors.success }} />
                    ) : (
                      <ContentCopyRounded sx={{ fontSize: 17 }} />
                    )}
                  </IconButton>
                </Tooltip>
              </Box>
            </Box>
          ))}
        </Box>
      )}
    </Box>
  );
}

function usageThreshold({ mau, mau_quota }: Summary) {
  if (mau_quota <= 0) return null;
  const ratio = mau / mau_quota;
  if (ratio >= 1) return 100;
  if (ratio >= 0.8) return 80;
  if (ratio >= 0.5) return 50;
  return null;
}

function WorkspaceNotifications({ summary, billingHref }: { summary: Summary; billingHref: string }) {
  const tx = useText();

  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const popupId = useId();
  const threshold = usageThreshold(summary);
  const planNotice =
    summary.subscription_state === "suspended"
      ? "The workspace subscription is suspended."
      : summary.subscription_state === "manual_review"
        ? "The workspace subscription is in manual review."
        : null;
  const count = Number(threshold !== null) + Number(planNotice !== null);
  return (
    <>
      <Tooltip title={tx("Notifications ").trim()}>
        <IconButton
          aria-label={`${tx("Notifications ").trim()} (${count})`}
          aria-haspopup="dialog"
          aria-controls={anchor ? popupId : undefined}
          aria-expanded={Boolean(anchor)}
          onClick={(event) => setAnchor(event.currentTarget)}
          sx={{ width: 44, height: 44, color: identityColors.muted }}
        >
          <Badge badgeContent={count} color="warning" overlap="circular">
            <NotificationsNoneRounded />
          </Badge>
        </IconButton>
      </Tooltip>
      <Popover
        id={popupId}
        open={Boolean(anchor)}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
        transformOrigin={{ vertical: "top", horizontal: "right" }}
        marginThreshold={16}
        slotProps={{
          paper: {
            sx: {
              width: 360,
              maxWidth: "calc(100vw - 32px)",
              maxHeight: "calc(100dvh - 96px)",
              p: 2.5,
              mt: 1,
              overflowWrap: "anywhere",
            },
          },
        }}
      >
        <Box component="section" role="dialog" aria-label={tx("Workspace notifications")}>
          <Typography component="h2" variant="subtitle1">
            {tx("Workspace notifications")}
          </Typography>
          {count ? (
            <Box component="ul" sx={{ pl: 2.5, my: 1.5, color: "text.secondary", "& li + li": { mt: 1 } }}>
              {planNotice ? <li>{tx(planNotice)}</li> : null}
              {threshold !== null ? (
                <li>
                  {tx("Monthly active users have reached ")}
                  {threshold}
                  {tx("% of the draft target. No usage cap is enforced.")}
                </li>
              ) : null}
            </Box>
          ) : (
            <Typography variant="body2" color="text.secondary" sx={{ my: 1.5 }}>
              {tx("No current subscription or usage notices.")}
            </Typography>
          )}
          <Button component={Link} href={billingHref} onClick={() => setAnchor(null)}>
            {tx("View usage and billing")}
          </Button>
        </Box>
      </Popover>
    </>
  );
}

function WorkspaceEnvironmentSwitcher({
  environments,
  currentEnvironment,
  realm,
  section,
}: {
  environments: Environments;
  currentEnvironment: Environment;
  realm: string;
  section: Section;
}) {
  const tx = useText();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const triggerId = useId();
  const menuId = useId();
  return (
    <>
      <Button
        id={triggerId}
        variant="outlined"
        color="inherit"
        aria-haspopup="menu"
        aria-controls={anchor ? menuId : undefined}
        aria-expanded={Boolean(anchor)}
        onClick={(event) => setAnchor(event.currentTarget)}
        startIcon={
          <Box
            component="span"
            aria-hidden="true"
            sx={{
              width: 8,
              height: 8,
              borderRadius: "50%",
              bgcolor:
                currentEnvironment.environment === "production"
                  ? identityColors.warning
                  : identityColors.primary,
            }}
          />
        }
        endIcon={<UnfoldMoreRounded />}
        sx={{
          minHeight: 44,
          minWidth: 0,
          maxWidth: { xs: "calc(100vw - 48px)", sm: 320 },
          borderColor: identityColors.border,
          fontWeight: 600,
          "& .MuiButton-endIcon": { color: identityColors.muted },
        }}
      >
        <Box component="span" sx={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {environments.workspace_name} / {tx(environmentLabel(currentEnvironment.environment))}
        </Box>
      </Button>
      <Menu
        id={menuId}
        anchorEl={anchor}
        open={Boolean(anchor)}
        onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
        transformOrigin={{ vertical: "top", horizontal: "right" }}
        marginThreshold={16}
        slotProps={{
          paper: {
            sx: { width: 320, maxWidth: "calc(100vw - 32px)", maxHeight: "calc(100dvh - 96px)", mt: 1 },
          },
          list: { "aria-labelledby": triggerId },
        }}
      >
        {environments.environments.map((item) => (
          <MenuItem
            key={item.id}
            component={Link}
            href={`/dashboard?${new URLSearchParams({ realm: item.id, section })}`}
            selected={item.id === realm}
            onClick={() => setAnchor(null)}
            sx={{ minHeight: 44, whiteSpace: "normal", overflowWrap: "anywhere" }}
          >
            {tx(environmentLabel(item.environment))}
          </MenuItem>
        ))}
        <Divider />
        <MenuItem
          component={Link}
          href={`/workspaces/${environments.workspace_id}`}
          onClick={() => setAnchor(null)}
          sx={{ whiteSpace: "normal", minHeight: 44 }}
        >
          {tx("Manage workspace environments")}
        </MenuItem>
      </Menu>
    </>
  );
}

export function BuyerDashboard({
  realm,
  requestedSection,
  requestedApplication,
}: {
  realm: string;
  requestedSection?: string;
  requestedApplication?: string;
}) {
  const tx = useText();

  const section: Section =
    requestedSection && Object.hasOwn(sections, requestedSection) ? (requestedSection as Section) : "home";
  const sectionHref = (target: Section) => `/dashboard?${new URLSearchParams({ realm, section: target })}`;
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  // Keep the full-height sidebar visible on tablet-sized screens; below 600px,
  // the temporary drawer preserves enough room for dashboard content.
  const desktopDrawer = useMediaQuery("(min-width:600px)");
  const railMode = desktopDrawer && sidebarCollapsed;
  const reducedMotion = useMediaQuery("(prefers-reduced-motion: reduce)");
  const [openSubmenus, setOpenSubmenus] = useState<Partial<Record<Section, boolean>>>(() => {
    const parent = submenuParentOf(section);
    return parent ? { [parent]: true } : {};
  });
  const [search, setSearch] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  // Ctrl/Cmd+K jumps to the section finder, opening the navigation first when it is hidden.
  const [focusSearch, setFocusSearch] = useState(false);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== "k" || !(event.metaKey || event.ctrlKey) || event.altKey) return;
      event.preventDefault();
      setSidebarCollapsed(false);
      setMobileMenuOpen(true);
      setFocusSearch(true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (!focusSearch) return;
    // The field mounts with the expanded navigation; wait one frame for it.
    const frame = requestAnimationFrame(() => {
      searchRef.current?.focus();
      setFocusSearch(false);
    });
    return () => cancelAnimationFrame(frame);
  }, [focusSearch]);
  const shortcutHint = useSyncExternalStore(
    subscribeNever,
    () => (/Mac|iPhone|iPad/.test(navigator.platform) ? "⌘K" : "Ctrl K"),
    () => "Ctrl K",
  );
  const [data, setData] = useState<Workspace | null>(null),
    [error, setError] = useState<DashboardError | null>(null),
    [loading, setLoading] = useState(true),
    [notice, setNotice] = useState("");

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const scopes = await api<Scope[]>(`/realms/${realm}/admin-api/scopes`, {}, signal);
        const scope = scopes.find((item) =>
          item.permissions.some((p) => ["admin:users:read", "admin:users:manage"].includes(p.permission)),
        );
        if (!scope) throw new DashboardError("This account has no organization administration scope.", 403);
        const [organizations, users, buyer] = await Promise.all([
          api<Organization[]>(
            `/realms/${realm}/admin-api/orgs/${scope.organization_id}/organizations`,
            {},
            signal,
          ),
          api<User[]>(`/realms/${realm}/admin-api/orgs/${scope.organization_id}/users`, {}, signal),
          api<Summary>(`/realms/${realm}/buyer-api/summary`, {}, signal).catch((e: DashboardError) =>
            e.status === 403 ? null : Promise.reject(e),
          ),
        ]);
        const [applications, environments, catalog] = buyer
          ? await Promise.all([
              api<Application[]>(`/realms/${realm}/buyer-api/applications`, {}, signal),
              api<Environments>(`/realms/${realm}/buyer-api/environments`, {}, signal),
              api<BuyerScope[]>(`/realms/${realm}/buyer-api/application-scopes`, {}, signal),
            ])
          : [null, null, []];
        setData({ scope, organizations, users, summary: buyer, applications, environments, catalog });
      } catch (caught) {
        if (caught instanceof DOMException && caught.name === "AbortError") return;
        if (
          caught instanceof DashboardError &&
          caught.status === 403 &&
          (caught.code === "interaction_required" || caught.message === "interaction_required")
        ) {
          // Pending required actions or step-up are completed on backend-rendered pages, which
          // return here afterwards. The backend accepts exactly `/dashboard?realm=<id>` as return.
          // eslint-disable-next-line @next/next/no-location-assign-relative-destination
          window.location.assign(
            `/browser/required-actions?${new URLSearchParams({ return_to: `/dashboard?realm=${realm}` })}`,
          );
          return;
        }
        setData(null);
        setError(
          caught instanceof DashboardError
            ? caught
            : DashboardError.fromNormalized(normalizeClientError(caught)),
        );
      } finally {
        setLoading(false);
      }
    },
    [realm],
  );
  useEffect(() => {
    const controller = new AbortController();
    // eslint-disable-next-line react-hooks/set-state-in-effect -- existing fetch-on-mount loader; tracked for migration to a data-fetching hook.
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);
  const choosePlan = async (plan: string) => {
    setNotice("");
    try {
      if (plan === "essentials" || plan === "professional") {
        const result = await api<{ checkout_url: string }>(`/realms/${realm}/buyer-api/checkout`, {
          method: "POST",
          body: JSON.stringify({ plan }),
        });
        window.location.assign(result.checkout_url);
        return;
      }
      await api(`/realms/${realm}/buyer-api/plan`, { method: "POST", body: JSON.stringify({ plan }) });
      setNotice(`Your ${plan} request was recorded. No payment or entitlement change occurred.`);
      await load();
    } catch (e) {
      setNotice(e instanceof Error ? e.message : "Plan request failed.");
    }
  };
  const updateApplication = async (
    event: FormEvent<HTMLFormElement>,
    app: Application,
    action: ApplicationAction,
  ) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const readUris = (key: string) =>
      String(form.get(key) ?? "")
        .split(/\r?\n/)
        .map((uri) => uri.trim())
        .filter(Boolean);
    const path = `/realms/${realm}/buyer-api/applications/${app.id}`;
    setNotice("");
    try {
      if (action === "scopes") {
        const assignments = [...form.entries()].flatMap(([scope_id, kind]) =>
          kind === "default" || kind === "optional" ? [{ scope_id, kind }] : [],
        );
        await api(`${path}/scopes`, {
          method: "PUT",
          body: JSON.stringify({ expected_revision: app.revision, assignments }),
        });
        setNotice("Application scopes saved.");
      } else {
        const bclUri = String(form.get("backchannel_logout_uri") ?? "").trim();
        await api(path, {
          method: "PATCH",
          body: JSON.stringify({
            expected_revision: app.revision,
            redirect_uris: readUris("redirect_uris"),
            post_logout_redirect_uris: readUris("post_logout_redirect_uris"),
            backchannel_logout_uri: bclUri || null,
          }),
        });
        setNotice("Application redirects saved.");
      }
      await load();
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Application update failed.");
    }
  };
  const currentEnvironment = data?.environments?.environments.find((item) => item.id === realm);
  const sectionTitle = tx(
    submenus[submenuParentOf(section) ?? section]?.find((child) => child.section === section)?.label ??
      sections[section],
  );
  const parentSection = submenuParentOf(section);
  /** A submenu parent's own page is listed as its first child, so it has no separate crumb. */
  const breadcrumbParent = parentSection && parentSection !== section ? parentSection : undefined;
  const environmentColor =
    currentEnvironment?.environment === "production" ? identityColors.warning : identityColors.primary;
  const searchTerm = search.trim().toLowerCase();
  const matchingSubmenuItems = (parent: Section) =>
    (submenus[parent] ?? []).filter((item) => tx(item.label).toLowerCase().includes(searchTerm));
  const visibleGroups = sectionGroups
    .map((group) => ({
      ...group,
      sections: group.sections.filter((item) =>
        submenus[item]
          ? tx(sections[item]).toLowerCase().includes(searchTerm) || matchingSubmenuItems(item).length > 0
          : !submenuParentOf(item) && tx(sections[item]).toLowerCase().includes(searchTerm),
      ),
    }))
    .filter((group) => group.sections.length > 0);
  const renderSubmenu = (parent: Section) => {
    const matching = matchingSubmenuItems(parent);
    const childActive = submenus[parent]?.some((child) => child.section === section) ?? false;
    // While searching, show matching sub-items regardless of the remembered toggle state.
    const expanded = !railMode && (searchTerm !== "" ? matching.length > 0 : Boolean(openSubmenus[parent]));
    return (
      <Box key={parent} sx={{ width: "100%", minWidth: 0, flexShrink: 0 }}>
        <Box
          sx={{
            position: "relative",
            display: "flex",
            alignItems: "center",
            minHeight: 38,
            borderRadius: 1.5,
            transition: "background-color 150ms ease",
            bgcolor: "transparent",
            "&:hover": { bgcolor: identityColors.hover },
            "& > .MuiListItemButton-root:hover, & > .MuiListItemButton-root.Mui-selected": {
              bgcolor: "transparent",
            },
          }}
        >
          <ListItemButton
            component={Link}
            href={sectionHref(parent)}
            aria-label={tx(sections[parent])}
            title={railMode ? tx(sections[parent]) : undefined}
            onClick={() => {
              setSearch("");
              setOpenSubmenus((open) => ({ ...open, [parent]: true }));
              setNotice("");
              setMobileMenuOpen(false);
            }}
            sx={{
              minHeight: 38,
              flex: 1,
              borderRadius: 1.5,
              pl: railMode ? 1 : 1.25,
              pr: railMode ? 1 : 0.5,
              justifyContent: railMode ? "center" : "flex-start",
              ...(childActive ? { color: identityColors.ink } : {}),
              "& .MuiListItemIcon-root": childActive ? { color: identityColors.primary } : {},
            }}
          >
            <ListItemIcon>{sectionIcons[parent]}</ListItemIcon>
            {!railMode ? <ListItemText
              primary={tx(sections[parent])}
              sx={{
                "& .MuiListItemText-primary": {
                  fontSize: 14,
                  fontWeight: childActive ? 650 : 500,
                },
              }}
            /> : null}
          </ListItemButton>
          <IconButton
            aria-label={tx(`Toggle ${sections[parent]} submenu`)}
            aria-expanded={expanded}
            aria-controls={`${parent}-submenu`}
            onClick={() => setOpenSubmenus((open) => ({ ...open, [parent]: !open[parent] }))}
            disabled={search.trim() !== ""}
            size="small"
            sx={{
              display: railMode ? "none" : "inline-flex",
              mr: 0.5,
              width: 32,
              height: 32,
              borderRadius: 1.25,
              color: identityColors.muted,
              "&:hover": { bgcolor: identityColors.hover, color: identityColors.ink },
              "&.Mui-disabled": { color: identityColors.muted, opacity: 0.6 },
              "&.Mui-focusVisible": {
                outline: `2px solid ${identityColors.primary}`,
                outlineOffset: 1,
              },
            }}
          >
            <ExpandMoreRounded
              fontSize="small"
              sx={{
                transition: "transform 200ms ease",
                transform: expanded ? "rotate(180deg)" : "none",
                "@media (prefers-reduced-motion: reduce)": { transition: "none" },
              }}
            />
          </IconButton>
        </Box>
        <Collapse in={expanded} timeout={reducedMotion ? 0 : 200} unmountOnExit>
          <Box
            id={`${parent}-submenu`}
            role="group"
            aria-label={tx(`${sections[parent]} submenu`)}
            sx={{
              position: "relative",
              display: "flex",
              flexDirection: "column",
              gap: 0.25,
              ml: 2.5,
              pl: 1.5,
              pt: 0.5,
              pb: 0.75,
              "&::before": {
                content: '""',
                position: "absolute",
                left: 0,
                top: 4,
                bottom: 10,
                width: "1px",
                bgcolor: identityColors.border,
              },
            }}
          >
            {matching.map((child) => {
              const active = section === child.section;
              return (
                <ListItemButton
                  key={child.section}
                  component={Link}
                  href={sectionHref(child.section)}
                  aria-label={tx(child.label)}
                  selected={active}
                  aria-current={active ? "page" : undefined}
                  onClick={() => {
                    setSearch("");
                    setOpenSubmenus((open) => ({ ...open, [parent]: true }));
                    setNotice("");
                    setMobileMenuOpen(false);
                  }}
                  sx={{
                    minHeight: 34,
                    borderRadius: 1.25,
                    px: 1,
                    overflow: "visible",
                    // Rail marker: a mint pill on the guide line marks the current page.
                    "&::before": {
                      content: '""',
                      position: "absolute",
                      left: -14,
                      top: "50%",
                      width: 5,
                      height: 5,
                      borderRadius: "50%",
                      transform: "translate(-2px, -50%)",
                      bgcolor: identityColors.border,
                      transition: "height 150ms ease, background-color 150ms ease",
                    },
                    "&:hover::before": { bgcolor: identityColors.muted },
                    "&.Mui-selected::before": {
                      left: -14,
                      top: "50%",
                      bottom: "auto",
                      width: 5,
                      height: 18,
                      borderRadius: 3,
                      bgcolor: identityColors.primary,
                    },
                    "&.Mui-selected, &.Mui-selected:hover": {
                      bgcolor: identityColors.primaryLight,
                      color: identityColors.primaryDark,
                    },
                  }}
                >
                  <ListItemIcon sx={{ minWidth: 28, "& .MuiSvgIcon-root": { fontSize: 17 } }}>
                    {child.icon}
                  </ListItemIcon>
                  <ListItemText
                    primary={tx(child.label)}
                    sx={{
                      my: 0,
                      "& .MuiListItemText-primary": {
                        fontSize: 13,
                        lineHeight: 1.35,
                        fontWeight: active ? 650 : 500,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      },
                    }}
                  />
                </ListItemButton>
              );
            })}
          </Box>
        </Collapse>
      </Box>
    );
  };
  if (!data) {
    if (loading) {
      return (
        <Box
          sx={{
            minHeight: "calc(100dvh - 48px)",
            display: "grid",
            placeItems: "center",
            bgcolor: identityColors.background,
            color: identityColors.ink,
            px: 2,
          }}
        >
          <Paper
            variant="outlined"
            role="status"
            sx={{
              width: "min(100%, 520px)",
              p: { xs: 3, sm: 4 },
              bgcolor: identityColors.paper,
              color: identityColors.ink,
              borderColor: identityColors.border,
              borderRadius: 2.5,
            }}
          >
            <Typography component="h1" variant="h4">
              {tx("Checking workspace access")}
            </Typography>
            <Typography color="text.secondary" sx={{ mt: 1.5 }}>
              {tx("Verifying your signed-in session and workspace permissions…")}
            </Typography>
            <CircularProgress size={24} aria-label={tx("Verifying access")} sx={{ mt: 2 }} />
          </Paper>
        </Box>
      );
    }
    const requiresSignIn = error?.status === 401;
    const forbidden = error?.status === 403;
    const badge = requiresSignIn
      ? "401 · SIGN IN REQUIRED"
      : forbidden
        ? "403 · ACCESS DENIED"
        : error?.status
          ? `${error.status} · ${error.code.replace(/_/g, " ").toUpperCase()}`
          : "CONNECTION ERROR";
    return (
      <ErrorState
        fullPage
        severity={requiresSignIn ? "info" : forbidden ? "warning" : "error"}
        badge={badge}
        title={
          requiresSignIn
            ? tx("Sign in to your workspace")
            : forbidden
              ? tx("Workspace access required")
              : tx("Workspace unavailable")
        }
        message={
          requiresSignIn
            ? tx("Your session is missing or expired. Sign in to continue.")
            : forbidden
              ? tx("This account is not allowed to manage this workspace.")
              : (error?.message ?? tx("Workspace data could not be loaded."))
        }
        reference={error?.requestId}
        onRetry={!requiresSignIn && !forbidden && error?.retryable ? () => void load() : undefined}
        retryLabel={tx("Try again")}
        primaryAction={
          <Button
            component={Link}
            variant={requiresSignIn || forbidden || !error?.retryable ? "contained" : "outlined"}
            sx={{ minHeight: 44, px: 2.5 }}
            href={
              requiresSignIn
                ? `/login?${new URLSearchParams({ return_to: `/dashboard?realm=${realm}` })}`
                : "/workspaces"
            }
          >
            {requiresSignIn ? tx("Sign in") : tx("Back to workspaces")}
          </Button>
        }
      />
    );
  }
  return (
    <Box
      sx={{
        minHeight: "calc(100dvh - 48px)",
        bgcolor: identityColors.background,
        color: identityColors.ink,
        colorScheme: "light",
      }}
    >
      <Box
        component="a"
        href="#workspace-content"
        sx={{
          position: "absolute",
          left: -10000,
          top: "auto",
          width: 1,
          height: 1,
          overflow: "hidden",
          "&:focus": {
            left: 16,
            top: 8,
            width: "auto",
            height: "auto",
            zIndex: 1400,
            p: 1.5,
            bgcolor: identityColors.paper,
            borderRadius: 1,
          },
        }}
      >
        {tx("Skip to workspace content")}
      </Box>
      <AppBar
        position="relative"
        color="inherit"
        sx={{
          ml: desktopDrawer ? (sidebarCollapsed ? "72px" : "264px") : 0,
          width: desktopDrawer
            ? `calc(100% - ${sidebarCollapsed ? "72px" : "264px"})`
            : "100%",
          borderBottom: 1,
          borderColor: identityColors.border,
          bgcolor: identityColors.paper,
          color: identityColors.ink,
        }}
      >
        <Toolbar
          disableGutters
          sx={{
            width: "100%",
            minWidth: 0,
            px: { xs: 2, sm: 3 },
            py: 1,
            minHeight: "60px !important",
            flexWrap: "wrap",
            justifyContent: "space-between",
            gap: 1,
          }}
        >
          <IconButton
            aria-label={tx("Toggle navigation")}
            aria-controls="workspace-navigation"
            aria-expanded={desktopDrawer ? !sidebarCollapsed : mobileMenuOpen}
            sx={{ color: "inherit", flexShrink: 0, display: { xs: "inline-flex", sm: "none" } }}
            onClick={() => {
              setMobileMenuOpen((open) => !open);
            }}
          >
            {mobileMenuOpen ? <CloseRounded /> : <MenuRounded />}
          </IconButton>
          <Link
            href={landingUrl()}
            style={{
              display: "inline-flex",
              minHeight: 44,
              alignItems: "center",
              color: "inherit",
              textDecoration: "none",
              fontWeight: 750,
              fontSize: "1.15rem",
              letterSpacing: "-.03em",
            }}
          >
            {tx("Identity")}
          </Link>
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              justifyContent: "flex-end",
              gap: 1,
              flexWrap: "wrap",
              minWidth: 0,
              width: { xs: "100%", sm: "auto" },
              flex: { xs: "1 1 100%", sm: "0 1 auto" },
            }}
          >
            {data?.environments && currentEnvironment ? (
              <WorkspaceEnvironmentSwitcher
                environments={data.environments}
                currentEnvironment={currentEnvironment}
                realm={realm}
                section={section}
              />
            ) : null}
            {data?.summary && !loading ? (
              <WorkspaceNotifications summary={data.summary} billingHref={sectionHref("billing")} />
            ) : null}
            <Button
              component={Link}
              href="/swagger-ui/"
              color="inherit"
              startIcon={<MenuBookRounded />}
              sx={{ display: { xs: "none", sm: "inline-flex" }, minHeight: 44, color: identityColors.muted }}
            >
              {tx("API docs")}
            </Button>
            <IconButton
              component={Link}
              href={`/realms/${realm}/console/account`}
              aria-label={tx("Account profile")}
              sx={{ p: 0.25 }}
            >
              <Avatar
                sx={{
                  width: 34,
                  height: 34,
                  bgcolor: identityColors.primaryLight,
                  color: identityColors.primaryDark,
                }}
              >
                <ManageAccountsRounded fontSize="small" />
              </Avatar>
            </IconButton>
          </Box>
        </Toolbar>
      </AppBar>
      <Box
        sx={{
          display: "grid",
          gridTemplateColumns: desktopDrawer ? (sidebarCollapsed ? "72px minmax(0,1fr)" : "264px minmax(0,1fr)") : "minmax(0,1fr)",
          transition: reducedMotion ? "none" : "grid-template-columns 180ms ease",
        }}
      >
        {desktopDrawer || mobileMenuOpen ? (
          <Drawer
            id="workspace-navigation"
            component="aside"
            variant={desktopDrawer ? "permanent" : "temporary"}
            open={desktopDrawer || mobileMenuOpen}
            onClose={() => setMobileMenuOpen(false)}
            sx={{
              width: desktopDrawer ? (sidebarCollapsed ? 72 : 264) : 288,
              flexShrink: 0,
              "& .MuiDrawer-paper": {
                boxSizing: "border-box",
                width: desktopDrawer ? (sidebarCollapsed ? 72 : 264) : 288,
                top: `${LANGUAGE_BAR_HEIGHT}px`,
                height: `calc(100dvh - ${LANGUAGE_BAR_HEIGHT}px)`,
                display: "flex",
                flexDirection: "column",
                overflow: "hidden",
                bgcolor: identityColors.paper,
                color: identityColors.ink,
                border: 0,
                borderRight: `1px solid ${identityColors.border}`,
                backgroundImage: "none",
                transition: reducedMotion ? "none" : "width 180ms ease",
              },
              "& .MuiListItemButton-root": {
                position: "relative",
                py: 0.25,
                color: identityColors.ink,
                transition: "background-color 150ms ease, color 150ms ease",
                "&:hover": { bgcolor: identityColors.hover, color: identityColors.ink },
                "&.Mui-selected, &.Mui-selected:hover": {
                  bgcolor: identityColors.primaryLight,
                  color: identityColors.primaryDark,
                },
                "&.Mui-selected .MuiListItemIcon-root": { color: identityColors.primary },
                "&.Mui-selected::before": {
                  content: '""',
                  position: "absolute",
                  left: 0,
                  top: 10,
                  bottom: 10,
                  width: 3,
                  borderRadius: 2,
                  bgcolor: identityColors.primary,
                },
                "&.Mui-focusVisible": { outline: `2px solid ${identityColors.primary}`, outlineOffset: 1 },
              },
              "& .MuiListItemIcon-root": {
                color: "inherit",
                minWidth: railMode ? 0 : 32,
                justifyContent: "flex-start",
                "& .MuiSvgIcon-root": { fontSize: 19 },
              },
              "& .MuiListItemText-primary": { color: "inherit" },
              "& .MuiListItemText-secondary": { color: identityColors.muted },
              "& .MuiInputBase-root": {
                color: identityColors.ink,
                bgcolor: identityColors.background,
                fontSize: 14,
              },
              "& .MuiOutlinedInput-notchedOutline": { borderColor: identityColors.border },
              "& .MuiInputBase-root:hover .MuiOutlinedInput-notchedOutline": {
                borderColor: identityColors.muted,
              },
              "& .MuiInputBase-root.Mui-focused .MuiOutlinedInput-notchedOutline": {
                borderColor: identityColors.primary,
              },
              "& .MuiInputLabel-root": { color: identityColors.muted },
              "& .MuiInputLabel-root.Mui-focused": { color: identityColors.primary },
              "& .MuiSvgIcon-root": { color: "inherit" },
              "& .MuiChip-root": {
                color: identityColors.muted,
                borderColor: identityColors.border,
                bgcolor: "transparent",
              },
            }}
          >
            <Box
              sx={{
                minHeight: 60,
                display: "flex",
                alignItems: "center",
                justifyContent: railMode ? "center" : "flex-start",
                gap: 1,
                px: railMode ? 1 : 1.25,
                borderBottom: 1,
                borderColor: identityColors.border,
                flexShrink: 0,
              }}
            >
              <Tooltip
                title={railMode ? tx("Expand navigation") : ""}
                placement="right"
                disableHoverListener={!railMode}
              >
                <IconButton
                  aria-label={tx("Toggle navigation")}
                  aria-controls="workspace-navigation"
                  aria-expanded={desktopDrawer ? !sidebarCollapsed : mobileMenuOpen}
                  onClick={() => {
                    if (desktopDrawer) setSidebarCollapsed((collapsed) => !collapsed);
                    else setMobileMenuOpen(false);
                  }}
                  sx={{ color: identityColors.muted, width: 44, height: 44, flexShrink: 0 }}
                >
                  {desktopDrawer ? <MenuRounded /> : <CloseRounded />}
                </IconButton>
              </Tooltip>
              {!railMode ? (
                <Box sx={{ minWidth: 0 }}>
                  <Typography
                    sx={{
                      fontSize: 14,
                      fontWeight: 700,
                      lineHeight: 1.3,
                      letterSpacing: "-.01em",
                      color: identityColors.ink,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {data?.scope.name ?? data?.environments?.tenant ?? tx("Workspace")}
                  </Typography>
                  <Typography
                    component="p"
                    sx={{
                      display: "flex",
                      alignItems: "center",
                      gap: 0.75,
                      fontSize: 12,
                      lineHeight: 1.4,
                      color: identityColors.muted,
                    }}
                  >
                    <Box
                      component="span"
                      aria-hidden="true"
                      sx={{ width: 7, height: 7, borderRadius: "50%", flexShrink: 0, bgcolor: environmentColor }}
                    />
                    <Box
                      component="span"
                      sx={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                    >
                      {currentEnvironment
                        ? currentEnvironment.name === environmentLabel(currentEnvironment.environment)
                          ? environmentLabel(currentEnvironment.environment)
                          : `${currentEnvironment.name}, ${environmentLabel(currentEnvironment.environment)}`
                        : tx("Buyer workspace")}
                    </Box>
                  </Typography>
                </Box>
              ) : null}
            </Box>
            {!railMode ? (
              <Box sx={{ px: 1.5, pt: 1.75, pb: 2, flexShrink: 0 }}>
                <TextField
                  type="search"
                  label={tx("Find a section")}
                  size="small"
                  fullWidth
                  value={search}
                  inputRef={searchRef}
                  onChange={(event) => setSearch(event.target.value)}
                  slotProps={{
                    input: {
                      endAdornment: search ? null : (
                        <Box
                          component="kbd"
                          aria-hidden="true"
                          sx={{
                            px: 0.75,
                            border: `1px solid ${identityColors.border}`,
                            borderRadius: 0.75,
                            fontFamily: "inherit",
                            fontSize: 11,
                            lineHeight: "18px",
                            color: identityColors.muted,
                            bgcolor: identityColors.paper,
                            whiteSpace: "nowrap",
                          }}
                        >
                          {shortcutHint}
                        </Box>
                      ),
                    },
                  }}
                />
              </Box>
            ) : (
              <Box sx={{ pt: 1.25 }} />
            )}
            <Box
              component="nav"
              aria-label={tx("Workspace sections")}
              sx={{
                px: railMode ? 1 : 1.25,
                pb: 1.5,
                display: "flex",
                flex: 1,
                flexDirection: "column",
                gap: 1.75,
                minHeight: 0,
                overflowX: "hidden",
                overflowY: "auto",
                overscrollBehavior: "contain",
              }}
            >
              {visibleGroups.map((group) => (
                <Box
                  component="section"
                  aria-label={tx(group.label)}
                  key={tx(group.label)}
                  sx={{ minWidth: 0, flexShrink: 0 }}
                >
                  {!railMode ? <Typography
                    component="p"
                    sx={{
                      px: 1.25,
                      pb: 0.5,
                      fontSize: 11,
                      letterSpacing: ".08em",
                      lineHeight: 1.5,
                      fontWeight: 700,
                      color: identityColors.muted,
                    }}
                  >
                    {tx(group.label)}
                  </Typography> : null}
                  <Box sx={{ display: "flex", flexDirection: "column", gap: 0.25 }}>
                    {group.sections.map((item) =>
                      submenus[item] ? (
                        renderSubmenu(item)
                      ) : (
                        <Tooltip key={item} title={railMode ? tx(sections[item]) : ""} placement="right" disableHoverListener={!railMode}>
                          <ListItemButton
                            component={Link}
                            href={sectionHref(item)}
                            aria-label={tx(sections[item])}
                            selected={section === item}
                            onClick={() => {
                              setSearch("");
                              setNotice("");
                              setMobileMenuOpen(false);
                            }}
                            sx={{
                              minHeight: 38,
                              width: "100%",
                              flexShrink: 0,
                              borderRadius: 1.5,
                              px: railMode ? 1 : 1.25,
                              justifyContent: railMode ? "center" : "flex-start",
                            }}
                          >
                            <ListItemIcon>{sectionIcons[item]}</ListItemIcon>
                            {!railMode ? <ListItemText
                              primary={tx(sections[item])}
                              sx={{
                                "& .MuiListItemText-primary": {
                                  fontSize: 14,
                                  fontWeight: section === item ? 650 : 500,
                                },
                              }}
                            /> : null}
                          </ListItemButton>
                        </Tooltip>
                      ),
                    )}
                  </Box>
                </Box>
              ))}
              {visibleGroups.length === 0 ? (
                <Typography role="status" variant="body2" sx={{ p: 1.5, color: identityColors.muted }}>
                  {tx("No matching sections.")}
                </Typography>
              ) : null}
            </Box>
            <Box sx={{ p: 1.25, borderTop: 1, borderColor: identityColors.border }}>
              <Tooltip title={railMode ? tx("Account settings") : ""} placement="right" disableHoverListener={!railMode}>
              <ListItemButton
                component={Link}
                href={`/realms/${realm}/console/account`}
                aria-label={railMode ? tx("Account settings") : undefined}
                sx={{ minHeight: railMode ? 48 : 60, borderRadius: 1.5, px: railMode ? 0 : 1.25, justifyContent: railMode ? "center" : "flex-start" }}
              >
                <Avatar
                  sx={{
                    width: 36,
                    height: 36,
                    bgcolor: identityColors.primaryLight,
                    color: identityColors.primary,
                    mr: railMode ? 0 : 1.25,
                  }}
                >
                  <ManageAccountsRounded fontSize="small" />
                </Avatar>
                {!railMode ? <ListItemText
                  primary={tx("Account settings")}
                  secondary={tx("Profile and sign-in")}
                  sx={{
                    "& .MuiListItemText-primary": { fontSize: 13.5, fontWeight: 650 },
                    "& .MuiListItemText-secondary": { fontSize: 12 },
                  }}
                /> : null}
              </ListItemButton>
              </Tooltip>
            </Box>
          </Drawer>
        ) : null}
        <Box
          component="main"
          id="workspace-content"
          tabIndex={-1}
          sx={{
            minWidth: 0,
            width: "100%",
            maxWidth: 1360,
            mx: "auto",
            px: { xs: 2, sm: 3.5, lg: 4.5 },
            pb: 6,
            pt: { xs: 2.5, lg: 3 },
          }}
        >
          <Box
            component="nav"
            aria-label={tx("Breadcrumb")}
            sx={{
              display: "flex",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 0.25,
              mb: 0.75,
              fontSize: 13,
              color: identityColors.muted,
              "& a": { color: "inherit", textDecoration: "none", borderRadius: 0.5 },
              "& a:hover": { color: identityColors.ink, textDecoration: "underline" },
            }}
          >
            <Link href={sectionHref("home")}>
              {data.environments?.workspace_name ?? data.scope.name}
            </Link>
            {breadcrumbParent ? (
              <>
                <NavigateNextRounded aria-hidden="true" sx={{ fontSize: 16 }} />
                <Link href={sectionHref(breadcrumbParent)}>{tx(sections[breadcrumbParent])}</Link>
              </>
            ) : null}
            <NavigateNextRounded aria-hidden="true" sx={{ fontSize: 16 }} />
            <Box component="span" aria-current="page" sx={{ color: identityColors.ink, fontWeight: 600 }}>
              {sectionTitle}
            </Box>
          </Box>
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 2,
              flexWrap: "wrap",
              mb: 2.5,
            }}
          >
            <Typography
              component="h1"
              variant="h2"
              sx={{ fontSize: { xs: "1.5rem", sm: "1.75rem" }, letterSpacing: "-.025em" }}
            >
              {sectionTitle}
            </Typography>
            <Button
              variant="outlined"
              color="inherit"
              onClick={() => void load()}
              type="button"
              startIcon={
                loading ? <CircularProgress size={16} color="inherit" /> : <RefreshRounded fontSize="small" />
              }
              sx={{ minHeight: 40, borderColor: identityColors.border, bgcolor: identityColors.paper }}
            >
              {tx("Refresh")}
            </Button>
          </Box>
          {notice ? (
            <Alert severity="info" role="status" sx={{ mb: 2 }}>
              {tx(notice)}
            </Alert>
          ) : null}
          {/* A refresh keeps the current section mounted, so its dialogs and notices survive. */}
          {loading && !data ? (
            <Paper variant="outlined" role="status" sx={{ p: 2.5, color: identityColors.muted }}>
              {tx("Loading authorized workspace data…")}
            </Paper>
          ) : error?.status === 401 ? (
            <Paper variant="outlined" sx={{ p: 3 }}>
              <Typography variant="h5">{tx("Sign in to your workspace")}</Typography>
              <Button
                component={Link}
                variant="contained"
                sx={{ mt: 2 }}
                href={`/login?${new URLSearchParams({ return_to: `/dashboard?realm=${realm}` })}`}
              >
                {tx("Sign in")}
              </Button>
            </Paper>
          ) : error ? (
            <ErrorState
              severity={error.status === 403 ? "warning" : "error"}
              badge={
                error.status
                  ? `${error.status} · ${error.code.replace(/_/g, " ").toUpperCase()}`
                  : "CONNECTION ERROR"
              }
              title={
                error.status === 403 ? tx("Access not available") : tx("Workspace data could not be loaded")
              }
              message={error.message}
              reference={error.requestId}
              onRetry={error.retryable ? () => void load() : undefined}
              retryLabel={tx("Try again")}
            />
          ) : data && section === "settings" && data.environments ? (
            <WorkspaceEnvironmentSettings
              environments={data.environments}
              currentEnvironment={currentEnvironment}
            />
          ) : data ? (
            <Body
              realm={realm}
              section={section}
              sectionHref={sectionHref}
              data={data}
              choosePlan={choosePlan}
              updateApplication={updateApplication}
              selectedApplication={requestedApplication}
              reload={load}
            />
          ) : null}
        </Box>
      </Box>
    </Box>
  );
}
function Body({
  realm,
  section,
  sectionHref,
  data,
  choosePlan,
  updateApplication,
  selectedApplication,
  reload,
}: {
  realm: string;
  section: Section;
  sectionHref: (target: Section) => string;
  data: Workspace;
  choosePlan: (plan: string) => Promise<void>;
  selectedApplication?: string;
  reload: () => Promise<void>;
  updateApplication: (
    event: FormEvent<HTMLFormElement>,
    app: Application,
    action: ApplicationAction,
  ) => Promise<void>;
}) {
  const tx = useText();

  if (section === "activity") return <Activity realm={realm} />;
  if (section === "authentication") return <AuthenticationSettings realm={realm} />;
  if (section === "security")
    return <SecuritySettings realm={realm} summary={data.summary} sectionHref={sectionHref} />;
  if (section === "branding") return <BrandingManagementPage realm={realm} />;
  if (section === "actions") return <ActionsConsole realm={realm} />;
  if (section === "action-forms") return <FormsConsole realm={realm} />;
  if (section === "action-library") return <ActionsLibrary realm={realm} sectionHref={sectionHref} />;
  if (section === "action-code") return <CodeActionsConsole realm={realm} />;
  if (section === "streams") return <EventStreamsConsole realm={realm} />;
  if (section === "monitoring")
    return (
      <MonitoringConsole
        realm={realm}
        streamsHref={sectionHref("streams")}
        activityHref={sectionHref("activity")}
      />
    );
  if (section === "marketplace")
    return (
      <MarketplaceConsole
        realm={realm}
        authHref={sectionHref("authentication")}
        streamsHref={sectionHref("streams")}
        actionsHref={sectionHref("actions")}
        formsHref={sectionHref("action-forms")}
      />
    );
  if (section === "extensions")
    return (
      <ExtensionsConsole
        realm={realm}
        codeActionsHref={sectionHref("action-code")}
        formsHref={sectionHref("action-forms")}
        brandingHref={sectionHref("branding")}
        actionsHref={sectionHref("actions")}
      />
    );
  if (
    !data.summary &&
    ["home", "applications", "apis", "sso", "application-profile", "billing"].includes(section)
  ) {
    return (
      <Box
        component="section"
        sx={{
          borderRadius: "16px",
          borderWidth: "1px",
          borderStyle: "solid",
          borderColor: identityColors.border,
          backgroundColor: identityColors.paper,
          p: 3,
        }}
      >
        <Box component="h2" sx={{ fontWeight: 600, color: identityColors.ink }}>
          {tx("Workspace owner access required")}
        </Box>
        <Box component="p" sx={{ mt: 1, fontSize: "0.875rem", color: identityColors.muted }}>
          {tx("Contact a workspace owner for access to applications, usage, and subscription controls.")}
        </Box>
      </Box>
    );
  }
  if (section === "home" && data.summary) {
    const summary = data.summary;
    const hasApplication = Boolean(data.applications?.length);
    const steps: { title: string; detail: ReactNode; done?: boolean; action?: ReactNode }[] = [
      {
        title: "Build your integration",
        detail: (
          <Box
            component="ul"
            sx={{ listStyle: "none", m: 0, p: 0, display: "grid", gap: 0.75, color: identityColors.muted }}
          >
            <li>{tx("Review your selected and effective plans.")}</li>
            <li>
              {hasApplication
                ? tx("Application registration complete")
                : tx("Application registration pending")}
            </li>
            <li>{tx("Configure login and verify an authorization code flow with PKCE.")}</li>
          </Box>
        ),
        done: hasApplication,
        action: (
          <Button component={Link} href={sectionHref("applications")} variant="contained" size="small">
            {hasApplication ? tx("View applications") : tx("Create application")}
          </Button>
        ),
      },
      {
        title: "Level up your integration",
        detail: tx(
          "Invite teammates, configure organization membership, and review sign-in and branding requirements.",
        ),
      },
      {
        title: "Take it to production",
        detail: tx(
          "Review security policy, monitoring, and domain verification before using this environment with production data.",
        ),
        action: (
          <Button
            component={Link}
            href={sectionHref("settings")}
            variant="outlined"
            color="inherit"
            size="small"
            sx={{ borderColor: identityColors.border }}
          >
            {tx("View workspace environments")}
          </Button>
        ),
      },
    ];
    return (
      <Box sx={{ display: "grid", gap: 2.5 }}>
        <Box
          sx={{
            display: "grid",
            gap: 2,
            gridTemplateColumns: { xs: "minmax(0, 1fr)", sm: "repeat(2, minmax(0, 1fr))", lg: "repeat(4, minmax(0, 1fr))" },
          }}
        >
          <Metric
            icon={<PeopleAltRounded />}
            label={tx("Monthly active users")}
            value={`${summary.mau} / ${summary.mau_quota.toLocaleString(tx.locale)}`}
            detail={tx("Draft target only; current plans do not enforce this limit")}
          />
          <Metric
            icon={<AppsRounded />}
            label={tx("Applications")}
            value={String(data.applications?.length ?? 0)}
            detail={tx("Registered in this workspace")}
          />
          <Metric
            icon={<ApartmentRounded />}
            label={tx("Organizations")}
            value={String(summary.organizations)}
            detail={tx("Tenant-wide hierarchy count")}
          />
          <Metric
            icon={<ShieldRounded />}
            label={tx("Security events")}
            value={String(summary.recent_security_events)}
            detail={tx("Relevant events in the past 7 days")}
          />
        </Box>
        <Box
          sx={{
            display: "grid",
            gap: 2.5,
            alignItems: "start",
            gridTemplateColumns: { xs: "minmax(0, 1fr)", lg: "minmax(0, 1.55fr) minmax(0, 1fr)" },
          }}
        >
          <Box component="section" sx={panel}>
            <Box component="h2" sx={panelTitle}>
              {tx("Launch checklist")}
            </Box>
            <Box component="p" sx={{ mt: 0.5, mb: 0, fontSize: "0.875rem", color: identityColors.muted }}>
              {hasApplication
                ? tx("Application registered in this workspace.")
                : tx("Start by registering an application in this workspace.")}
            </Box>
            <Box sx={{ mt: 2, "& > details + details": { borderTop: `1px solid ${identityColors.border}` } }}>
              {steps.map((step, index) => (
                <Box
                  component="details"
                  key={step.title}
                  open={index === 0}
                  sx={{
                    "& > summary": { listStyle: "none" },
                    "& > summary::-webkit-details-marker": { display: "none" },
                    "&[open] > summary .chevron": { transform: "rotate(180deg)" },
                  }}
                >
                  <Box
                    component="summary"
                    sx={{
                      display: "flex",
                      alignItems: "center",
                      gap: 1.25,
                      minHeight: 48,
                      cursor: "pointer",
                      borderRadius: 1,
                      fontSize: "0.9375rem",
                      fontWeight: 600,
                      "&:hover": { color: identityColors.primaryDark },
                      "&:focus-visible": { outline: `2px solid ${identityColors.primary}`, outlineOffset: 2 },
                    }}
                  >
                    {step.done ? (
                      <CheckCircleRounded aria-hidden="true" sx={{ fontSize: 20, color: identityColors.success }} />
                    ) : (
                      <RadioButtonUncheckedRounded
                        aria-hidden="true"
                        sx={{ fontSize: 20, color: identityColors.disabled }}
                      />
                    )}
                    <Box component="span" sx={{ flex: 1 }}>
                      {tx(step.title)}
                    </Box>
                    <ExpandMoreRounded
                      aria-hidden="true"
                      className="chevron"
                      sx={{
                        fontSize: 20,
                        color: identityColors.muted,
                        transition: "transform 200ms ease",
                        "@media (prefers-reduced-motion: reduce)": { transition: "none" },
                      }}
                    />
                  </Box>
                  <Box sx={{ pl: 4, pb: 2, fontSize: "0.875rem", lineHeight: 1.6, color: identityColors.muted }}>
                    {step.detail}
                    {step.action ? <Box sx={{ mt: 1.5 }}>{step.action}</Box> : null}
                  </Box>
                </Box>
              ))}
            </Box>
          </Box>
          <Box sx={{ display: "grid", gap: 2.5 }}>
            <Box component="section" sx={panel}>
              <Box sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
                <Box component="h2" sx={{ ...panelTitle, flex: 1 }}>
                  {tx("Current plan · ")}
                  {summary.effective_plan}
                </Box>
                <Chip
                  size="small"
                  label={summary.subscription_state.replaceAll("_", " ")}
                  sx={{
                    textTransform: "capitalize",
                    bgcolor: summary.subscription_state === "active" ? identityColors.successLight : identityColors.warningLight,
                    color: summary.subscription_state === "active" ? identityColors.success : identityColors.warning,
                  }}
                />
              </Box>
              <Box component="p" sx={{ mt: 1, mb: 0, fontSize: "0.875rem", lineHeight: 1.6, color: identityColors.muted }}>
                {tx("Selected plan · ")}
                {summary.selected_plan}
                {tx(". Status · ")}
                {summary.subscription_state.replaceAll("_", " ")}
                {tx(". Plan requests are reviewed manually. Payment collection is unavailable.")}
              </Box>
              <Button
                component={Link}
                href={sectionHref("billing")}
                variant="outlined"
                color="inherit"
                size="small"
                sx={{ mt: 1.5, borderColor: identityColors.border }}
              >
                {tx("View plans and usage")}
              </Button>
            </Box>
            <EnvironmentEndpoints realm={realm} />
          </Box>
        </Box>
      </Box>
    );
  }
  if (section === "applications" && data.summary)
    return (
      <ApplicationsPage
        realm={realm}
        applications={data.applications ?? []}
        summary={data.summary}
        selectedId={selectedApplication}
        listHref={sectionHref("applications")}
        applicationHref={(id) => `${sectionHref("applications")}&${new URLSearchParams({ app: id })}`}
        billingHref={sectionHref("billing")}
        reload={reload}
        controls={(app) => (
          <ApplicationControls
            key={app.revision}
            realm={realm}
            app={app}
            catalog={data.catalog}
            update={updateApplication}
            expanded
          />
        )}
      />
    );
  if (section === "apis")
    return (
      <Box component="div" sx={{ "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2.5 } }}>
        <Box
          component="section"
          sx={{
            borderRadius: "16px",
            borderWidth: "1px",
            borderStyle: "solid",
            borderColor: identityColors.border,
            backgroundColor: identityColors.paper,
            p: 2.5,
            "@media (min-width:600px)": { p: 3 },
          }}
        >
          <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
            {tx("API access")}
          </Box>
          <Box
            component="p"
            sx={{
              mt: 1,
              maxWidth: "48rem",
              fontSize: "0.875rem",
              lineHeight: "1.5rem",
              color: identityColors.muted,
            }}
          >
            {tx(
              "Applications use OAuth authorization code with PKCE to receive user access tokens. This workspace currently models API access through enabled OAuth applications; it does not have a separate API resource-server registry.",
            )}
          </Box>
          <Box
            component="a"
            sx={{
              mt: 2,
              display: "inline-flex",
              minHeight: 44,
              alignItems: "center",
              borderRadius: "8px",
              borderWidth: "1px",
              borderStyle: "solid",
              borderColor: identityColors.border,
              px: 2,
              fontSize: "0.875rem",
              fontWeight: 600,
            }}
            href="/swagger-ui/"
          >
            {tx("Open API documentation")}
          </Box>
        </Box>
        {data.applications?.map((app) => (
          <Box
            component="article"
            key={app.id}
            sx={{
              borderRadius: "16px",
              borderWidth: "1px",
              borderStyle: "solid",
              borderColor: identityColors.border,
              backgroundColor: identityColors.paper,
              p: 2.5,
              "@media (min-width:600px)": { p: 3 },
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
                <Box component="h3" sx={{ fontWeight: 600, color: identityColors.ink }}>
                  {app.name}
                </Box>
                <Box component="p" sx={{ mt: 0.5, fontSize: "0.875rem", color: identityColors.muted }}>
                  {app.enabled ? tx("API token requests enabled") : tx("Disabled · token requests blocked")}{" "}
                  {tx("· ")}
                  {app.scope_assignments.length} {tx("assigned scopes")}
                </Box>
              </div>
              <Box
                component="a"
                href={sectionHref("application-profile")}
                sx={{
                  display: "inline-flex",
                  minHeight: 44,
                  alignItems: "center",
                  borderRadius: "8px",
                  borderWidth: "1px",
                  borderStyle: "solid",
                  borderColor: identityColors.border,
                  px: 2,
                  fontSize: "0.875rem",
                  fontWeight: 600,
                }}
              >
                {tx("Application profile")}
              </Box>
            </Box>
            {app.enabled ? <ApplicationIntegration realm={realm} app={app} /> : null}
          </Box>
        ))}
        {data.applications?.length === 0 ? (
          <Box
            component="section"
            sx={{
              borderRadius: "12px",
              borderWidth: "1px",
              borderStyle: "solid",
              borderColor: identityColors.border,
              backgroundColor: identityColors.paper,
              p: 2.5,
              fontSize: "0.875rem",
              color: identityColors.muted,
            }}
          >
            {tx("Create an application before configuring API token access. ")}
            <Box
              component="a"
              sx={{ fontWeight: 600, color: identityColors.primary, textDecoration: "underline" }}
              href={sectionHref("applications")}
            >
              {tx("Register application")}
            </Box>
          </Box>
        ) : null}
      </Box>
    );
  if (section === "sso")
    return <ConnectionsSettings realm={realm} heading="Single sign-on integrations" />;
  if (section === "application-profile")
    return (
      <Box sx={{ display: "grid", gap: 2.5 }}>
        <Box
          component="section"
          sx={{
            borderRadius: "16px",
            border: `1px solid ${identityColors.border}`,
            backgroundColor: identityColors.paper,
            p: { xs: 2.5, sm: 3 },
            display: "flex",
            flexWrap: "wrap",
            alignItems: "flex-start",
            justifyContent: "space-between",
            gap: 2,
          }}
        >
          <Box sx={{ maxWidth: "48rem", minWidth: 0, flex: "1 1 20rem" }}>
            <Typography component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
              {tx("Application profiles")}
            </Typography>
            <Typography variant="body2" sx={{ mt: 0.5, color: identityColors.muted }}>
              {tx(
                "Edit each application’s callback URLs, logout URLs, and assigned scopes. Rotate secrets or delete applications from their settings.",
              )}
            </Typography>
          </Box>
          <Button
            component={Link}
            href={sectionHref("applications")}
            variant="outlined"
            sx={{ whiteSpace: "nowrap", flexShrink: 0 }}
          >
            {tx("All applications")}
          </Button>
        </Box>

        {data.applications?.length ? (
          <Box sx={{ display: "grid", gap: 2 }}>
            {data.applications.map((app) => (
              <Box
                component="article"
                key={app.id}
                sx={{
                  borderRadius: "16px",
                  border: `1px solid ${identityColors.border}`,
                  backgroundColor: identityColors.paper,
                  p: { xs: 2.5, sm: 3 },
                  display: "grid",
                  gap: 2,
                }}
              >
                <Box
                  sx={{
                    display: "flex",
                    flexWrap: "wrap",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 1.5,
                  }}
                >
                  <Box sx={{ minWidth: 0, flex: "1 1 16rem" }}>
                    <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1 }}>
                      <Typography component="h3" sx={{ fontSize: "1.05rem", fontWeight: 650, color: identityColors.ink }}>
                        {app.name}
                      </Typography>
                      <Chip
                        size="small"
                        variant="outlined"
                        label={tx(app.confidential ? "Confidential" : "Public")}
                      />
                      <Chip
                        size="small"
                        color={app.enabled ? "success" : "warning"}
                        variant={app.enabled ? "filled" : "outlined"}
                        label={tx(app.enabled ? "Enabled" : "Disabled")}
                      />
                    </Box>
                    <Typography
                      variant="caption"
                      sx={{
                        display: "block",
                        mt: 0.5,
                        fontFamily: "var(--font-mono), ui-monospace, monospace",
                        color: identityColors.muted,
                        overflowWrap: "anywhere",
                      }}
                    >
                      {app.client_id}
                    </Typography>
                  </Box>
                  <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1 }}>
                    <Typography variant="caption" sx={{ color: identityColors.muted, mr: 0.5 }}>
                      {app.redirect_uris.length}{" "}
                      {app.redirect_uris.length === 1 ? tx("callback") : tx("callbacks")}
                      {" · "}
                      {app.scope_assignments.length}{" "}
                      {app.scope_assignments.length === 1 ? tx("scope") : tx("scopes")}
                    </Typography>
                    <Button
                      component={Link}
                      href={`${sectionHref("applications")}&${new URLSearchParams({ app: app.id })}`}
                      variant="outlined"
                      size="small"
                    >
                      {tx("Open settings")}
                    </Button>
                  </Box>
                </Box>

                <Divider />

                {app.enabled ? (
                  <ApplicationControls
                    key={app.revision}
                    realm={realm}
                    app={app}
                    catalog={data.catalog}
                    update={updateApplication}
                  />
                ) : (
                  <Alert severity="warning">
                    {tx("This application is disabled. Open its settings to review or delete it.")}
                  </Alert>
                )}
              </Box>
            ))}
          </Box>
        ) : (
          <Box
            component="section"
            sx={{
              borderRadius: "16px",
              border: `1px solid ${identityColors.border}`,
              backgroundColor: identityColors.paper,
              p: 5,
              textAlign: "center",
              display: "grid",
              justifyItems: "center",
              gap: 1.5,
            }}
          >
            <Typography sx={{ color: identityColors.muted }}>
              {tx("No application profiles are available yet.")}
            </Typography>
            <Button component={Link} href={sectionHref("applications")} variant="contained">
              {tx("Register an application")}
            </Button>
          </Box>
        )}
      </Box>
    );
  if (section === "users")
    return (
      <UserManagementPage
        realm={realm}
        rootOrgId={data.scope.organization_id}
        organizations={data.organizations}
        canManage={data.scope.permissions.some((grant) => grant.permission === "admin:users:manage")}
        onReload={reload}
      />
    );
  if (section === "roles")
    return (
      <RolesManagementPage
        realm={realm}
        rootOrgId={data.scope.organization_id}
        organizations={data.organizations}
        users={data.users}
        canManage={data.scope.permissions.some(
          (grant) => grant.permission === "admin:roles:assign" || grant.permission === "admin:realms:manage",
        )}
        onReload={reload}
      />
    );
  if (section === "permissions")
    return (
      <PermissionsManagementPage
        realm={realm}
        canManage={data.scope.permissions.some(
          (grant) => grant.permission === "admin:roles:assign" || grant.permission === "admin:realms:manage",
        )}
      />
    );
  if (section === "organizations")
    return (
      <OrganizationsPage
        realm={realm}
        organizations={data.organizations}
        rootId={data.scope.organization_id}
        canManage={data.scope.permissions.some(
          (grant) => grant.permission === "admin:organizations:manage" && grant.subtree,
        )}
        reload={reload}
        administration={
          <AdministrationLink realm={realm}>{tx("Open organization administration")}</AdministrationLink>
        }
      />
    );
  if (section === "billing" && data.summary) {
    const summary = data.summary;
    const threshold = usageThreshold(summary);
    return (
      <Box component="div" sx={{ "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2.5 } }}>
        <Box
          component="section"
          sx={{
            borderRadius: "16px",
            borderWidth: "1px",
            borderStyle: "solid",
            borderColor: identityColors.border,
            backgroundColor: identityColors.paper,
            p: 2.5,
          }}
        >
          <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
            {tx("Current usage")}
          </Box>
          <Box component="p" sx={{ mt: 1, fontSize: "0.875rem", color: identityColors.muted }}>
            {tx("Effective plan · ")}
            {summary.effective_plan}
            {tx(". Selected plan · ")}
            {summary.selected_plan}
            {tx(".")}
          </Box>
          <Box component="p" sx={{ mt: 1, fontWeight: 600 }}>
            {summary.mau.toLocaleString(tx.locale)} {tx("/ ")}
            {summary.mau_quota.toLocaleString(tx.locale)}{" "}
            {tx("monthly active users · draft target, not enforced")}
          </Box>
          {summary.mau_quota > 0 ? (
            <Box
              component="meter"
              sx={{ mt: 1, height: 2, width: "100%", maxWidth: "32rem" }}
              aria-label={tx("Monthly active user allowance used")}
              min={0}
              max={summary.mau_quota}
              value={Math.min(summary.mau, summary.mau_quota)}
            />
          ) : null}
          {threshold !== null ? (
            <Box component="p" sx={{ mt: 1, fontSize: "0.875rem", color: identityColors.muted }}>
              {tx("Usage has reached ")}
              {threshold}
              {tx("% of the draft plan target. No usage cap is enforced.")}
            </Box>
          ) : null}
        </Box>
        <Box
          component="section"
          sx={{
            borderRadius: "16px",
            borderWidth: "1px",
            borderStyle: "solid",
            borderColor: identityColors.border,
            backgroundColor: identityColors.paper,
            p: 2.5,
          }}
        >
          <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
            {tx("Plans and billing")}
          </Box>
          <Box component="p" sx={{ mt: 0.5, fontSize: "0.875rem", color: identityColors.muted }}>
            {tx(
              "Essentials and Professional use Paddle checkout when the workspace is configured. Access changes only after a verified payment event. Free and Enterprise are recorded as requests for now.",
            )}
          </Box>
          <Box
            component="div"
            sx={{
              mt: 2.5,
              display: "grid",
              gap: 2,
              "@media (min-width:1200px)": { gridTemplateColumns: "repeat(3, minmax(0, 1fr))" },
            }}
          >
            {plans.map((plan) => (
              <Box
                component="article"
                sx={{
                  borderRadius: "12px",
                  borderWidth: "1px",
                  borderStyle: "solid",
                  borderColor: identityColors.border,
                  p: 2.5,
                }}
                key={plan.id}
              >
                <Box component="p" sx={{ fontWeight: 600, color: identityColors.ink }}>
                  {tx(plan.name)}
                </Box>
                <Box
                  component="p"
                  sx={{ mt: 1, fontSize: "1.5rem", fontWeight: 600, color: identityColors.ink }}
                >
                  {plan.quota}
                </Box>
                <Box
                  component="p"
                  sx={{
                    mt: 1.5,
                    minHeight: 6,
                    fontSize: "0.875rem",
                    lineHeight: "1.5rem",
                    color: identityColors.muted,
                  }}
                >
                  {plan.detail}
                </Box>
                <Button
                  sx={{ mt: 2.5, width: "100%" }}
                  onClick={() => void choosePlan(plan.id)}
                  type="button"
                  variant="text"
                >
                  {plan.id === "essentials" || plan.id === "professional"
                    ? `Continue to ${plan.name} checkout`
                    : `Request ${plan.name}`}
                </Button>
              </Box>
            ))}
          </Box>
        </Box>
      </Box>
    );
  }
  return null;
}

function environmentLabel(environment: Environment["environment"]) {
  return { development: "Development", staging: "Stage", uat: "UAT", production: "Production" }[environment];
}

function WorkspaceEnvironmentSettings({
  environments,
  currentEnvironment,
}: {
  environments: Environments;
  currentEnvironment: Environment | undefined;
}) {
  const tx = useText();

  return (
    <Paper variant="outlined" component="section" sx={{ p: { xs: 2.5, sm: 3.5 } }}>
      <Typography component="h2" variant="h5">
        {tx("Workspace environments")}
      </Typography>
      <Typography sx={{ mt: 1, color: "text.secondary" }}>
        {environments.workspace_name} {tx("has ")}
        {environments.environments.length}{" "}
        {tx(
          "configured environments. Choose an environment from the header or add another from workspace settings.",
        )}
      </Typography>
      {currentEnvironment ? (
        <Typography sx={{ mt: 2 }}>
          {tx("Current environment: ")}
          <strong>{tx(environmentLabel(currentEnvironment.environment))}</strong>
        </Typography>
      ) : null}
      <Button component={Link} href={`/workspaces/${environments.workspace_id}`} sx={{ mt: 2 }}>
        {tx("Manage workspace environments")}
      </Button>
    </Paper>
  );
}

/** Redirect, scope, and test-login controls. Secrets and deletion live in the application's settings. */
function ApplicationControls({
  realm,
  app,
  catalog,
  update,
  expanded = false,
}: {
  realm: string;
  catalog: BuyerScope[];
  app: Application;
  update: (event: FormEvent<HTMLFormElement>, app: Application, action: ApplicationAction) => Promise<void>;
  expanded?: boolean;
}) {
  const tx = useText();

  const [pending, setPending] = useState(false);
  const [open, setOpen] = useState(false);
  const submit = async (event: FormEvent<HTMLFormElement>, action: ApplicationAction) => {
    event.preventDefault();
    if (pending) return;
    setPending(true);
    try {
      await update(event, app, action);
    } finally {
      setPending(false);
    }
  };
  const interactive = app.application_type !== "machine_to_machine";
  const cardSx = {
    borderRadius: "16px",
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: identityColors.border,
    backgroundColor: identityColors.paper,
    p: 2.5,
    "@media (min-width:600px)": { p: 3 },
    display: "flex",
    flexDirection: "column",
    gap: 2,
    minWidth: 0,
  } as const;
  const redirectsForm = interactive ? (
    <Box
      component="form"
      onSubmit={(event) => void submit(event, "redirects")}
      sx={{ display: "flex", flexDirection: "column", gap: 2, flex: 1 }}
    >
      <TextField
        label={tx("Callback URLs, one per line")}
        required
        fullWidth
        multiline
        minRows={3}
        name="redirect_uris"
        defaultValue={app.redirect_uris.join("\n")}
      />
      <TextField
        label={tx("Logout URLs, one per line")}
        fullWidth
        multiline
        minRows={2}
        name="post_logout_redirect_uris"
        defaultValue={app.post_logout_redirect_uris.join("\n")}
      />
      <TextField
        label={tx("Back-channel logout URI (HTTPS)")}
        fullWidth
        name="backchannel_logout_uri"
        placeholder="https://rp.example.com/oidc/backchannel-logout"
        defaultValue={app.backchannel_logout_uri ?? ""}
      />
      <Divider sx={{ mt: "auto" }} />
      <Box sx={{ display: "flex", justifyContent: "flex-end" }}>
        <Button type="submit" disabled={pending} variant="contained">
          {tx("Save redirects")}
        </Button>
      </Box>
    </Box>
  ) : null;
  const scopesForm = catalog.length ? (
    <Box
      component="form"
      onSubmit={(event) => void submit(event, "scopes")}
      sx={{ display: "flex", flexDirection: "column", gap: 1.5, flex: 1 }}
    >
      <Typography variant="body2" sx={{ color: identityColors.muted }}>
        {tx("Include openid when assigning scopes. Optional scopes are requested by the application.")}
      </Typography>
      <Box sx={{ display: "grid", gap: 1 }}>
        {catalog.map((scope) => (
          <Box
            key={scope.id}
            sx={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 1.5,
              px: 1.5,
              py: 1,
              borderRadius: "10px",
              border: `1px solid ${identityColors.border}`,
              bgcolor: identityColors.background,
              minWidth: 0,
            }}
          >
            <Typography
              component="span"
              sx={{
                fontFamily: "var(--font-mono), ui-monospace, monospace",
                fontSize: "0.85rem",
                fontWeight: 500,
                color: identityColors.ink,
                overflowWrap: "anywhere",
              }}
            >
              {scope.name}
            </Typography>
            <TextField
              select
              size="small"
              name={scope.id}
              defaultValue={app.scope_assignments.find((item) => item.scope_id === scope.id)?.kind ?? ""}
              slotProps={{ htmlInput: { "aria-label": tx(`Assignment for ${scope.name}`) } }}
              sx={{ minWidth: 148, flexShrink: 0, bgcolor: identityColors.paper }}
            >
              <MenuItem value="">{tx("Unassigned")}</MenuItem>
              <MenuItem value="default">{tx("Default")}</MenuItem>
              <MenuItem value="optional">{tx("Optional")}</MenuItem>
            </TextField>
          </Box>
        ))}
      </Box>
      <Divider sx={{ mt: "auto" }} />
      <Box sx={{ display: "flex", justifyContent: "flex-end" }}>
        <Button type="submit" disabled={pending} variant="contained">
          {tx("Save scopes")}
        </Button>
      </Box>
    </Box>
  ) : (
    <Typography variant="body2" sx={{ color: identityColors.muted }}>
      {tx("This workspace has no configured scope catalog.")}
    </Typography>
  );

  if (expanded) {
    if (!app.enabled) return null;
    return (
      <Box sx={{ display: "grid", gap: 2.5 }}>
        <Box
          sx={{
            display: "grid",
            gap: 2.5,
            alignItems: "stretch",
            gridTemplateColumns: {
              xs: "1fr",
              lg: interactive ? "minmax(0, 1fr) minmax(0, 1fr)" : "1fr",
            },
          }}
        >
          {interactive ? (
            <Box component="section" aria-label={tx("Redirects and logout URLs")} sx={cardSx}>
              <Typography component="h3" sx={{ fontSize: "1rem", fontWeight: 600 }}>
                {tx("Redirects & logout URLs")}
              </Typography>
              {redirectsForm}
            </Box>
          ) : null}
          <Box component="section" aria-label={tx("Scope assignments")} sx={cardSx}>
            <Typography component="h3" sx={{ fontSize: "1rem", fontWeight: 600 }}>
              {tx("Scope assignments")}
            </Typography>
            {scopesForm}
          </Box>
        </Box>
        {interactive ? <ApplicationIntegration realm={realm} app={app} standalone /> : null}
      </Box>
    );
  }

  if (!app.enabled) return null;
  return (
    <Box sx={{ display: "grid", gap: 1.5 }}>
      <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 1 }}>
        <Button
          type="button"
          size="small"
          variant={open ? "outlined" : "text"}
          endIcon={
            <ExpandMoreRounded
              sx={{
                transform: open ? "rotate(180deg)" : "rotate(0deg)",
                transition: "transform 160ms ease",
              }}
            />
          }
          onClick={() => setOpen((current) => !current)}
          aria-expanded={open}
        >
          {open ? tx("Hide profile settings") : tx("Edit redirects & scopes")}
        </Button>
      </Box>
      <Collapse in={open} unmountOnExit>
        <Box sx={{ display: "grid", gap: 2.5, pt: 1 }}>
          <Box
            sx={{
              display: "grid",
              gap: 2.5,
              alignItems: "stretch",
              gridTemplateColumns: {
                xs: "1fr",
                lg: interactive ? "minmax(0, 1fr) minmax(0, 1fr)" : "1fr",
              },
            }}
          >
            {interactive ? (
              <Box
                sx={{
                  borderRadius: "12px",
                  border: `1px solid ${identityColors.border}`,
                  bgcolor: identityColors.background,
                  p: 2,
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                  minWidth: 0,
                }}
              >
                <Typography component="h4" sx={{ fontSize: "0.9375rem", fontWeight: 600 }}>
                  {tx("Redirects & logout URLs")}
                </Typography>
                {redirectsForm}
              </Box>
            ) : null}
            <Box
              sx={{
                borderRadius: "12px",
                border: `1px solid ${identityColors.border}`,
                bgcolor: identityColors.background,
                p: 2,
                display: "flex",
                flexDirection: "column",
                gap: 2,
                minWidth: 0,
              }}
            >
              <Typography component="h4" sx={{ fontSize: "0.9375rem", fontWeight: 600 }}>
                {tx("Scope assignments")}
              </Typography>
              {scopesForm}
            </Box>
          </Box>
          {interactive ? <ApplicationIntegration realm={realm} app={app} /> : null}
        </Box>
      </Collapse>
    </Box>
  );
}

type ActivityEvent = {
  id: string;
  action: string;
  actor_label: string;
  client_ip: string | null;
  user_agent: string | null;
  recorded_at: string;
};
type ActivityOverview = { users: number; applications: number; api_clients: number; connections: number };

function activityAction(action: string) {
  const labels: Record<string, string> = {
    "session.started": "Signed in",
    "session.revoked": "Signed out",
    "credential.changed_by_user": "Password changed",
    "credential.rotated": "Password updated",
    "application.created": "Application created",
    "application.updated": "Application settings updated",
    "application.disabled": "Application disabled",
    "application.deleted": "Application deleted",
    "environment.promoted": "Environment promoted",
    "environment.rolled_back": "Environment rolled back",
  };
  if (labels[action]) return labels[action];
  return action.replace(/[._]+/g, " ").replace(/^\w/, (character) => character.toUpperCase());
}

function activityBrowser(userAgent: string | null) {
  if (!userAgent) return "Not recorded";
  if (/Edg\//i.test(userAgent)) return "Microsoft Edge";
  if (/OPR\//i.test(userAgent)) return "Opera";
  if (/Firefox\//i.test(userAgent)) return "Firefox";
  if (/Chrome\//i.test(userAgent) || /Chromium\//i.test(userAgent)) return "Chrome";
  if (/Safari\//i.test(userAgent)) return "Safari";
  return "Other browser";
}

function activityDevice(userAgent: string | null) {
  if (!userAgent) return "Not recorded";
  if (/iPhone/i.test(userAgent)) return "iPhone";
  if (/iPad/i.test(userAgent)) return "iPad";
  if (/Android/i.test(userAgent)) return /Mobile/i.test(userAgent) ? "Android phone" : "Android device";
  if (/Macintosh|Mac OS X/i.test(userAgent)) return "Mac";
  if (/Windows/i.test(userAgent)) return "Windows PC";
  if (/Linux/i.test(userAgent)) return "Linux device";
  return "Unknown device";
}

function Activity({ realm }: { realm: string }) {
  const tx = useText();

  const [filters, setFilters] = useState({ days: "7", action: "" });
  const [events, setEvents] = useState<ActivityEvent[] | null>(null);
  const [overview, setOverview] = useState<ActivityOverview | null>(null);
  const [overviewError, setOverviewError] = useState("");
  const [analytics, setAnalytics] = useState<ActivityAnalyticsData | null>(null);
  const [analyticsError, setAnalyticsError] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    void api<ActivityOverview>(`/realms/${realm}/buyer-api/activity-summary`, {}, controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) {
          setOverview(result);
          setOverviewError("");
        }
      })
      .catch((caught) => {
        if (!controller.signal.aborted) {
          setOverviewError(
            caught instanceof DashboardError && caught.status === 403
              ? "Workspace totals require tenant-root audit permission."
              : "Workspace totals could not be loaded.",
          );
        }
      });
    return () => controller.abort();
  }, [realm]);
  useEffect(() => {
    const controller = new AbortController();
    // eslint-disable-next-line react-hooks/set-state-in-effect -- existing fetch-on-mount loader; tracked for migration to a data-fetching hook.
    setAnalytics(null);
    setAnalyticsError("");
    void api<ActivityAnalyticsData>(`/realms/${realm}/buyer-api/activity-analytics`, {}, controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) setAnalytics(result);
      })
      .catch((caught) => {
        if (!controller.signal.aborted)
          setAnalyticsError(
            caught instanceof DashboardError && caught.status === 403
              ? "Analytics require workspace audit permission."
              : "Workspace analytics could not be loaded.",
          );
      });
    return () => controller.abort();
  }, [realm]);
  useEffect(() => {
    const controller = new AbortController();
    const query = new URLSearchParams({ days: filters.days });
    if (filters.action) query.set("action", filters.action);
    void api<ActivityEvent[]>(`/realms/${realm}/buyer-api/activity?${query}`, {}, controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) setEvents(result);
      })
      .catch((error) => {
        if (!controller.signal.aborted)
          setError(
            error instanceof DashboardError && error.status === 403
              ? "Viewing activity requires workspace audit permission."
              : "Workspace activity could not be loaded.",
          );
      });
    return () => controller.abort();
  }, [realm, filters]);

  return (
    <Box
      component="section"
      sx={{
        borderRadius: "16px",
        borderWidth: "1px",
        borderStyle: "solid",
        borderColor: identityColors.border,
        backgroundColor: identityColors.paper,
        p: 2.5,
      }}
    >
      <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600 }}>
        {tx("Workspace audit activity")}
      </Box>
      <Box component="p" sx={{ mt: 1, fontSize: "0.875rem", color: identityColors.muted }}>
        {tx(
          "Shows up to 100 events from the selected period. Sign-in records include browser, device, and client IP when available from a trusted proxy.",
        )}
      </Box>
      <Box component="section" aria-label={tx("Workspace totals")} sx={{ mt: 2.5 }}>
        {overviewError ? (
          <Box component="p" role="alert" sx={{ fontSize: "0.875rem", color: identityColors.error }}>
            {overviewError}
          </Box>
        ) : !overview ? (
          <Box component="p" role="status" sx={{ fontSize: "0.875rem", color: identityColors.muted }}>
            {tx("Loading workspace totals…")}
          </Box>
        ) : (
          <Box
            component="div"
            sx={{
              display: "grid",
              gap: 2,
              "@media (min-width:600px)": { gridTemplateColumns: "repeat(2, minmax(0, 1fr))" },
              "@media (min-width:1536px)": { gridTemplateColumns: "repeat(4, minmax(0, 1fr))" },
            }}
          >
            <Metric
              label={tx("Users")}
              value={overview.users.toLocaleString(tx.locale)}
              detail={tx("Directory accounts across this workspace")}
            />
            <Metric
              label={tx("Applications")}
              value={overview.applications.toLocaleString(tx.locale)}
              detail={tx("Registered OAuth applications")}
            />
            <Metric
              label={tx("APIs")}
              value={overview.api_clients.toLocaleString(tx.locale)}
              detail={tx("Enabled applications that can request API tokens")}
            />
            <Metric
              label={tx("Connections")}
              value={overview.connections.toLocaleString(tx.locale)}
              detail={tx("Owner-configured identity providers")}
            />
          </Box>
        )}
      </Box>
      <ActivityAnalytics data={analytics} error={analyticsError} />
      <Box
        component="form"
        sx={{ my: 2, display: "flex", flexWrap: "wrap", alignItems: "flex-end", gap: 1.5 }}
        onSubmit={(event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          setEvents(null);
          setError("");
          setFilters({ days: String(form.get("days")), action: String(form.get("action")).trim() });
        }}
      >
        <TextField select label={tx("Time period")} name="days" defaultValue="7" size="small">
          <MenuItem value="1">{tx("Past day")}</MenuItem>
          <MenuItem value="7">{tx("Past 7 days")}</MenuItem>
          <MenuItem value="30">{tx("Past 30 days")}</MenuItem>
        </TextField>
        <TextField
          label={tx("Exact action")}
          name="action"
          size="small"
          slotProps={{ htmlInput: { maxLength: 100 } }}
          placeholder={tx("application.disabled")}
        />
        <Button type="submit" variant="text">
          {tx("Apply filters")}
        </Button>
      </Box>
      {error ? (
        <Box component="p" role="alert" sx={{ fontSize: "0.875rem", color: identityColors.error }}>
          {tx(error)}
        </Box>
      ) : !events ? (
        <Box component="p" role="status" sx={{ fontSize: "0.875rem", color: identityColors.muted }}>
          {tx("Loading audit activity…")}
        </Box>
      ) : events.length === 0 ? (
        <Box component="p" sx={{ fontSize: "0.875rem", color: identityColors.muted }}>
          {tx("No matching events.")}
        </Box>
      ) : (
        <Box
          component="div"
          role="region"
          aria-label={tx("Recent workspace audit events")}
          tabIndex={0}
          sx={{
            overflowX: "auto",
            borderRadius: "8px",
            borderWidth: "1px",
            borderStyle: "solid",
            borderColor: identityColors.border,
            "&:focus-visible": {
              outlineWidth: "2px",
              outlineStyle: "solid",
              outlineOffset: "2px",
              outlineColor: identityColors.primary,
            },
          }}
        >
          <Box
            component="table"
            sx={{
              width: "100%",
              minWidth: "920px",
              "& > :not(:first-of-type)": { borderTop: `1px solid ${identityColors.border}` },
              borderColor: identityColors.border,
              textAlign: "left",
              fontSize: "0.875rem",
            }}
          >
            <Box
              component="caption"
              sx={{
                position: "absolute",
                width: "1px",
                height: "1px",
                p: 0,
                m: "-1px",
                overflow: "hidden",
                clip: "rect(0, 0, 0, 0)",
                whiteSpace: "nowrap",
                border: 0,
              }}
            >
              {tx("Recent workspace audit events")}
            </Box>
            <Box
              component="thead"
              sx={{
                backgroundColor: identityColors.surface,
                fontSize: "0.75rem",
                fontWeight: 600,
                textTransform: "uppercase",
                letterSpacing: ".025em",
                color: identityColors.ink,
              }}
            >
              <tr>
                <Box component="th" sx={{ px: 2, py: 1.5 }} scope="col">
                  {tx("Event")}
                </Box>
                <Box component="th" sx={{ px: 2, py: 1.5 }} scope="col">
                  {tx("Actor")}
                </Box>
                <Box component="th" sx={{ px: 2, py: 1.5 }} scope="col">
                  {tx("Browser")}
                </Box>
                <Box component="th" sx={{ px: 2, py: 1.5 }} scope="col">
                  {tx("Device")}
                </Box>
                <Box component="th" sx={{ px: 2, py: 1.5 }} scope="col">
                  {tx("IP address")}
                </Box>
                <Box component="th" sx={{ px: 2, py: 1.5 }} scope="col">
                  {tx("Time")}
                </Box>
              </tr>
            </Box>
            <Box
              component="tbody"
              sx={{
                "& > :not(:first-of-type)": { borderTop: `1px solid ${identityColors.border}` },
                borderColor: identityColors.border,
                backgroundColor: identityColors.paper,
              }}
            >
              {events.map((event) => {
                const signIn = event.action === "session.started";
                return (
                  <Box
                    component="tr"
                    key={event.id}
                    data-testid="activity-event"
                    sx={{ verticalAlign: "top", "&:hover": { backgroundColor: identityColors.hover } }}
                  >
                    <Box
                      component="th"
                      sx={{ maxWidth: 28, px: 2, py: 2, fontWeight: 600, color: identityColors.ink }}
                      scope="row"
                    >
                      {tx(activityAction(event.action))}
                    </Box>
                    <Box
                      component="td"
                      sx={{
                        maxWidth: 28,
                        overflowWrap: "break-word",
                        px: 2,
                        py: 2,
                        color: identityColors.ink,
                      }}
                    >
                      {event.actor_label}
                    </Box>
                    <Box component="td" sx={{ px: 2, py: 2, color: identityColors.muted }}>
                      {signIn ? (
                        activityBrowser(event.user_agent)
                      ) : (
                        <span aria-label={tx("Not applicable")}>{tx("—")}</span>
                      )}
                    </Box>
                    <Box component="td" sx={{ px: 2, py: 2, color: identityColors.muted }}>
                      {signIn ? (
                        activityDevice(event.user_agent)
                      ) : (
                        <span aria-label={tx("Not applicable")}>{tx("—")}</span>
                      )}
                    </Box>
                    <Box
                      component="td"
                      sx={{ whiteSpace: "nowrap", px: 2, py: 2, color: identityColors.muted }}
                    >
                      {signIn ? (
                        (event.client_ip ??
                        (event.user_agent ? "Not provided by trusted proxy" : "Not recorded"))
                      ) : (
                        <span aria-label={tx("Not applicable")}>{tx("—")}</span>
                      )}
                    </Box>
                    <Box
                      component="td"
                      sx={{ whiteSpace: "nowrap", px: 2, py: 2, color: identityColors.muted }}
                    >
                      <time dateTime={event.recorded_at}>
                        {new Date(event.recorded_at).toLocaleString(tx.locale, {
                          dateStyle: "medium",
                          timeStyle: "short",
                        })}
                      </time>
                    </Box>
                  </Box>
                );
              })}
            </Box>
          </Box>
        </Box>
      )}
    </Box>
  );
}

function AdministrationLink({ realm, children }: { realm: string; children: string }) {
  return (
    <Box
      component="a"
      href={`/realms/${realm}/console/admin`}
      sx={{
        display: "inline-flex",
        minHeight: 44,
        alignItems: "center",
        fontSize: "0.875rem",
        fontWeight: 600,
        color: identityColors.primary,
        textDecoration: "underline",
      }}
    >
      {children}
    </Box>
  );
}

type AuthenticationPolicy = {
  otp: "conditional" | "required" | "role";
  otp_roles: string[];
  verify_email: boolean;
  terms_required: boolean;
  reset_password_allowed: boolean;
  /** Passwordless sign-in by emailed code or link. */
  passwordless_email: boolean;
};

type AuthenticationRole = { id: string; name: string };

function SecuritySettings({
  realm,
  summary,
  sectionHref,
}: {
  realm: string;
  summary: Summary | null;
  sectionHref: (target: Section) => string;
}) {
  const tx = useText();

  const [policy, setPolicy] = useState<AuthenticationPolicy | null>(null);
  const [roles, setRoles] = useState<AuthenticationRole[] | null>(null);
  const [securityPolicy, setSecurityPolicy] = useState<TenantSecurityPolicy | null>(null);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    void Promise.all([
      api<AuthenticationPolicy>(`/realms/${realm}/buyer-api/authentication-policy`, {}, controller.signal),
      api<AuthenticationRole[]>(`/realms/${realm}/buyer-api/authentication-roles`, {}, controller.signal),
      api<TenantSecurityPolicy>(`/realms/${realm}/buyer-api/security-policy`, {}, controller.signal),
    ])
      .then(([currentPolicy, availableRoles, currentSecurityPolicy]) => {
        setPolicy(currentPolicy);
        setRoles(availableRoles);
        setSecurityPolicy(currentSecurityPolicy);
      })
      .catch((reason: unknown) => {
        if (reason instanceof DOMException && reason.name === "AbortError") return;
        setError(
          reason instanceof DashboardError && reason.status === 403
            ? "Viewing workspace security policy requires authentication-policy access."
            : "Workspace security policy could not be loaded from the identity service.",
        );
      });
    return () => controller.abort();
  }, [realm]);

  if (error)
    return (
      <Box component="p" role="alert" sx={{ color: identityColors.error }}>
        {tx(error)}
      </Box>
    );
  if (!policy || !roles || !securityPolicy) return <p role="status">{tx("Loading security policy…")}</p>;

  const roleNames = policy.otp_roles.map(
    (id) => roles.find((role) => role.id === id)?.name ?? "Unavailable role",
  );
  const mfaStatus =
    policy.otp === "required"
      ? "Required for every user"
      : policy.otp === "role"
        ? roleNames.length
          ? `Required for ${roleNames.join(", ")}`
          : "Role-based requirement needs configuration"
        : "Available to users who enrolled";
  const policyValid =
    securityPolicy.password_min_bytes >= 12 &&
    securityPolicy.password_min_bytes <= 128 &&
    securityPolicy.session_lifetime_minutes >= 5 &&
    securityPolicy.session_lifetime_minutes <= 1440 &&
    securityPolicy.login_max_attempts >= 3 &&
    securityPolicy.login_max_attempts <= 20 &&
    securityPolicy.login_window_minutes >= 1 &&
    securityPolicy.login_window_minutes <= 60 &&
    securityPolicy.login_lockout_minutes >= 1 &&
    securityPolicy.login_lockout_minutes <= 1440 &&
    securityPolicy.password_min_character_classes >= 1 &&
    securityPolicy.password_min_character_classes <= 4 &&
    securityPolicy.password_history >= 0 &&
    securityPolicy.password_history <= 12;

  return (
    <Box component="div" sx={{ "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2.5 } }}>
      <Box
        component="section"
        sx={{
          borderRadius: "16px",
          borderWidth: "1px",
          borderStyle: "solid",
          borderColor: identityColors.border,
          backgroundColor: identityColors.paper,
          p: 2.5,
          "@media (min-width:600px)": { p: 3 },
        }}
      >
        <Box
          component="div"
          sx={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "flex-start",
            justifyContent: "space-between",
            gap: 2,
          }}
        >
          <div>
            <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
              {tx("Workspace security policy")}
            </Box>
            <Box
              component="p"
              sx={{
                mt: 0.5,
                maxWidth: "48rem",
                fontSize: "0.875rem",
                lineHeight: "1.5rem",
                color: identityColors.muted,
              }}
            >
              {tx(
                "These values are enforced by the identity service for every environment in this workspace. Changes are audited.",
              )}
            </Box>
          </div>
          <Box
            component="a"
            href={sectionHref("authentication")}
            sx={{
              display: "inline-flex",
              minHeight: 44,
              alignItems: "center",
              borderRadius: "8px",
              borderWidth: "1px",
              borderStyle: "solid",
              borderColor: identityColors.border,
              px: 2,
              fontSize: "0.875rem",
              fontWeight: 600,
              color: identityColors.primary,
            }}
          >
            {tx("Configure sign-in requirements")}
          </Box>
        </Box>
      </Box>

      <section aria-labelledby="realm-security-heading">
        <Box
          component="h2"
          id="realm-security-heading"
          sx={{ mb: 1.5, fontSize: "1rem", fontWeight: 600, color: identityColors.ink }}
        >
          {tx("Authentication protections")}
        </Box>
        <Box
          component="div"
          sx={{
            display: "grid",
            gap: 2,
            "@media (min-width:600px)": { gridTemplateColumns: "repeat(2, minmax(0, 1fr))" },
          }}
        >
          <SecurityStatus
            label={tx("Multi-factor authentication")}
            value={mfaStatus}
            good={policy.otp !== "conditional"}
          />
          <SecurityStatus
            label={tx("Verified email")}
            value={policy.verify_email ? "Required" : "Not required"}
            good={policy.verify_email}
          />
          <SecurityStatus
            label={tx("Terms acceptance")}
            value={policy.terms_required ? "Required" : "Not required"}
            good={policy.terms_required}
          />
          <SecurityStatus
            label={tx("Password recovery")}
            value={policy.reset_password_allowed ? "Allowed" : "Disabled"}
            good={!policy.reset_password_allowed}
          />
          <SecurityStatus
            label={tx("Recent security events")}
            value={summary ? String(summary.recent_security_events) : "Unavailable"}
            detail={tx(
              summary
                ? "Relevant events recorded in the past 7 days"
                : "Subscription summary permission is unavailable",
            )}
            good={summary !== null}
          />
        </Box>
      </section>

      <Box
        component="form"
        sx={{
          "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2.5 },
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
          if (!policyValid) {
            setError("Correct the security policy values before saving.");
            return;
          }
          setSaving(true);
          setMessage("");
          setError("");
          try {
            await api(`/realms/${realm}/buyer-api/security-policy`, {
              method: "PUT",
              body: JSON.stringify(securityPolicy),
            });
            setMessage("Workspace security policy saved and audited.");
          } catch (reason) {
            setError(
              reason instanceof DashboardError && reason.status === 403
                ? "Updating security policy requires workspace authentication-policy access."
                : "Security policy could not be saved. Check the values and try again.",
            );
          } finally {
            setSaving(false);
          }
        }}
      >
        <div>
          <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
            {tx("Enforced workspace controls")}
          </Box>
          <Box
            component="p"
            sx={{ mt: 0.5, fontSize: "0.875rem", lineHeight: "1.5rem", color: identityColors.muted }}
          >
            {tx(
              "Password length is measured in UTF-8 bytes. Failed password attempts are counted by account; passkey attempts are blocked when that account is locked but do not add to the failure count.",
            )}
          </Box>
        </div>
        <Box
          component="div"
          sx={{
            display: "grid",
            gap: 2,
            "@media (min-width:600px)": { gridTemplateColumns: "repeat(2, minmax(0, 1fr))" },
            "@media (min-width:1536px)": { gridTemplateColumns: "repeat(3, minmax(0, 1fr))" },
          }}
        >
          <TextField
            label={tx("Minimum password length (bytes)")}
            type="number"
            required
            value={securityPolicy.password_min_bytes}
            helperText={tx("12–128 bytes. Existing passwords remain valid until changed.")}
            slotProps={{ htmlInput: { min: 12, max: 128 } }}
            onChange={(event) =>
              setSecurityPolicy((current) =>
                current ? { ...current, password_min_bytes: Number(event.target.value) } : current,
              )
            }
          />
          <TextField
            label={tx("Session lifetime (minutes)")}
            type="number"
            required
            value={securityPolicy.session_lifetime_minutes}
            helperText={tx(
              "5 minutes–24 hours. Lowering it shortens existing sessions; increasing it does not extend them.",
            )}
            slotProps={{ htmlInput: { min: 5, max: 1440 } }}
            onChange={(event) =>
              setSecurityPolicy((current) =>
                current ? { ...current, session_lifetime_minutes: Number(event.target.value) } : current,
              )
            }
          />
          <TextField
            label={tx("Failed logins before lockout")}
            type="number"
            required
            value={securityPolicy.login_max_attempts}
            helperText={tx("3–20 failed attempts.")}
            slotProps={{ htmlInput: { min: 3, max: 20 } }}
            onChange={(event) =>
              setSecurityPolicy((current) =>
                current ? { ...current, login_max_attempts: Number(event.target.value) } : current,
              )
            }
          />
          <TextField
            label={tx("Failed-login window (minutes)")}
            type="number"
            required
            value={securityPolicy.login_window_minutes}
            helperText={tx("1–60 minutes.")}
            slotProps={{ htmlInput: { min: 1, max: 60 } }}
            onChange={(event) =>
              setSecurityPolicy((current) =>
                current ? { ...current, login_window_minutes: Number(event.target.value) } : current,
              )
            }
          />
          <TextField
            label={tx("Lockout duration (minutes)")}
            type="number"
            required
            value={securityPolicy.login_lockout_minutes}
            helperText={tx("1 minute–24 hours.")}
            slotProps={{ htmlInput: { min: 1, max: 1440 } }}
            onChange={(event) =>
              setSecurityPolicy((current) =>
                current ? { ...current, login_lockout_minutes: Number(event.target.value) } : current,
              )
            }
          />
          <TextField
            label={tx("Required character types")}
            type="number"
            required
            value={securityPolicy.password_min_character_classes}
            helperText={tx("1–4 of: lowercase letters, uppercase letters, digits, symbols.")}
            slotProps={{ htmlInput: { min: 1, max: 4 } }}
            onChange={(event) =>
              setSecurityPolicy((current) =>
                current
                  ? { ...current, password_min_character_classes: Number(event.target.value) }
                  : current,
              )
            }
          />
          <TextField
            label={tx("Password history")}
            type="number"
            required
            value={securityPolicy.password_history}
            helperText={tx("0–12. Users cannot reuse their last N passwords. 0 turns history off.")}
            slotProps={{ htmlInput: { min: 0, max: 12 } }}
            onChange={(event) =>
              setSecurityPolicy((current) =>
                current ? { ...current, password_history: Number(event.target.value) } : current,
              )
            }
          />
          <TextField
            select
            label={tx("Breached-password check")}
            value={securityPolicy.breached_password_check}
            helperText={tx(
              "Checks new passwords against Have I Been Pwned. Only the first 5 characters of the password's SHA-1 hash are sent.",
            )}
            onChange={(event) =>
              setSecurityPolicy((current) =>
                current
                  ? {
                      ...current,
                      breached_password_check: event.target
                        .value as TenantSecurityPolicy["breached_password_check"],
                    }
                  : current,
              )
            }
          >
            <MenuItem value="off">{tx("Off")}</MenuItem>
            <MenuItem value="fail_open">{tx("On — allow the password if the check is unavailable")}</MenuItem>
            <MenuItem value="fail_closed">
              {tx("On — refuse the password if the check is unavailable")}
            </MenuItem>
          </TextField>
        </Box>
        <Box
          component="div"
          sx={{
            borderRadius: "12px",
            borderWidth: "1px",
            borderStyle: "solid",
            borderColor: identityColors.warning,
            backgroundColor: identityColors.warningLight,
            p: 2,
            fontSize: "0.875rem",
            lineHeight: "1.5rem",
            color: identityColors.warning,
          }}
        >
          <Box component="h3" sx={{ fontWeight: 600 }}>
            {tx("Protections not available in this deployment")}
          </Box>
          <Box
            component="ul"
            sx={{
              mt: 1,
              listStyleType: "disc",
              "& > :not([hidden]) ~ :not([hidden])": { marginTop: 0.5 },
              pl: 2.5,
            }}
          >
            <li>{tx("Per-IP/global rate limiting and bot challenges")}</li>
            <li>{tx("Adaptive anomaly detection")}</li>
            <li>
              {tx(
                "Configurable OAuth access-token lifetime (API tokens remain bounded by the active session)",
              )}
            </li>
          </Box>
          <Box component="p" sx={{ mt: 1, fontSize: "0.75rem" }}>
            {tx(
              "Account-based lockout is active, but is not a substitute for trusted edge rate limiting or independent security monitoring.",
            )}
          </Box>
        </Box>
        {message ? (
          <Box component="p" role="status" sx={{ fontSize: "0.875rem", color: identityColors.success }}>
            {tx(message)}
          </Box>
        ) : null}
        {error ? (
          <Box component="p" role="alert" sx={{ fontSize: "0.875rem", color: identityColors.error }}>
            {tx(error)}
          </Box>
        ) : null}
        <Button
          disabled={saving || !policyValid}

          type="submit"
          variant="text"
        >
          {saving ? tx("Saving security policy…") : tx("Save security policy")}
        </Button>
      </Box>
    </Box>
  );
}

function SecurityStatus({
  label,
  value,
  detail,
  good,
}: {
  label: string;
  value: string;
  detail?: string;
  good: boolean;
}) {
  const tx = useText();

  return (
    <Box
      component="article"
      sx={{
        borderRadius: "16px",
        borderWidth: "1px",
        borderStyle: "solid",
        borderColor: identityColors.border,
        backgroundColor: identityColors.paper,
        p: 2.5,
        boxShadow: "0 1px 2px 0 rgb(0 0 0 / .05)",
      }}
    >
      <Box component="p" sx={{ fontSize: "0.875rem", fontWeight: 500, color: identityColors.muted }}>
        {tx(label)}
      </Box>
      <Box
        component="p"
        sx={[
          { mt: 1, fontWeight: 600 },
          good ? { color: identityColors.success } : { color: identityColors.ink },
        ]}
      >
        {value}
      </Box>
      {detail ? (
        <Box
          component="p"
          sx={{ mt: 0.5, fontSize: "0.75rem", lineHeight: "1.25rem", color: identityColors.muted }}
        >
          {tx(detail)}
        </Box>
      ) : null}
    </Box>
  );
}

function AuthenticationSettings({ realm }: { realm: string }) {
  const tx = useText();

  const [policy, setPolicy] = useState<AuthenticationPolicy | null>(null);
  const [roles, setRoles] = useState<AuthenticationRole[] | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    void Promise.all([
      api<AuthenticationPolicy>(`/realms/${realm}/buyer-api/authentication-policy`, {}, controller.signal),
      api<AuthenticationRole[]>(`/realms/${realm}/buyer-api/authentication-roles`, {}, controller.signal),
    ])
      .then(([result, availableRoles]) => {
        setPolicy(result);
        setRoles(availableRoles);
      })
      .catch((reason: unknown) => {
        if (reason instanceof DOMException && reason.name === "AbortError") return;
        setError("Authentication policy is unavailable for this workspace.");
      });
    return () => controller.abort();
  }, [realm]);
  if (error)
    return (
      <Box component="p" role="alert" sx={{ color: identityColors.error }}>
        {tx(error)}
      </Box>
    );
  if (!policy || !roles) return <p role="status">{tx("Loading authentication policy…")}</p>;
  const roleIds = new Set(roles.map((role) => role.id));
  const unavailableRoles = policy.otp_roles.filter((roleId) => !roleIds.has(roleId));
  const roleSelectionInvalid =
    policy.otp === "role" && (policy.otp_roles.length === 0 || unavailableRoles.length > 0);
  const policyOptions: {
    key: "verify_email" | "terms_required" | "reset_password_allowed" | "passwordless_email";
    label: string;
    description: string;
  }[] = [
    {
      key: "verify_email",
      label: "Require verified email",
      description: "Prompt users to verify their email address before signing in.",
    },
    {
      key: "terms_required",
      label: "Require terms acceptance",
      description: "Require users to accept workspace terms during sign-in.",
    },
    {
      key: "reset_password_allowed",
      label: "Allow password reset",
      description: "Show self-service password reset links on hosted sign-in pages.",
    },
    {
      key: "passwordless_email",
      label: "Allow sign-in with an emailed code or link",
      description: "Enable one-time email codes and magic links alongside passwords.",
    },
  ];

  return (
    <Box sx={{ display: "grid", gap: 2.5 }}>
      <Box
        component="form"
        sx={{
          display: "grid",
          gap: 2.5,
          borderRadius: "16px",
          border: `1px solid ${identityColors.border}`,
          backgroundColor: identityColors.paper,
          p: { xs: 2.5, sm: 3 },
        }}
        onSubmit={async (event) => {
          event.preventDefault();
          setSaving(true);
          setMessage("");
          setError("");
          try {
            await api(`/realms/${realm}/buyer-api/authentication-policy`, {
              method: "PUT",
              body: JSON.stringify(policy),
            });
            setMessage("Authentication policy saved and audited.");
          } catch {
            setError("Policy update failed. Check workspace permissions and role selection.");
          } finally {
            setSaving(false);
          }
        }}
      >
        <Box>
          <Typography component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
            {tx("Sign-in requirements")}
          </Typography>
          <Typography variant="body2" sx={{ mt: 0.5, color: identityColors.muted }}>
            {tx("These settings are enforced by the workspace authentication flow.")}
          </Typography>
        </Box>

        <Box
          sx={{
            display: "grid",
            gap: 2.5,
            alignItems: "start",
            gridTemplateColumns: { xs: "1fr", lg: "minmax(0, 1fr) minmax(0, 1.35fr)" },
          }}
        >
          <Box sx={{ display: "grid", gap: 2, minWidth: 0 }}>
            <TextField
              select
              fullWidth
              label={tx("Multi-factor authentication")}
              value={policy.otp}
              onChange={(event) =>
                setPolicy({
                  ...policy,
                  otp: event.target.value as AuthenticationPolicy["otp"],
                  otp_roles: event.target.value === "role" ? policy.otp_roles : [],
                })
              }
            >
              <MenuItem value="conditional">{tx("Allow users who enrolled to use MFA")}</MenuItem>
              <MenuItem value="required">{tx("Require MFA for every user")}</MenuItem>
              <MenuItem value="role">{tx("Require MFA for selected roles")}</MenuItem>
            </TextField>

            {policy.otp === "role" ? (
              <Box
                component="fieldset"
                aria-describedby="otp-role-description"
                sx={{
                  m: 0,
                  p: 2,
                  borderRadius: "12px",
                  border: `1px solid ${identityColors.border}`,
                  bgcolor: identityColors.background,
                  display: "grid",
                  gap: 1,
                }}
              >
                <Typography
                  component="legend"
                  sx={{ px: 0.5, fontSize: "0.875rem", fontWeight: 600, color: identityColors.ink }}
                >
                  {tx("Roles that must use multi-factor authentication")}
                </Typography>
                <Typography
                  id="otp-role-description"
                  variant="body2"
                  sx={{ color: identityColors.muted, mb: 0.5 }}
                >
                  {tx("Select at least one tenant role. Members with any selected role must complete MFA.")}
                </Typography>
                <Box sx={{ display: "grid", gap: 0.5 }}>
                  {roles.map((role) => (
                    <FormControlLabel
                      key={role.id}
                      sx={{ m: 0 }}
                      control={
                        <Checkbox
                          size="small"
                          checked={policy.otp_roles.includes(role.id)}
                          onChange={(event) => {
                            const checked = event.target.checked;
                            setPolicy((current) =>
                              current
                                ? {
                                    ...current,
                                    otp_roles: checked
                                      ? [...new Set([...current.otp_roles, role.id])]
                                      : current.otp_roles.filter((roleId) => roleId !== role.id),
                                  }
                                : current,
                            );
                          }}
                        />
                      }
                      label={tx(role.name)}
                    />
                  ))}
                  {unavailableRoles.map((roleId) => (
                    <FormControlLabel
                      key={roleId}
                      sx={{ m: 0, color: identityColors.error }}
                      control={
                        <Checkbox
                          size="small"
                          checked
                          onChange={() =>
                            setPolicy((current) =>
                              current
                                ? { ...current, otp_roles: current.otp_roles.filter((id) => id !== roleId) }
                                : current,
                            )
                          }
                        />
                      }
                      label={tx(`Unavailable role (${roleId}) · remove before saving`)}
                    />
                  ))}
                </Box>
                {roles.length === 0 ? (
                  <Typography variant="body2" sx={{ color: identityColors.muted }}>
                    {tx("No tenant roles are available.")}
                  </Typography>
                ) : null}
                {policy.otp_roles.length === 0 ? (
                  <Alert severity="error" role="alert">
                    {tx("Select at least one role before saving.")}
                  </Alert>
                ) : unavailableRoles.length > 0 ? (
                  <Alert severity="error" role="alert">
                    {tx("Remove unavailable role selections before saving.")}
                  </Alert>
                ) : null}
              </Box>
            ) : null}
          </Box>

          <Box
            sx={{
              display: "grid",
              gap: 1.25,
              gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" },
            }}
          >
            {policyOptions.map((item) => (
              <Box
                key={item.key}
                sx={{
                  p: 1.5,
                  borderRadius: "10px",
                  border: `1px solid ${identityColors.border}`,
                  bgcolor: identityColors.background,
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 0.5,
                }}
              >
                <Checkbox
                  id={`policy-${item.key}`}
                  size="small"
                  checked={policy[item.key]}
                  onChange={(event) => setPolicy({ ...policy, [item.key]: event.target.checked })}
                  sx={{ mt: -0.25, ml: -0.5 }}
                />
                <Box component="label" htmlFor={`policy-${item.key}`} sx={{ cursor: "pointer", minWidth: 0 }}>
                  <Typography sx={{ fontSize: "0.875rem", fontWeight: 600, color: identityColors.ink }}>
                    {tx(item.label)}
                  </Typography>
                  <Typography variant="caption" sx={{ display: "block", mt: 0.25, color: identityColors.muted }}>
                    {tx(item.description)}
                  </Typography>
                </Box>
              </Box>
            ))}
          </Box>
        </Box>

        {message ? (
          <Alert severity="success" role="status" onClose={() => setMessage("")}>
            {tx(message)}
          </Alert>
        ) : null}
        {error ? (
          <Alert severity="error" role="alert" onClose={() => setError("")}>
            {tx(error)}
          </Alert>
        ) : null}

        <Divider />
        <Box sx={{ display: "flex", justifyContent: "flex-end" }}>
          <Button
            disabled={saving || roleSelectionInvalid}
            type="submit"
            variant="contained"
            startIcon={saving ? <CircularProgress size={16} color="inherit" /> : undefined}
          >
            {saving ? tx("Saving…") : tx("Save sign-in policy")}
          </Button>
        </Box>
      </Box>
      <ConnectionsSettings realm={realm} />
    </Box>
  );
}

function ConnectionsSettings({
  realm,
  heading = "Social and OIDC connections",
}: {
  realm: string;
  heading?: string;
}) {
  const tx = useText();

  const [connections, setConnections] = useState<BuyerConnection[]>([]);
  const [applications, setApplications] = useState<Application[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [createError, setCreateError] = useState("");
  const [message, setMessage] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [managedId, setManagedId] = useState<string | null>(null);
  const [provider, setProvider] = useState<ConnectionPreset | "custom">("custom");
  const managedConnection = connections.find((item) => item.id === managedId) ?? null;

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError("");
      try {
        const [nextConnections, nextApplications] = await Promise.all([
          api<BuyerConnection[]>(`/realms/${realm}/buyer-api/connections`, {}, signal),
          api<Application[]>(`/realms/${realm}/buyer-api/applications`, {}, signal),
        ]);
        setConnections(nextConnections);
        setApplications(nextApplications);
      } catch (reason) {
        if (reason instanceof DOMException && reason.name === "AbortError") return;
        setError(
          reason instanceof DashboardError && reason.status === 403
            ? "Connection settings require workspace owner access."
            : "OIDC connections could not be loaded.",
        );
      } finally {
        setLoading(false);
      }
    },
    [realm],
  );
  useEffect(() => {
    const controller = new AbortController();
    // eslint-disable-next-line react-hooks/set-state-in-effect -- existing fetch-on-mount loader; tracked for migration to a data-fetching hook.
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);
  const mutate = async (path: string, options: RequestInit, success: string) => {
    setSaving(true);
    setError("");
    setMessage("");
    try {
      await api(path, options);
      setMessage(success);
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Connection update failed.");
    } finally {
      setSaving(false);
    }
  };
  const openCreateDialog = () => {
    setCreateError("");
    setProvider("custom");
    setCreateOpen(true);
  };
  const closeCreateDialog = () => {
    if (saving) return;
    setCreateError("");
    setCreateOpen(false);
  };
  const providerLabel = (preset: ConnectionPreset | null) => {
    if (!preset) return "Custom OIDC";
    return connectionProviders.find((option) => option.value === preset)?.label ?? preset;
  };

  if (loading) return <p role="status">{tx("Loading authentication connections…")}</p>;
  if (error && !connections.length)
    return (
      <Box
        component="section"
        sx={{
          borderRadius: "16px",
          borderWidth: "1px",
          borderStyle: "solid",
          borderColor: identityColors.border,
          backgroundColor: identityColors.paper,
          p: 2.5,
        }}
      >
        <Box component="p" role="alert" sx={{ color: identityColors.error }}>
          {tx(error)}
        </Box>
      </Box>
    );
  return (
    <Box component="div" sx={{ "& > :not([hidden]) ~ :not([hidden])": { marginTop: 2 } }}>
      <Box
        component="section"
        sx={{
          borderRadius: "16px",
          borderWidth: "1px",
          borderStyle: "solid",
          borderColor: identityColors.border,
          backgroundColor: identityColors.paper,
          p: 2.5,
          "@media (min-width:600px)": { p: 3 },
          display: "flex",
          flexWrap: "wrap",
          alignItems: "flex-start",
          justifyContent: "space-between",
          gap: 2,
        }}
      >
        <Box sx={{ maxWidth: "48rem", minWidth: 0, flex: "1 1 20rem" }}>
          <Box component="h2" sx={{ fontSize: "1.125rem", fontWeight: 600, color: identityColors.ink }}>
            {tx(heading)}
          </Box>
          <Box
            component="p"
            sx={{ mt: 0.5, fontSize: "0.875rem", lineHeight: "1.5rem", color: identityColors.muted }}
          >
            {tx(
              "Connect Google, Microsoft, Apple, LinkedIn, GitHub, Facebook or custom OpenID Connect providers and assign them to applications. Issuers are checked against safe HTTPS discovery, accounts are never linked by email alone, and client secrets are encrypted at rest.",
            )}
          </Box>
        </Box>
        <Button
          type="button"
          variant="contained"
          startIcon={<AddRounded />}
          onClick={openCreateDialog}
          sx={{ whiteSpace: "nowrap", flexShrink: 0 }}
        >
          {tx("Create SSO")}
        </Button>
      </Box>

      {message ? (
        <Alert severity="success" role="status" onClose={() => setMessage("")}>
          {tx(message)}
        </Alert>
      ) : null}
      {error ? (
        <Alert severity="error" role="alert" onClose={() => setError("")}>
          {tx(error)}
        </Alert>
      ) : null}

      <TableContainer
        component={Paper}
        variant="outlined"
        sx={{
          borderRadius: "16px",
          borderColor: identityColors.border,
          backgroundColor: identityColors.paper,
          overflowX: "auto",
        }}
      >
        <Table aria-label={tx("SSO connections")}>
          <TableHead>
            <TableRow>
              <TableCell>{tx("Connection")}</TableCell>
              <TableCell>{tx("Provider")}</TableCell>
              <TableCell>{tx("Issuer & Client ID")}</TableCell>
              <TableCell>{tx("Discovery")}</TableCell>
              <TableCell>{tx("Secret")}</TableCell>
              <TableCell>{tx("Apps")}</TableCell>
              <TableCell>{tx("Status")}</TableCell>
              <TableCell align="right">{tx("Actions")}</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {connections.length ? (
              connections.map((connection) => {
                const assignedCount = connection.application_ids.length;
                const ready =
                  connection.validated && connection.secret_configured && assignedCount > 0;
                return (
                  <TableRow key={connection.id} hover>
                    <TableCell sx={{ minWidth: 160 }}>
                      <Typography sx={{ fontWeight: 600, fontSize: "0.9rem", color: identityColors.ink }}>
                        {connection.display_name}
                      </Typography>
                      <Typography
                        variant="caption"
                        sx={{ fontFamily: "var(--font-mono), ui-monospace, monospace", color: identityColors.muted }}
                      >
                        {connection.alias}
                      </Typography>
                    </TableCell>
                    <TableCell sx={{ whiteSpace: "nowrap" }}>
                      <Chip
                        size="small"
                        variant="outlined"
                        label={tx(providerLabel(connection.preset))}
                      />
                    </TableCell>
                    <TableCell sx={{ minWidth: 200, maxWidth: 320 }}>
                      <Typography variant="body2" sx={{ overflowWrap: "anywhere", color: identityColors.ink }}>
                        {connection.issuer}
                      </Typography>
                      <Typography
                        variant="caption"
                        sx={{ overflowWrap: "anywhere", color: identityColors.muted }}
                      >
                        {connection.client_id}
                      </Typography>
                    </TableCell>
                    <TableCell sx={{ whiteSpace: "nowrap" }}>
                      <Chip
                        size="small"
                        color={connection.validated ? "success" : "default"}
                        variant={connection.validated ? "filled" : "outlined"}
                        label={tx(connection.validated ? "Validated" : "Not validated")}
                      />
                    </TableCell>
                    <TableCell sx={{ whiteSpace: "nowrap" }}>
                      <Chip
                        size="small"
                        color={connection.secret_configured ? "success" : "warning"}
                        variant={connection.secret_configured ? "filled" : "outlined"}
                        label={tx(connection.secret_configured ? "Configured" : "Missing")}
                      />
                    </TableCell>
                    <TableCell sx={{ whiteSpace: "nowrap" }}>
                      <Typography variant="body2" sx={{ color: identityColors.muted }}>
                        {assignedCount} {assignedCount === 1 ? tx("app") : tx("apps")}
                      </Typography>
                    </TableCell>
                    <TableCell sx={{ whiteSpace: "nowrap" }}>
                      <FormControlLabel
                        sx={{ m: 0 }}
                        control={
                          <Checkbox
                            size="small"
                            checked={connection.enabled}
                            disabled={saving || (!connection.enabled && !ready)}
                            onChange={(event) =>
                              void mutate(
                                `/realms/${realm}/buyer-api/connections/${connection.id}`,
                                { method: "PATCH", body: JSON.stringify({ enabled: event.target.checked }) },
                                event.target.checked
                                  ? "Connection enabled."
                                  : "Connection disabled; linked sessions were revoked.",
                              )
                            }
                          />
                        }
                        label={
                          <Typography variant="body2">
                            {tx(connection.enabled ? "Enabled" : "Disabled")}
                          </Typography>
                        }
                      />
                    </TableCell>
                    <TableCell align="right" sx={{ whiteSpace: "nowrap" }}>
                      <Button
                        type="button"
                        size="small"
                        variant="outlined"
                        onClick={() => setManagedId(connection.id)}
                      >
                        {tx("Manage")}
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })
            ) : (
              <TableRow>
                <TableCell colSpan={8} sx={{ py: 5, textAlign: "center" }}>
                  <Typography sx={{ color: identityColors.muted, mb: 1.5 }}>
                    {tx("No SSO connections are configured for this workspace yet.")}
                  </Typography>
                  <Button
                    type="button"
                    variant="outlined"
                    startIcon={<AddRounded />}
                    onClick={openCreateDialog}
                  >
                    {tx("Create SSO")}
                  </Button>
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </TableContainer>

      <Dialog
        open={createOpen}
        onClose={closeCreateDialog}
        fullWidth
        maxWidth="md"
        aria-labelledby="create-sso-title"
      >
        <Box
          component="form"
          onSubmit={async (event) => {
            event.preventDefault();
            const formElement = event.currentTarget;
            const form = new FormData(formElement);
            const secret = String(form.get("client_secret") ?? "");
            setSaving(true);
            setCreateError("");
            setError("");
            setMessage("");
            try {
              const created = await api<BuyerConnection>(`/realms/${realm}/buyer-api/connections`, {
                method: "POST",
                body: JSON.stringify({
                  alias: form.get("alias"),
                  display_name: form.get("display_name"),
                  client_id: form.get("client_id"),
                  ...(provider === "custom" ? { issuer: form.get("issuer") } : { preset: provider }),
                  ...(provider === "microsoft" ? { microsoft_tenant: form.get("microsoft_tenant") } : {}),
                  ...(provider === "apple"
                    ? { apple_team_id: form.get("apple_team_id"), apple_key_id: form.get("apple_key_id") }
                    : {}),
                }),
              });
              await api(`/realms/${realm}/buyer-api/connections/${created.id}/secret`, {
                method: "PUT",
                body: JSON.stringify({ client_secret: secret }),
              });
              formElement.reset();
              setProvider("custom");
              setCreateOpen(false);
              setMessage(
                "Connection created and added to the table. Its secret was encrypted and will not be shown again.",
              );
              await load();
            } catch (reason) {
              setCreateError(
                reason instanceof Error
                  ? reason.message
                  : "Connection creation failed. The connection may exist without a saved secret.",
              );
              await load();
            } finally {
              setSaving(false);
            }
          }}
        >
          <DialogTitle
            id="create-sso-title"
            sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 1 }}
          >
            {tx("Create SSO connection")}
            <IconButton aria-label={tx("Close")} onClick={closeCreateDialog} disabled={saving} size="small">
              <CloseRounded fontSize="small" />
            </IconButton>
          </DialogTitle>
          <DialogContent dividers>
            <Typography variant="body2" sx={{ color: identityColors.muted, mb: 2 }}>
              {tx(
                "New connections start disabled until issuer discovery passes, a secret is configured, and at least one application is assigned.",
              )}
            </Typography>
            {createError ? (
              <Alert severity="error" role="alert" sx={{ mb: 2 }}>
                {tx(createError)}
              </Alert>
            ) : null}
            <Box
              sx={{
                display: "grid",
                gap: 2,
                "@media (min-width:720px)": { gridTemplateColumns: "repeat(2, minmax(0, 1fr))" },
              }}
            >
              <TextField
                label={tx("Connection alias")}
                name="alias"
                required
                autoFocus
                slotProps={{ htmlInput: { minLength: 2, maxLength: 100, pattern: "[A-Za-z0-9_-]+" } }}
              />
              <TextField
                label={tx("Display name")}
                name="display_name"
                required
                slotProps={{ htmlInput: { maxLength: 200 } }}
              />
              <TextField
                select
                label={tx("Provider")}
                value={provider}
                onChange={(event) => setProvider(event.target.value as ConnectionPreset | "custom")}
                helperText={tx(
                  provider === "github" || provider === "facebook"
                    ? "OAuth 2.0 with fixed endpoints. The account is identified by its permanent numeric ID."
                    : provider === "custom"
                      ? "Any OpenID Connect provider with HTTPS discovery."
                      : "OpenID Connect with a fixed issuer and validated discovery.",
                )}
              >
                {connectionProviders.map((option) => (
                  <MenuItem key={option.value} value={option.value}>
                    {tx(option.label)}
                  </MenuItem>
                ))}
              </TextField>
              {provider === "custom" ? (
                <TextField
                  label={tx("OIDC issuer URL")}
                  name="issuer"
                  required
                  type="url"
                  placeholder={tx("https://login.example.com/tenant")}
                />
              ) : null}
              {provider === "microsoft" ? (
                <TextField
                  label={tx("Directory (tenant) ID")}
                  name="microsoft_tenant"
                  required
                  helperText={tx(
                    "The GUID of your Entra tenant. Multi-tenant 'common' sign-in is not supported.",
                  )}
                  slotProps={{
                    htmlInput: { pattern: "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" },
                  }}
                />
              ) : null}
              {provider === "apple" ? (
                <>
                  <TextField
                    label={tx("Apple team ID")}
                    name="apple_team_id"
                    required
                    slotProps={{ htmlInput: { pattern: "[A-Z0-9]{10}" } }}
                  />
                  <TextField
                    label={tx("Apple key ID")}
                    name="apple_key_id"
                    required
                    slotProps={{ htmlInput: { pattern: "[A-Z0-9]{10}" } }}
                  />
                </>
              ) : null}
              <TextField
                label={tx("Client ID")}
                name="client_id"
                required
                slotProps={{ htmlInput: { maxLength: 250 } }}
              />
              <Box sx={{ "@media (min-width:720px)": { gridColumn: "span 2" } }}>
                <TextField
                  label={tx(provider === "apple" ? "Private key (.p8 contents)" : "Client secret")}
                  name="client_secret"
                  type="password"
                  required
                  fullWidth
                  multiline={provider === "apple"}
                  autoComplete="new-password"
                  slotProps={{ htmlInput: { minLength: 16, maxLength: 4096 } }}
                />
                <Typography variant="caption" color="text.secondary">
                  {tx(
                    "Sent once over the same-origin session API, encrypted before database storage, and omitted from list responses and audit events.",
                  )}
                </Typography>
              </Box>
            </Box>
          </DialogContent>
          <DialogActions sx={{ px: 3, py: 2 }}>
            <Button type="button" onClick={closeCreateDialog} disabled={saving}>
              {tx("Cancel")}
            </Button>
            <Button disabled={saving} type="submit" variant="contained">
              {saving ? tx("Saving…") : tx("Create connection")}
            </Button>
          </DialogActions>
        </Box>
      </Dialog>

      <Dialog
        open={Boolean(managedConnection)}
        onClose={() => !saving && setManagedId(null)}
        fullWidth
        maxWidth="md"
        aria-labelledby="manage-sso-title"
      >
        <DialogTitle
          id="manage-sso-title"
          sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 1 }}
        >
          {managedConnection ? managedConnection.display_name : tx("Manage SSO connection")}
          <IconButton
            aria-label={tx("Close")}
            onClick={() => setManagedId(null)}
            disabled={saving}
            size="small"
          >
            <CloseRounded fontSize="small" />
          </IconButton>
        </DialogTitle>
        <DialogContent dividers>
          {message ? (
            <Alert severity="success" role="status" sx={{ mb: 2 }}>
              {tx(message)}
            </Alert>
          ) : null}
          {error ? (
            <Alert severity="error" role="alert" sx={{ mb: 2 }}>
              {tx(error)}
            </Alert>
          ) : null}
          {managedConnection ? (
            <ConnectionCard
              key={managedConnection.id}
              connection={managedConnection}
              applications={applications}
              realm={realm}
              saving={saving}
              mutate={mutate}
            />
          ) : null}
        </DialogContent>
        <DialogActions sx={{ px: 3, py: 2 }}>
          <Button type="button" onClick={() => setManagedId(null)} disabled={saving}>
            {tx("Done")}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}

function ConnectionCard({
  connection,
  applications,
  realm,
  saving,
  mutate,
}: {
  connection: BuyerConnection;
  applications: Application[];
  realm: string;
  saving: boolean;
  mutate: (path: string, options: RequestInit, success: string) => Promise<void>;
}) {
  const tx = useText();

  const assigned = new Set(connection.application_ids);
  const ready = connection.validated && connection.secret_configured && assigned.size > 0;
  return (
    <Box
      component="article"
      sx={{
        borderRadius: "16px",
        borderWidth: "1px",
        borderStyle: "solid",
        borderColor: identityColors.border,
        backgroundColor: identityColors.paper,
        p: 2.5,
        "@media (min-width:600px)": { p: 3 },
      }}
    >
      <Box
        component="div"
        sx={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "flex-start",
          justifyContent: "space-between",
          gap: 1.5,
        }}
      >
        <div>
          <Box component="h3" sx={{ fontWeight: 600, color: identityColors.ink }}>
            {connection.display_name}
          </Box>
          <Box component="p" sx={{ mt: 0.5, fontSize: "0.875rem", color: identityColors.muted }}>
            {connection.alias} {tx("· OIDC · ")}
            {connection.enabled ? tx("Enabled") : tx("Disabled")}
          </Box>
        </div>
        <FormControlLabel
          control={
            <Checkbox
              checked={connection.enabled}
              disabled={saving || (!connection.enabled && !ready)}
              onChange={(event) =>
                void mutate(
                  `/realms/${realm}/buyer-api/connections/${connection.id}`,
                  { method: "PATCH", body: JSON.stringify({ enabled: event.target.checked }) },
                  event.target.checked
                    ? "Connection enabled."
                    : "Connection disabled; linked sessions were revoked.",
                )
              }
            />
          }
          label={tx("Enable connection")}
        />
      </Box>
      <Box
        component="dl"
        sx={{
          mt: 2,
          display: "grid",
          gap: 1.5,
          fontSize: "0.875rem",
          "@media (min-width:600px)": { gridTemplateColumns: "repeat(2, minmax(0, 1fr))" },
        }}
      >
        <div>
          <Box
            component="dt"
            sx={{
              fontSize: "0.75rem",
              fontWeight: 600,
              textTransform: "uppercase",
              letterSpacing: ".025em",
              color: identityColors.muted,
            }}
          >
            {tx("Issuer")}
          </Box>
          <Box component="dd" sx={{ mt: 0.5, overflowWrap: "anywhere" }}>
            {connection.preset
              ? `${connectionProviders.find((option) => option.value === connection.preset)?.label ?? connection.preset} · `
              : ""}
            {connection.issuer}
          </Box>
        </div>
        <div>
          <Box
            component="dt"
            sx={{
              fontSize: "0.75rem",
              fontWeight: 600,
              textTransform: "uppercase",
              letterSpacing: ".025em",
              color: identityColors.muted,
            }}
          >
            {tx("Client ID")}
          </Box>
          <Box component="dd" sx={{ mt: 0.5, overflowWrap: "anywhere" }}>
            {connection.client_id}
          </Box>
        </div>
        <div>
          <Box
            component="dt"
            sx={{
              fontSize: "0.75rem",
              fontWeight: 600,
              textTransform: "uppercase",
              letterSpacing: ".025em",
              color: identityColors.muted,
            }}
          >
            {tx("Discovery")}
          </Box>
          <Box component="dd" sx={{ mt: 0.5 }}>
            {connection.validated ? tx("Validated") : tx("Not validated")}
          </Box>
        </div>
        <div>
          <Box
            component="dt"
            sx={{
              fontSize: "0.75rem",
              fontWeight: 600,
              textTransform: "uppercase",
              letterSpacing: ".025em",
              color: identityColors.muted,
            }}
          >
            {tx("Client secret")}
          </Box>
          <Box component="dd" sx={{ mt: 0.5 }}>
            {connection.secret_configured ? tx("Configured") : tx("Missing")}
          </Box>
        </div>
      </Box>
      {connection.callback_uri ? (
        <Box component="p" sx={{ mt: 1.5, fontSize: "0.875rem" }}>
          {tx("Register this exact callback with the provider: ")}
          <Box component="code" sx={{ overflowWrap: "anywhere", fontSize: "0.75rem" }}>
            {connection.callback_uri}
          </Box>
        </Box>
      ) : (
        <Box component="p" sx={{ mt: 1.5, fontSize: "0.875rem", color: identityColors.muted }}>
          {tx("Set BROWSER_ORIGIN to show the exact broker callback URI.")}
        </Box>
      )}
      <Box component="fieldset" sx={{ mt: 2, "& > :not([hidden]) ~ :not([hidden])": { marginTop: 1 } }}>
        <Box component="legend" sx={{ fontSize: "0.875rem", fontWeight: 600, color: identityColors.ink }}>
          {tx("Applications allowed to use this connection")}
        </Box>
        {applications.map((app) => (
          <FormControlLabel
            key={app.id}
            control={
              <Checkbox
                checked={assigned.has(app.id)}
                onChange={(event) => {
                  const next = new Set(assigned);
                  if (event.target.checked) next.add(app.id);
                  else next.delete(app.id);
                  void mutate(
                    `/realms/${realm}/buyer-api/connections/${connection.id}/applications`,
                    { method: "PUT", body: JSON.stringify({ application_ids: [...next] }) },
                    "Application access saved and audited.",
                  );
                }}
              />
            }
            label={tx(app.client_id)}
          />
        ))}
        {applications.length === 0 ? (
          <Box component="p" sx={{ fontSize: "0.875rem", color: identityColors.muted }}>
            {tx("Create an enabled application before enabling this connection.")}
          </Box>
        ) : null}
      </Box>
      <Box component="div" sx={{ mt: 2, display: "flex", flexWrap: "wrap", gap: 1.5 }}>
        <Button
          type="button"
          disabled={saving}
          onClick={() =>
            void mutate(
              `/realms/${realm}/buyer-api/connections/${connection.id}/validate`,
              { method: "POST" },
              "Provider discovery validated and audited.",
            )
          }
          variant="text"
        >
          {tx("Validate issuer")}
        </Button>
        <Box component="details" sx={{ minWidth: "min(100%,22rem)" }}>
          <Box
            component="summary"
            sx={{
              display: "flex",
              minHeight: 44,
              cursor: "pointer",
              alignItems: "center",
              fontWeight: 600,
              color: identityColors.primary,
            }}
          >
            {tx("Rotate client secret")}
          </Box>
          <Box
            component="form"
            sx={{ mt: 1, display: "flex", flexWrap: "wrap", gap: 1 }}
            onSubmit={(event) => {
              event.preventDefault();
              const formElement = event.currentTarget;
              const secret = String(new FormData(formElement).get("secret") ?? "");
              void mutate(
                `/realms/${realm}/buyer-api/connections/${connection.id}/secret`,
                { method: "PUT", body: JSON.stringify({ client_secret: secret }) },
                "Client secret encrypted and rotated.",
              ).then(() => formElement.reset());
            }}
          >
            <TextField
              id={`connection-secret-${connection.id}`}
              label={tx("New client secret")}
              name="secret"
              type="password"
              required
              autoComplete="new-password"
              slotProps={{ htmlInput: { minLength: 16, maxLength: 4096 } }}
              sx={{ minWidth: 0, flex: "1 1 0%" }}
            />
            <Button type="submit" disabled={saving} variant="text">
              {tx("Save secret")}
            </Button>
          </Box>
          {connection.secret_configured && !connection.enabled ? (
            <Button
              type="button"
              disabled={saving}
              onClick={() =>
                void mutate(
                  `/realms/${realm}/buyer-api/connections/${connection.id}/secret`,
                  { method: "DELETE" },
                  "Connection secret cleared.",
                )
              }
              sx={{ mt: 1 }}
              variant="text"
            >
              {tx("Clear stored secret")}
            </Button>
          ) : null}
        </Box>
      </Box>
      {!ready && !connection.enabled ? (
        <Box component="p" sx={{ mt: 1.5, fontSize: "0.75rem", color: identityColors.muted }}>
          {tx(
            "To enable: validate issuer discovery, configure the client secret, and assign at least one application.",
          )}
        </Box>
      ) : null}
    </Box>
  );
}
