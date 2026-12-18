#!/usr/bin/env node
import readline from "node:readline";
import { IsauthriskApiError, IsauthriskClient } from "../../cli/src/client.mjs";
import { generateIntegration } from "../../cli/src/templates.mjs";

const SERVER_INFO = { name: "isauthrisk-identity", version: "1.0.0" };
const PROTOCOL_VERSION = "2024-11-05";

const TOOLS = [
  {
    name: "isauthrisk_health",
    description: "Check isauthrisk.com Identity API health and connectivity.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "isauthrisk_oidc_discovery",
    description: "Fetch OpenID Connect discovery metadata and JWKS key summary for an isauthrisk.com realm.",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string", description: "Realm ID or slug (defaults to ISAUTHRISK_REALM)" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_get_realm",
    description: "Read realm configuration via the Admin REST API.",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string", description: "Realm ID (defaults to ISAUTHRISK_REALM)" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_list_clients",
    description: "List registered OAuth 2.0 / OIDC clients in an isauthrisk.com realm.",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string", description: "Realm ID (defaults to ISAUTHRISK_REALM)" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_create_client",
    description:
      "Register an OAuth 2.0 / OIDC client in an isauthrisk.com realm with exact redirect URIs (PKCE S256 enforced).",
    inputSchema: {
      type: "object",
      required: ["clientId", "redirectUris"],
      properties: {
        realm: { type: "string", description: "Realm ID (defaults to ISAUTHRISK_REALM)" },
        clientId: { type: "string", description: "Unique OAuth client_id" },
        publicClient: {
          type: "boolean",
          description: "True for SPA/native public clients, false for confidential server apps",
          default: true,
        },
        redirectUris: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
          description: "Exact allowed OAuth redirect URIs (no wildcards)",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_list_users",
    description: "List users in an isauthrisk.com realm.",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_create_user",
    description: "Create a user in an isauthrisk.com realm via the Admin REST API.",
    inputSchema: {
      type: "object",
      required: ["email"],
      properties: {
        realm: { type: "string" },
        email: { type: "string" },
        username: { type: "string" },
        enabled: { type: "boolean", default: true },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_list_groups",
    description: "List groups in an isauthrisk.com realm.",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_list_roles",
    description: "List roles in an isauthrisk.com realm.",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_create_role",
    description: "Create a role in an isauthrisk.com realm.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        realm: { type: "string" },
        name: { type: "string" },
        description: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_create_organization",
    description:
      "Create an N-level organization node inside a tenant and realm (optionally nested under parent_id).",
    inputSchema: {
      type: "object",
      required: ["tenant_id", "name"],
      properties: {
        tenant_id: { type: "string" },
        realm_id: { type: "string" },
        name: { type: "string" },
        parent_id: { type: "string", description: "Optional parent organization UUID for arbitrary-depth nesting" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_list_events",
    description: "List redacted audit events for an isauthrisk.com realm.",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_list_projects",
    description: "List all project workspaces and environments for the signed-in isauthrisk.com user session.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "isauthrisk_create_project",
    description: "Create a new isauthrisk.com project workspace using the signed-in user session.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        name: { type: "string", description: "Project workspace name" },
        realm: { type: "string", description: "Optional realm ID (defaults to active session realm)" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_create_environment",
    description: "Create a new environment (development, stage, uat, production) inside a project workspace.",
    inputSchema: {
      type: "object",
      required: ["workspaceId", "environment"],
      properties: {
        workspaceId: { type: "string", description: "Workspace UUID" },
        environment: { type: "string", enum: ["development", "stage", "uat", "production"] },
        realm: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_project_summary",
    description: "Get workspace summary (plan, MAU, applications, organizations, recent security events).",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_list_applications",
    description: "List OAuth/OIDC applications in the active project environment (user session).",
    inputSchema: {
      type: "object",
      properties: { realm: { type: "string" } },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_create_application",
    description: "Register an application in the active project environment using the signed-in user session.",
    inputSchema: {
      type: "object",
      required: ["name", "application_type"],
      properties: {
        realm: { type: "string" },
        name: { type: "string" },
        application_type: { type: "string", enum: ["spa", "regular_web", "native", "machine_to_machine"] },
        redirect_uris: { type: "array", items: { type: "string" } },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_get_settings",
    description:
      "Read workspace settings (auth, security, branding, domains, connections, hooks, streams, email-provider, email-templates, export) using the signed-in user session.",
    inputSchema: {
      type: "object",
      required: ["section"],
      properties: {
        section: {
          type: "string",
          enum: [
            "auth",
            "security",
            "branding",
            "domains",
            "connections",
            "hooks",
            "streams",
            "email-provider",
            "email-templates",
            "export",
          ],
        },
        realm: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_update_settings",
    description:
      "Update workspace settings (auth, security, branding, email-provider) by merging a patch onto current settings using the signed-in user session.",
    inputSchema: {
      type: "object",
      required: ["section", "patch"],
      properties: {
        section: { type: "string", enum: ["auth", "security", "branding", "email-provider"] },
        patch: { type: "object", description: "Partial settings object to merge and save" },
        realm: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "isauthrisk_generate_integration",
    description:
      "Generate ready-to-use OAuth 2.0 + OIDC PKCE S256 integration code and .env template for nextjs, express, react, python, or rust.",
    inputSchema: {
      type: "object",
      properties: {
        framework: {
          type: "string",
          enum: ["nextjs", "express", "react", "python", "rust"],
          default: "nextjs",
        },
        realm: { type: "string" },
        clientId: { type: "string" },
        redirectUri: { type: "string" },
      },
      additionalProperties: false,
    },
  },
];

const RESOURCES = [
  {
    uri: "isauthrisk://docs/integration-guide",
    name: "isauthrisk.com Developer Integration Guide",
    description: "Quickstart for OAuth 2.0 + OIDC PKCE S256, N-level organizations, and security invariants.",
    mimeType: "text/markdown",
  },
  {
    uri: "isauthrisk://docs/api-endpoints",
    name: "isauthrisk.com API Endpoints Reference",
    description: "OIDC discovery, Admin REST API (/admin/realms/...), SCIM 2.0, SAML 2.0, and operator /v1 routes.",
    mimeType: "text/markdown",
  },
];

const PROMPTS = [
  {
    name: "integrate-isauthrisk",
    description: "Integrate isauthrisk.com OAuth 2.0 + OIDC PKCE S256 authentication into an application.",
    arguments: [
      { name: "framework", description: "Target framework (nextjs, express, react, python, rust)", required: true },
      { name: "realm", description: "isauthrisk.com realm ID", required: false },
    ],
  },
  {
    name: "design-org-hierarchy",
    description: "Design an unlimited-depth multi-tenant organization tree and role inheritance model in isauthrisk.com.",
    arguments: [
      { name: "domain", description: "Customer business domain (e.g. enterprise SaaS, healthcare, retail)", required: true },
    ],
  },
];

function readResource(uri) {
  if (uri === "isauthrisk://docs/integration-guide") {
    return `# isauthrisk.com Identity Integration Guide

## Core Security Invariants
- Always use Authorization Code + PKCE S256 (\`code_challenge_method=S256\`) for interactive apps.
- Register exact redirect URIs; never use wildcards or open redirects.
- Validate \`iss\`, \`aud\`, \`exp\`, and \`nonce\` against the realm JWKS (\`/realms/{realm}/protocol/openid-connect/certs\`).
- Never auto-link federated accounts by email alone; require explicit subject links.
- Never print or commit client secrets, API tokens, or session cookies.

## Quickstart Flow
1. Verify reachability with \`isauthrisk_health\` or \`isauthrisk health\`.
2. Inspect realm endpoints with \`isauthrisk_oidc_discovery\`.
3. Register your application with \`isauthrisk_create_client\`.
4. Scaffold starter code with \`isauthrisk_generate_integration\` or \`isauthrisk init --framework nextjs --write\`.
`;
  }
  if (uri === "isauthrisk://docs/api-endpoints") {
    return `# isauthrisk.com API Endpoints

- Health: \`GET /health\`
- OIDC Discovery: \`GET /realms/{realm}/.well-known/openid-configuration\`
- JWKS: \`GET /realms/{realm}/protocol/openid-connect/certs\`
- Token Endpoint: \`POST /realms/{realm}/protocol/openid-connect/token\`
- UserInfo: \`GET /realms/{realm}/protocol/openid-connect/userinfo\`
- Admin REST API: \`/admin/realms/{realm}/{users,groups,roles,clients,events,admin-permissions}\`
- Account REST API: \`/realms/{realm}/account\`
- SCIM 2.0: \`/scim/v2/Users\`
- OpenAPI / Swagger UI: \`/swagger-ui/\`
`;
  }
  throw new IsauthriskApiError(`Unknown resource URI: ${uri}`, { status: 404, code: "not_found" });
}

async function callTool(name, args = {}) {
  const client = new IsauthriskClient();
  switch (name) {
    case "isauthrisk_health":
      return { ok: true, baseUrl: client.baseUrl, response: await client.health() };
    case "isauthrisk_oidc_discovery": {
      const res = await client.discovery(args.realm);
      return {
        issuer: res.oidc?.issuer,
        authorization_endpoint: res.oidc?.authorization_endpoint,
        token_endpoint: res.oidc?.token_endpoint,
        userinfo_endpoint: res.oidc?.userinfo_endpoint,
        jwks_uri: res.oidc?.jwks_uri,
        jwks_key_count: Array.isArray(res.jwks?.keys) ? res.jwks.keys.length : 0,
      };
    }
    case "isauthrisk_get_realm":
      return client.getRealm(args.realm);
    case "isauthrisk_list_clients":
      return client.listClients(args.realm);
    case "isauthrisk_create_client":
      return client.createRealmClient(args.realm, {
        clientId: args.clientId,
        publicClient: args.publicClient !== false,
        redirectUris: args.redirectUris,
        enabled: true,
      });
    case "isauthrisk_list_users":
      return client.listUsers(args.realm);
    case "isauthrisk_create_user":
      return client.createRealmUser(args.realm, {
        email: args.email,
        username: args.username || args.email,
        enabled: args.enabled !== false,
      });
    case "isauthrisk_list_groups":
      return client.listGroups(args.realm);
    case "isauthrisk_list_roles":
      return client.listRoles(args.realm);
    case "isauthrisk_create_role":
      return client.createRealmRole(args.realm, {
        name: args.name,
        description: args.description || "",
      });
    case "isauthrisk_create_organization":
      return client.createOrganization({
        tenant_id: args.tenant_id,
        realm_id: args.realm_id,
        name: args.name,
        parent_id: args.parent_id,
      });
    case "isauthrisk_list_events":
      return client.listEvents(args.realm);
    case "isauthrisk_list_projects":
      return client.listProjects();
    case "isauthrisk_create_project":
      return client.createProject(args.name, args.realm);
    case "isauthrisk_create_environment":
      return client.createEnvironment(args.workspaceId, args.environment, args.realm);
    case "isauthrisk_project_summary":
      return client.projectSummary(args.realm);
    case "isauthrisk_list_applications":
      return client.listApplications(args.realm);
    case "isauthrisk_create_application":
      return client.createApplication(
        {
          name: args.name,
          application_type: args.application_type,
          redirect_uris: args.redirect_uris || [],
        },
        args.realm,
      );
    case "isauthrisk_get_settings": {
      switch (args.section) {
        case "auth":
          return client.getAuthPolicy(args.realm);
        case "security":
          return client.getSecurityPolicy(args.realm);
        case "branding":
          return client.getBranding(args.realm);
        case "domains":
          return client.listDomains(args.realm);
        case "connections":
          return client.listConnections(args.realm);
        case "hooks":
          return client.listHooks(args.realm);
        case "streams":
          return client.listStreams(args.realm);
        case "email-provider":
          return client.getEmailProvider(args.realm);
        case "email-templates":
          return client.listEmailTemplates(args.realm);
        case "export":
          return client.exportRealm(args.realm);
        default:
          throw new IsauthriskApiError(`Unsupported settings section: ${args.section}`, {
            status: 400,
            code: "invalid_section",
          });
      }
    }
    case "isauthrisk_update_settings": {
      switch (args.section) {
        case "auth":
          return client.updateAuthPolicy(args.patch || {}, args.realm);
        case "security":
          return client.updateSecurityPolicy(args.patch || {}, args.realm);
        case "branding":
          return client.updateBranding(args.patch || {}, args.realm);
        case "email-provider":
          return client.updateEmailProvider(args.patch || {}, args.realm);
        default:
          throw new IsauthriskApiError(`Unsupported updatable settings section: ${args.section}`, {
            status: 400,
            code: "invalid_section",
          });
      }
    }
    case "isauthrisk_generate_integration":
      return generateIntegration({
        framework: args.framework || "nextjs",
        baseUrl: client.baseUrl,
        realm: args.realm || client.realm || "<your-realm-id>",
        clientId: args.clientId || "<your-client-id>",
        redirectUri: args.redirectUri || "http://localhost:3000/api/auth/callback",
      });
    default:
      throw new IsauthriskApiError(`Unknown tool: ${name}`, { status: 404, code: "unknown_tool" });
  }
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function sendResult(id, result) {
  send({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message) {
  send({ jsonrpc: "2.0", id, error: { code, message } });
}

async function handleMessage(msg) {
  if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    if (msg && msg.id !== undefined) sendError(msg.id, -32600, "Invalid JSON-RPC 2.0 request");
    return;
  }

  const { id, method, params = {} } = msg;

  // Notifications have no id and expect no response.
  if (id === undefined) return;

  try {
    switch (method) {
      case "initialize":
        sendResult(id, {
          protocolVersion: PROTOCOL_VERSION,
          serverInfo: SERVER_INFO,
          capabilities: {
            tools: { listChanged: false },
            resources: { listChanged: false },
            prompts: { listChanged: false },
          },
        });
        return;

      case "ping":
        sendResult(id, {});
        return;

      case "tools/list":
        sendResult(id, { tools: TOOLS });
        return;

      case "tools/call": {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        try {
          const data = await callTool(toolName, toolArgs);
          sendResult(id, {
            content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
            isError: false,
          });
        } catch (err) {
          const message =
            err instanceof IsauthriskApiError
              ? `[${err.code}${err.status ? ` · HTTP ${err.status}` : ""}] ${err.message}`
              : err instanceof Error
                ? err.message
                : String(err);
          sendResult(id, {
            content: [{ type: "text", text: message }],
            isError: true,
          });
        }
        return;
      }

      case "resources/list":
        sendResult(id, { resources: RESOURCES });
        return;

      case "resources/read": {
        const uri = params?.uri;
        const text = readResource(uri);
        sendResult(id, {
          contents: [{ uri, mimeType: "text/markdown", text }],
        });
        return;
      }

      case "prompts/list":
        sendResult(id, { prompts: PROMPTS });
        return;

      case "prompts/get": {
        const name = params?.name;
        const args = params?.arguments || {};
        if (name === "integrate-isauthrisk") {
          const fw = args.framework || "nextjs";
          const realm = args.realm || "<your-realm-id>";
          sendResult(id, {
            description: "Step-by-step isauthrisk.com OIDC PKCE S256 integration",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Integrate isauthrisk.com Identity (realm: ${realm}) into this ${fw} project using OAuth 2.0 Authorization Code + PKCE S256. First check health with isauthrisk_health, inspect discovery with isauthrisk_oidc_discovery, register or verify the client with isauthrisk_create_client, and scaffold the integration with isauthrisk_generate_integration.`,
                },
              },
            ],
          });
          return;
        }
        if (name === "design-org-hierarchy") {
          const domain = args.domain || "B2B SaaS";
          sendResult(id, {
            description: "Design N-level organization tree in isauthrisk.com",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Design an unlimited-depth organization hierarchy and delegated role inheritance structure in isauthrisk.com for a ${domain} product. Distinguish local vs subtree role scopes, prevent privilege escalation, and create the organization nodes with isauthrisk_create_organization.`,
                },
              },
            ],
          });
          return;
        }
        sendError(id, -32602, `Unknown prompt: ${name}`);
        return;
      }

      default:
        sendError(id, -32601, `Method not found: ${method}`);
    }
  } catch (err) {
    sendError(id, -32603, err instanceof Error ? err.message : String(err));
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    sendError(null, -32700, "Parse error");
    return;
  }
  void handleMessage(parsed);
});
