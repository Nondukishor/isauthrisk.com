function readCookie(name) {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return "";
}

function setBanner(text, kind = "ok") {
  const el = document.getElementById("banner");
  if (!text) {
    el.className = "callout hidden";
    el.textContent = "";
    return;
  }
  el.className = `callout ${kind}`;
  el.textContent = text;
}

function setOutput(data) {
  document.getElementById("output").textContent = JSON.stringify(data, null, 2);
}

async function apiPost(url, body = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Demo-Csrf": readCookie("isauthrisk_demo_csrf"),
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { ok: res.ok, status: res.status, json };
}

function renderState(state) {
  const form = document.getElementById("config-form");
  const cfg = state.config || {};
  for (const field of [
    "baseUrl",
    "browserUrl",
    "realmId",
    "clientId",
    "authMethod",
    "expectedIssuer",
    "redirectUri",
    "postLogoutRedirectUri",
    "scopes",
  ]) {
    if (form.elements[field]) {
      form.elements[field].value = cfg[field] ?? "";
    }
  }
  form.elements.usePar.checked = Boolean(cfg.usePar);
  form.elements.useDpop.checked = Boolean(cfg.useDpop);
  document.getElementById("secret-status").textContent = cfg.hasClientSecret
    ? "Confidential secret stored in memory"
    : "No secret set (public PKCE client)";

  const badge = document.getElementById("session-badge");
  const summary = document.getElementById("session-summary");
  const checksEl = document.getElementById("id-checks");
  checksEl.replaceChildren();

  if (!state.session) {
    badge.textContent = "Signed out";
    badge.className = "status-pill";
    summary.textContent = "Not signed in yet.";
    document.getElementById("id-claims").textContent = "(none)";
    document.getElementById("userinfo").textContent = "(not fetched)";
  } else {
    const s = state.session;
    badge.textContent = s.idTokenValid ? "Signed in (ID token valid)" : "Signed in (ID token INVALID)";
    badge.className = s.idTokenValid ? "status-pill ok" : "status-pill err";

    const parts = [
      `Token type: ${s.tokenType}`,
      `Scope: ${s.scope}`,
      `PAR: ${s.parUsed ? "yes" : "no"}`,
      `DPoP: ${s.dpopEnabled ? `yes (jkt=${s.dpopJkt})` : "no"}`,
      `Access token: ${s.accessToken ? `${s.accessToken.preview} (sha256:${s.accessToken.sha256_12})` : "none"}`,
      `Refresh token: ${s.refreshToken ? `${s.refreshToken.preview} (sha256:${s.refreshToken.sha256_12})` : "none"}`,
    ];
    summary.textContent = parts.join(" | ");

    for (const check of s.idTokenChecks || []) {
      const li = document.createElement("li");
      li.className = check.ok ? "ok" : "err";
      li.textContent = `${check.ok ? "PASS" : "FAIL"} ${check.name}: ${check.detail}`;
      checksEl.appendChild(li);
    }

    document.getElementById("id-claims").textContent = s.idTokenClaims
      ? JSON.stringify(s.idTokenClaims, null, 2)
      : "(none)";
    document.getElementById("userinfo").textContent = s.userInfo
      ? JSON.stringify(s.userInfo, null, 2)
      : "(not fetched)";
  }

  document.getElementById("bcl-events").textContent =
    state.backchannelEvents && state.backchannelEvents.length > 0
      ? JSON.stringify(state.backchannelEvents, null, 2)
      : "(no events received)";

  const logEl = document.getElementById("activity-log");
  logEl.replaceChildren();
  for (const item of state.activityLog || []) {
    const li = document.createElement("li");
    const tag = document.createElement("span");
    tag.className = `tag ${item.ok ? "ok" : "err"}`;
    tag.textContent = item.flow;
    const text = document.createElement("span");
    text.textContent = `${item.detail} (${item.at.slice(11, 19)})`;
    li.append(tag, text);
    logEl.appendChild(li);
  }
}

async function refreshState() {
  const res = await fetch("/api/state");
  if (!res.ok) return;
  const state = await res.json();
  renderState(state);
}

async function runAction(label, path, body = {}) {
  setBanner(`Running ${label}...`, "ok");
  const { ok, status, json } = await apiPost(path, body);
  setOutput(json);
  setBanner(`${label}: HTTP ${status}`, ok ? "ok" : "err");
  await refreshState();
  return { ok, status, json };
}

document.getElementById("config-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.currentTarget.elements;
  const body = {
    baseUrl: f.baseUrl.value,
    browserUrl: f.browserUrl.value,
    realmId: f.realmId.value,
    clientId: f.clientId.value,
    authMethod: f.authMethod.value,
    expectedIssuer: f.expectedIssuer.value,
    redirectUri: f.redirectUri.value,
    postLogoutRedirectUri: f.postLogoutRedirectUri.value,
    scopes: f.scopes.value,
    usePar: f.usePar.checked,
    useDpop: f.useDpop.checked,
  };
  if (f.clientSecret.value) {
    body.clientSecret = f.clientSecret.value;
    f.clientSecret.value = "";
  }
  await runAction("Save config", "/api/config", body);
});

document.getElementById("btn-clear-secret").addEventListener("click", () =>
  runAction("Clear secret", "/api/config", { clearClientSecret: true }),
);
document.getElementById("btn-discovery").addEventListener("click", () =>
  runAction("Discovery & JWKS", "/api/check/discovery"),
);
document.getElementById("btn-userinfo").addEventListener("click", () =>
  runAction("UserInfo", "/api/check/userinfo"),
);
document.getElementById("btn-refresh").addEventListener("click", () =>
  runAction("Refresh token", "/api/check/refresh"),
);
document.getElementById("btn-introspect-access").addEventListener("click", () =>
  runAction("Introspect access token", "/api/check/introspect", { tokenKind: "access" }),
);
document.getElementById("btn-introspect-refresh").addEventListener("click", () =>
  runAction("Introspect refresh token", "/api/check/introspect", { tokenKind: "refresh" }),
);
document.getElementById("btn-revoke-access").addEventListener("click", () =>
  runAction("Revoke access token", "/api/check/revoke", { tokenKind: "access" }),
);
document.getElementById("btn-revoke-refresh").addEventListener("click", () =>
  runAction("Revoke refresh token", "/api/check/revoke", { tokenKind: "refresh" }),
);
document.getElementById("btn-client-creds").addEventListener("click", () =>
  runAction("Client credentials", "/api/check/client-credentials"),
);
document.getElementById("btn-clear-session").addEventListener("click", () =>
  runAction("Clear local session", "/api/session/clear"),
);

document.getElementById("btn-device-start").addEventListener("click", async () => {
  const { ok, json } = await runAction("Device authorization start", "/api/device/start");
  const box = document.getElementById("device-box");
  box.replaceChildren();
  if (!ok) {
    box.className = "callout hidden";
    return;
  }
  box.className = "callout ok";
  const p = document.createElement("div");
  p.textContent = `User code: ${json.userCode} (poll interval: ${json.interval}s)`;
  box.appendChild(p);
  if (json.verificationUriComplete) {
    try {
      const parsed = new URL(json.verificationUriComplete);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        const a = document.createElement("a");
        a.href = parsed.toString();
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = `Open verification page: ${parsed.toString()}`;
        box.appendChild(a);
      }
    } catch {
      // Ignore malformed URI
    }
  }
});

document.getElementById("btn-device-poll").addEventListener("click", () =>
  runAction("Device token poll", "/api/device/poll"),
);

const params = new URLSearchParams(window.location.search);
if (params.has("auth_error")) {
  setBanner(`Authorization failed: ${params.get("auth_error")}`, "err");
}
refreshState();
