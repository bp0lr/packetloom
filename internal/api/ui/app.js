// Packetloom web panel: live metrics and captured request navigation.
// No dependencies or build step: it consumes the same REST API as agents using
// the token stored in localStorage. Captured traffic is untrusted content and is
// always inserted as text nodes (never innerHTML).
"use strict";

const TOKEN_KEY = "packetloom.token";
const PAGE = 100;
const BODY_VIEW_MAX = 512 * 1024;
const FILTER_DELAY_MS = 1000;

const numberFmt = new Intl.NumberFormat("en-US");
const timeFmt = new Intl.DateTimeFormat("en-US", {
  hour12: false,
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});
const dateTimeFmt = new Intl.DateTimeFormat("en-US", {
  dateStyle: "medium",
  timeStyle: "medium",
  hour12: false,
});

const state = {
  token: "",
  auth: true,
  features: new Set(["core", "search"]),
  session: null, // null = all sessions
  filters: {},
  items: [],
  ids: new Set(),
  cursor: "",
  maxSeq: 0,
  searching: false,
  selected: "",
  sessions: [],
  lastTotal: null,
  lastTotalAt: 0,
  canRaw: true,
  auto: false,
  loading: false,
  generation: 0,
};

const $ = (id) => document.getElementById(id);

function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

function storageGet() {
  try { return localStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; }
}
function storageSet(v) {
  try { v ? localStorage.setItem(TOKEN_KEY, v) : localStorage.removeItem(TOKEN_KEY); } catch { /* no storage */ }
}

class APIError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function api(path, { raw = false, method = "GET", body = undefined } = {}) {
  const headers = {};
  if (state.token) headers.Authorization = "Bearer " + state.token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401 && state.auth) {
    logout("Invalid or expired token.");
    throw new APIError(401, "unauthorized");
  }
  if (!res.ok) {
    let msg = res.status + " " + res.statusText;
    try {
      const j = await res.json();
      msg = (j.error && (j.error.message || j.error.code)) || j.message || msg;
    } catch { /* non-JSON body */ }
    throw new APIError(res.status, msg);
  }
  return raw ? res : res.json();
}

function qs(params) {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") u.set(k, v);
  const s = u.toString();
  return s ? "?" + s : "";
}

// ---------- formatting ----------
function fmtBytes(n) {
  if (!n) return "0";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(n < 10 ? 1 : 0) : n) + " " + u[i];
}
function fmtNum(n) { return numberFmt.format(Number(n || 0)); }
function fmtTime(iso) {
  const d = new Date(iso);
  return isNaN(d) ? "" : timeFmt.format(d);
}
function fmtDateTime(iso) {
  const d = new Date(iso);
  return isNaN(d) ? "" : dateTimeFmt.format(d);
}
function fmtAgo(iso) {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return Math.round(s) + "s";
  if (s < 3600) return Math.round(s / 60) + "m";
  if (s < 86400) return Math.round(s / 3600) + "h";
  return Math.round(s / 86400) + "d";
}
function statusClass(st) { return st ? "s" + String(st)[0] : "serr"; }
function methodClass(method) {
  const name = String(method || "").toLowerCase().replace(/[^a-z]/g, "");
  return name ? " m-" + name : "";
}

// ---------- login ----------
function featureEnabled(name) { return state.features.has(name); }

async function boot() {
  let caps;
  try {
    const res = await fetch("/v1/capabilities", { cache: "no-store" });
    if (!res.ok) throw new Error("capabilities " + res.status);
    caps = await res.json();
  } catch (e) {
    showLogin("Could not load capabilities: " + (e.message || "network error"));
    return;
  }
  state.auth = !!caps.auth;
  state.features = new Set(caps.features || []);
  $("access-badge").hidden = state.auth;
  if (!state.auth) {
    state.token = "";
    $("logout").hidden = true;
    return start("");
  }
  const saved = storageGet();
  if (saved) start(saved); else showLogin("");
}

function showLogin(msg) {
  $("app").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = msg || "";
  $("login-token").focus();
}
function logout(msg) {
  if (state.auto && msg) {
    // The server restarted and the panel token changed: request a new one.
    stopTimers();
    setTimeout(boot, 1000);
    return;
  }
  state.token = "";
  storageSet("");
  stopTimers();
  showLogin(msg);
}

async function start(token) {
  state.token = state.auth ? token : "";
  try {
    await api("/v1/status");
  } catch (e) {
    if (state.auth && e.status !== 401) showLogin("Could not connect: " + e.message);
    return;
  }
  if (state.auth) storageSet(state.token);
  $("login").hidden = true;
  $("app").hidden = false;
  if (!featureEnabled("search")) {
    const wrap = $("filter-q")?.closest(".filter-search");
    if (wrap) wrap.hidden = true;
  }
  $("connect-agent-btn").hidden = !(state.auth && featureEnabled("connect_agent"));
  readFilters();
  refreshStats();
  reloadList();
  startTimers();
}

// ---------- connect agent ----------
function connectConfigSnippet(token) {
  const host = location.hostname || "127.0.0.1";
  const apiPort = location.port || "18081";
  const proxyPort = $("agent-proxy-port").value.trim() || "8888";
  const apiBase = location.protocol + "//" + location.host;
  const agent = $("agent-name").value.trim() || "agent-1";
  const scheme = featureEnabled("tls") ? "https" : "http";
  const proxy = scheme + "://" + agent + ":" + token + "@" + host + ":" + proxyPort;
  return [
    "PACKETLOOM_API_URL=" + apiBase,
    "PACKETLOOM_MCP_URL=" + apiBase + "/mcp",
    "PACKETLOOM_TOKEN=" + token,
    "PACKETLOOM_CA_URL=" + apiBase + "/cert/download",
    "HTTP_PROXY=" + proxy,
    "HTTPS_PROXY=" + proxy,
    "NO_PROXY=localhost,127.0.0.1,packetloom",
    "API_PORT=" + apiPort,
  ].join("\n") + "\n";
}

function wireConnectAgent() {
  const dialog = $("connect-agent-dialog");
  async function refreshAgentTokens() {
    const list = $("agent-token-list");
    list.replaceChildren(el("li", null, el("span", { class: "muted", text: "Loading…" })));
    try {
      const res = await api("/v1/admin/tokens");
      const items = res.items || [];
      if (!items.length) {
        list.replaceChildren(el("li", null, el("span", { class: "muted", text: "No dynamic tokens yet." })));
        return;
      }
      list.replaceChildren(...items.map((t) => {
        const perms = (t.permissions || []).join(", ");
        const revoked = !!t.revoked_at;
        const status = revoked
          ? " · revoked " + fmtDateTime(t.revoked_at)
          : (t.expires_at ? " · expires " + fmtDateTime(t.expires_at) : "");
        const action = revoked
          ? el("span", { class: "muted", text: "Revoked" })
          : el("button", {
              class: "ghost small", type: "button", text: "Revoke",
              onclick: async () => {
                try {
                  await api("/v1/admin/tokens/" + encodeURIComponent(t.id), { method: "DELETE" });
                  await refreshAgentTokens();
                } catch (e) {
                  $("connect-agent-error").textContent = e.message || "Could not revoke token.";
                }
              },
            });
        return el("li", null,
          el("span", { text: t.agent_id + " · " + perms + status }),
          action);
      }));
    } catch (e) {
      list.replaceChildren(el("li", null, el("span", { class: "error", text: e.message || "Could not list tokens." })));
    }
  }
  $("refresh-agent-tokens").addEventListener("click", refreshAgentTokens);
  $("connect-agent-btn").addEventListener("click", () => {
    $("connect-agent-error").textContent = "";
    $("connect-agent-result").hidden = true;
    dialog.showModal();
    $("agent-name").focus();
    refreshAgentTokens();
  });
  $("connect-agent-close").addEventListener("click", () => dialog.close());
  $("connect-agent-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("connect-agent-error").textContent = "";
    const permissions = [];
    if ($("perm-capture").checked) permissions.push("capture");
    if ($("perm-read").checked) permissions.push("read");
    if ($("perm-raw").checked) permissions.push("raw");
    if ($("perm-active").checked) permissions.push("active");
    if (!permissions.length) {
      $("connect-agent-error").textContent = "Select at least one permission.";
      return;
    }
    try {
      const issued = await api("/v1/admin/tokens", {
        method: "POST",
        body: {
          agent_id: $("agent-name").value.trim() || "agent-1",
          permissions,
          ttl_seconds: Number($("agent-ttl").value),
        },
      });
      $("agent-token-out").value = issued.token;
      $("agent-config-out").value = connectConfigSnippet(issued.token);
      $("connect-agent-result").hidden = false;
      refreshAgentTokens();
      $("copy-agent-config").onclick = () => copyText($("agent-config-out").value);
      $("download-agent-config").onclick = () => {
        const blob = new Blob([$("agent-config-out").value], { type: "text/plain" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = ($("agent-name").value.trim() || "agent-1") + ".env";
        a.click();
        URL.revokeObjectURL(a.href);
      };
    } catch (err) {
      $("connect-agent-error").textContent = err.message || "Could not create token.";
    }
  });
}

// ---------- metrics and sessions ----------
function stat(label, value, cls) {
  return el("div", { class: "stat " + (cls || "") }, el("b", { text: value }), el("span", { text: label }));
}

async function refreshStats() {
  let st, sessions;
  try {
    [st, sessions] = await Promise.all([api("/v1/status"), api("/v1/sessions")]);
  } catch { return; }
  state.sessions = sessions.items || [];
  const total = state.sessions.reduce((a, s) => a + s.captures, 0);
  const now = Date.now();
  let rate = "–";
  if (state.lastTotal !== null && now > state.lastTotalAt) {
    rate = (Math.max(0, total - state.lastTotal) / ((now - state.lastTotalAt) / 1000)).toFixed(1);
  }
  state.lastTotal = total;
  state.lastTotalAt = now;

  const quota = st.quota_bytes ? Math.round(100 * (st.db_bytes + st.wal_bytes + st.blob_bytes) / st.quota_bytes) + "%" : "Unlimited";
  const inflight = st.max_concurrent_captures
    ? st.inflight_captures + "/" + st.max_concurrent_captures
    : st.inflight_captures + " (unlimited)";
  const stats = [
    stat("Status", st.ready ? "Ready" : (st.degraded || "Not ready"), st.ready ? "ok" : "bad"),
    stat("Requests/s", rate),
    stat("Captures", fmtNum(total)),
    stat("In flight", inflight, st.admission_waiting ? "warn" : ""),
    stat("Rejected", fmtNum(st.admission_rejected_total), st.admission_rejected_total ? "bad" : ""),
    stat("Sessions", fmtNum(state.sessions.filter((s) => s.session).length)),
    stat("DB + WAL", fmtBytes(st.db_bytes + st.wal_bytes)),
    stat("Blobs", fmtBytes(st.blob_bytes)),
  ];
  if (featureEnabled("search")) {
    stats.push(stat("Search index", fmtBytes(st.fts_bytes) + (st.search_index_lag > 0 ? " (lag " + st.search_index_lag + ")" : "")));
  }
  stats.push(stat("Quota", quota));
  $("stats").replaceChildren(...stats);
  renderSessions();
}

function renderSessions() {
  const f = $("session-filter").value.trim().toLowerCase();
  const total = state.sessions.reduce((a, s) => a + s.captures, 0);
  const items = [
    sessionItem(null, "All sessions", fmtNum(total) + " requests"),
  ];
  for (const s of state.sessions) {
    if (!s.session) continue;
    if (f && !s.session.toLowerCase().includes(f)) continue;
    const meta = fmtNum(s.captures) + " requests · " + s.hosts + " hosts" +
      (s.errors ? " · " + fmtNum(s.errors) + " errors" : "") +
      (s.replays ? " · " + fmtNum(s.replays) + " replays" : "") +
      " · " + fmtAgo(s.last_seen) + " ago";
    items.push(sessionItem(s.session, s.session, meta));
  }
  const unlabeled = state.sessions.find((s) => !s.session);
  if (unlabeled) {
    items.push(el("li", null, el("div", { class: "session-static" },
      fmtNum(unlabeled.captures) + " requests without a session (included in All sessions)")));
  }
  $("session-list").replaceChildren(...items);
}

function sessionItem(id, name, meta) {
  const active = state.session === id;
  return el("li", null, el("button", {
    type: "button",
    class: "session-btn" + (active ? " sel" : ""),
    "aria-current": active ? "true" : null,
    onclick: () => {
      flushPendingFilters();
      state.session = id;
      renderSessions();
      reloadList();
    },
  },
    el("span", { class: "name", text: name }),
    el("span", { class: "meta", text: meta })));
}

// ---------- capture list ----------
let filterTimer = 0;

function setFilterStatus(text) {
  $("filter-status-label").textContent = text;
}

function readFilters() {
  const fd = new FormData($("filters"));
  const next = {};
  for (const [k, v] of fd.entries()) next[k] = String(v).trim();
  if (!featureEnabled("search")) next.q = "";
  state.filters = next;
  state.searching = !!(next.q && featureEnabled("search"));
}

function applyFilters() {
  if (filterTimer) {
    clearTimeout(filterTimer);
    filterTimer = 0;
  }
  readFilters();
  setFilterStatus("Updating…");
  reloadList();
}

function flushPendingFilters() {
  if (filterTimer) {
    clearTimeout(filterTimer);
    filterTimer = 0;
  }
  readFilters();
}

function scheduleFilters() {
  clearTimeout(filterTimer);
  setFilterStatus("Waiting for typing to pause…");
  filterTimer = setTimeout(() => {
    filterTimer = 0;
    applyFilters();
  }, FILTER_DELAY_MS);
}

function listParams(cursor) {
  const f = state.filters;
  if (state.searching) {
    return "/v1/search" + qs({ q: f.q, session: state.session, host: f.host, limit: PAGE, cursor });
  }
  return "/v1/captures" + qs({
    view: "compact", limit: PAGE, cursor, session: state.session,
    host: f.host, path_prefix: f.path_prefix, method: f.method, status_class: f.status_class,
  });
}

// Normalize compact captures and search results into one common row shape.
function toRow(it) {
  return {
    id: it.id || it.capture_id, seq: it.seq || 0, started_at: it.started_at, method: it.method,
    url: it.url, status: it.status, mime: it.mime || "", bytes: it.resp_bytes || 0,
    session: it.session, replay_of: it.replay_of, snippet: it.snippet, field: it.match_field,
    state: it.state,
  };
}

function showEmpty(title, hint) {
  $("empty-title").textContent = title;
  $("empty-hint").textContent = hint;
  $("empty-state").hidden = false;
}

function updateSummary() {
  const n = state.items.length;
  $("list-summary").textContent = n ? "Showing " + fmtNum(n) + " request" + (n === 1 ? "" : "s") + (state.cursor ? "+" : "") : "";
}

async function reloadList() {
  const generation = ++state.generation;
  state.loading = false;
  state.items = [];
  state.ids = new Set();
  state.cursor = "";
  state.maxSeq = 0;
  $("rows").replaceChildren();
  $("more").hidden = true;
  $("more").disabled = false;
  $("empty-state").hidden = true;
  $("list-msg").textContent = "";
  $("list-summary").textContent = "Loading…";
  await loadPage(generation);
}

async function loadPage(generation = state.generation) {
  if (state.loading) return;
  state.loading = true;
  $("more").disabled = true;
  try {
    let page;
    try {
      page = await api(listParams(state.cursor));
    } catch (e) {
      if (generation !== state.generation) return;
      if (e.status !== 401) {
        $("list-summary").textContent = "";
        $("list-msg").textContent = "";
        showEmpty("Could not load requests", e.message);
        setFilterStatus("Update failed");
      }
      return;
    }
    if (generation !== state.generation) return;
    const rows = (page.items || []).map(toRow);
    for (const r of rows) {
      if (state.ids.has(r.id)) continue;
      state.ids.add(r.id);
      state.items.push(r);
      state.maxSeq = Math.max(state.maxSeq, r.seq);
      $("rows").append(rowEl(r, false));
    }
    state.cursor = page.next_cursor || "";
    $("more").hidden = !state.cursor;
    updateSummary();
    if (state.items.length === 0) {
      showEmpty(
        state.searching ? "No matching requests" : "No requests found",
        state.searching ? "Try a different search term or clear filters." : "Adjust the filters or wait for new traffic."
      );
    } else {
      $("empty-state").hidden = true;
    }
    let msg = "";
    if (state.searching) {
      msg = "Search matches session and host; other filters are ignored.";
      if (page.index_lag > 0) msg += " Index lagging by " + fmtNum(page.index_lag) + " captures.";
    }
    $("list-msg").textContent = msg;
    setFilterStatus("Filters updated");
  } finally {
    if (generation === state.generation) {
      state.loading = false;
      $("more").disabled = false;
    }
  }
}

// pollNew fetches the first page and prepends newly captured rows.
async function pollNew() {
  if (state.searching || filterTimer || state.loading || !$("live").checked) return;
  const generation = state.generation;
  let page;
  try { page = await api(listParams("")); } catch { return; }
  if (generation !== state.generation) return;
  const fresh = (page.items || []).map(toRow).filter((r) => !state.ids.has(r.id) && r.seq > state.maxSeq);
  if (!fresh.length) return;
  const tbody = $("rows");
  for (const r of fresh.reverse()) {
    state.ids.add(r.id);
    state.items.unshift(r);
    state.maxSeq = Math.max(state.maxSeq, r.seq);
    tbody.prepend(rowEl(r, true));
  }
  $("empty-state").hidden = true;
  updateSummary();
  if (!state.searching) $("list-msg").textContent = "";
}

function rowEl(r, fresh) {
  let u = null;
  try { u = new URL(r.url); } catch { u = null; }
  const urlCell = el("td", { class: "url-cell", title: r.url });
  if (u) {
    urlCell.append(
      el("span", { class: "url-host", text: u.host }),
      el("span", { class: "url-path", text: (u.pathname || "/") + (u.search || "") })
    );
  } else {
    urlCell.append(el("span", { class: "url-path", text: r.url || "" }));
  }
  const tags = [];
  if (!state.session && r.session) tags.push(el("span", { class: "tag", text: r.session }));
  if (r.replay_of) tags.push(el("span", { class: "tag", text: "replay" }));
  if (r.state && r.state !== "complete") tags.push(el("span", { class: "tag", text: r.state }));
  if (tags.length) urlCell.append(el("span", { class: "tags" }, ...tags));
  if (r.snippet) urlCell.append(el("div", { class: "snippet mono", text: (r.field ? r.field + ": " : "") + r.snippet }));

  const selected = r.id === state.selected;
  return el("tr", {
    class: (fresh ? "fresh " : "") + (selected ? "sel" : ""),
    "data-id": r.id,
    tabindex: selected ? "0" : "-1",
    "aria-selected": selected ? "true" : "false",
    onclick: () => select(r.id),
    onkeydown: (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        select(r.id);
      }
    },
  },
    el("td", { class: "mono time", text: fmtTime(r.started_at) }),
    el("td", null, el("span", { class: "method-badge" + methodClass(r.method), text: r.method || "—" })),
    el("td", null, el("span", { class: "status-pill " + statusClass(r.status), text: r.status || "—" })),
    urlCell,
    el("td", { class: "muted", text: r.mime || "—" }),
    el("td", { class: "num", text: r.bytes ? fmtBytes(r.bytes) : "" })
  );
}

function updateRowSelection(id) {
  for (const tr of $("rows").children) {
    const on = tr.dataset.id === id;
    tr.classList.toggle("sel", on);
    tr.setAttribute("aria-selected", on ? "true" : "false");
    tr.tabIndex = on ? 0 : -1;
  }
}

function moveSelection(delta) {
  const rows = [...$("rows").children];
  if (!rows.length) return;
  const current = state.items.findIndex((r) => r.id === state.selected);
  let next;
  if (current === -1) next = delta > 0 ? 0 : rows.length - 1;
  else next = Math.min(rows.length - 1, Math.max(0, current + delta));
  const target = state.items[next];
  if (!target) return;
  const row = rows[next];
  if (state.selected !== target.id) select(target.id);
  row.scrollIntoView({ block: "nearest" });
  row.focus({ preventScroll: true });
}

// ---------- detail ----------
async function select(id) {
  state.selected = id;
  updateRowSelection(id);
  const pane = $("detail");
  pane.replaceChildren(el("p", { class: "muted center", text: "Loading…" }));
  let c;
  try {
    c = await api("/v1/captures/" + encodeURIComponent(id) + (state.canRaw ? "?view=raw" : ""));
  } catch (e) {
    if (e.status === 403 && state.canRaw) {
      state.canRaw = false;
      return select(id);
    }
    pane.replaceChildren(el("p", { class: "error center", text: e.message }));
    return;
  }
  if (state.selected !== id) return;
  renderDetail(c);
}

function headerTable(headers) {
  if (!headers || !headers.length) return el("p", { class: "muted", text: "No headers." });
  return el("table", { class: "headers mono" },
    el("tbody", null, headers.map((h) => el("tr", null, el("td", { text: h.name }), el("td", { text: h.value })))));
}

function renderDetail(c) {
  const res = c.response;
  const started = new Date(c.started_at);
  const dur = c.completed_at ? Math.round(new Date(c.completed_at) - started) + " ms" : "In progress";
  const kv = [
    ["State", c.state], ["Protocol", c.protocol], ["Destination", c.destination],
    ["Start", fmtDateTime(c.started_at)], ["Duration", dur],
    ["Agent", c.agent_id], ["Session", c.session || "—"], ["ID", c.id],
  ];
  if (c.replay_of) kv.push(["Replay of", c.replay_of]);
  if (c.error) kv.push(["Error", c.error.kind + ": " + c.error.message]);

  const bar = el("div", { class: "bar" },
    el("span", { class: "status-pill " + statusClass(res && res.status), text: res ? res.status : "no response" }),
    el("button", { type: "button", class: "ghost small", onclick: () => copyText(curlFor(c)) }, "Copy cURL"),
    el("button", { type: "button", class: "ghost small", onclick: () => copyText(c.id) }, "Copy ID"),
    c.replay_of ? el("button", { type: "button", class: "ghost small", onclick: () => select(c.replay_of) }, "View original") : null,
    state.canRaw ? null : el("span", { class: "muted", text: "Token without raw permission: redacted values, no bodies" }),
  );

  const tabs = el("div", { class: "tabs", role: "tablist", "aria-label": "Request and response" });
  const body = el("div", { class: "pane", role: "tabpanel" });
  const show = (name) => {
    for (const b of tabs.children) {
      const on = b.dataset.tab === name;
      b.classList.toggle("on", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    }
    body.setAttribute("aria-labelledby", "tab-" + name);
    body.replaceChildren();
    if (name === "req") renderMessage(body, c, "request", c.request);
    else renderMessage(body, c, "response", res);
  };
  tabs.append(
    el("button", { type: "button", id: "tab-req", role: "tab", "data-tab": "req", "aria-selected": "true", onclick: () => show("req") }, "Request"),
    el("button", { type: "button", id: "tab-res", role: "tab", "data-tab": "res", "aria-selected": "false", onclick: () => show("res") }, "Response"),
  );

  $("detail").replaceChildren(
    el("h2", { class: "detail-title" },
      el("span", { class: "method-badge" + methodClass(c.request.method), text: c.request.method }),
      el("span", { class: "detail-url mono", text: c.request.url })),
    bar,
    el("dl", { class: "kv" }, kv.map(([k, v]) => [el("dt", { text: k }), el("dd", { class: "mono", text: v })])),
    tabs,
    body,
  );
  show(res ? "res" : "req");
}

function renderMessage(pane, c, side, msg) {
  if (!msg) {
    pane.append(el("p", { class: "muted", text: "No response." }));
    return;
  }
  pane.append(el("div", { class: "section-title", text: "Headers (" + (msg.headers || []).length + ")" }), headerTable(msg.headers));
  const ref = msg.body;
  if (!ref || !ref.observed_bytes) {
    pane.append(el("p", { class: "muted", text: "No body." }));
    return;
  }
  const info = fmtBytes(ref.observed_bytes) + (ref.content_encoding ? " · " + ref.content_encoding : "") +
    (ref.truncated ? " · truncated at capture (" + fmtBytes(ref.stored_bytes) + " stored)" : "");
  const title = el("div", { class: "section-title" }, el("span", { text: "Body" }), el("span", { class: "muted", text: info }));
  const box = el("div", null, el("p", { class: "muted", text: "Loading body…" }));
  pane.append(title, box);
  if (!state.canRaw) {
    box.replaceChildren(el("p", { class: "muted", text: "Viewing bodies requires a token with raw permission." }));
    return;
  }
  if (!ref.stored_bytes) {
    box.replaceChildren(el("p", { class: "muted", text: "The body was not stored." }));
    return;
  }
  loadBody(c, side, ref, title, box);
}

async function loadBody(c, side, ref, title, box) {
  let res;
  try {
    res = await api("/v1/captures/" + encodeURIComponent(c.id) + "/body" + qs({ side, decode: "true" }), { raw: true });
  } catch (e) {
    box.replaceChildren(el("p", { class: "error", text: e.message }));
    return;
  }
  const blob = await res.blob();
  const buf = new Uint8Array(await blob.slice(0, BODY_VIEW_MAX).arrayBuffer());
  const ctype = ref.content_type || "";
  title.append(el("button", { type: "button", class: "ghost small", onclick: () => download(blob, c.id + "-" + side) }, "Download"));
  if (!looksText(buf, ctype)) {
    box.replaceChildren(el("p", { class: "muted", text: "Binary content (" + (ctype || "no type") + ", " + fmtBytes(blob.size) + ")." }));
    return;
  }
  let text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
  if (/json/i.test(ctype) || /^\s*[{[]/.test(text)) {
    try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* not complete JSON */ }
  }
  const extra = blob.size > BODY_VIEW_MAX ? "\n\n… (" + fmtBytes(blob.size - BODY_VIEW_MAX) + " more; use Download)" : "";
  box.replaceChildren(el("pre", { class: "body", text: text + extra }));
}

function looksText(buf, ctype) {
  if (/^(text\/|application\/(json|xml|javascript|x-www-form-urlencoded|graphql)|.*\+(json|xml))/i.test(ctype)) return true;
  const n = Math.min(buf.length, 2048);
  let bad = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i];
    if (b === 0) return false;
    if (b < 9 || (b > 13 && b < 32)) bad++;
  }
  return n === 0 || bad / n < 0.05;
}

function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: name + ".bin" });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function shellQuote(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }

function curlFor(c) {
  const parts = ["curl", "-i", "-X", c.request.method, shellQuote(c.request.url)];
  for (const h of c.request.headers || []) {
    const n = h.name.toLowerCase();
    if (n === "content-length" || n === "host" || n.startsWith(":")) continue;
    parts.push("-H", shellQuote(h.name + ": " + h.value));
  }
  if (c.request.body && c.request.body.observed_bytes) parts.push("--data-binary", "@body.bin");
  return parts.join(" ");
}

async function copyText(t) {
  try { await navigator.clipboard.writeText(t); } catch { window.prompt("Copy:", t); }
}

// ---------- timers ----------
let statsTimer = 0;
let pollTimer = 0;
function startTimers() {
  stopTimers();
  statsTimer = setInterval(refreshStats, 5000);
  pollTimer = setInterval(() => { if ($("live").checked && !document.hidden) pollNew(); }, 2000);
}
function stopTimers() {
  clearInterval(statsTimer);
  clearInterval(pollTimer);
  if (filterTimer) {
    clearTimeout(filterTimer);
    filterTimer = 0;
  }
}

// ---------- wiring ----------
document.addEventListener("DOMContentLoaded", () => {
  $("login-form").addEventListener("submit", (e) => {
    e.preventDefault();
    start($("login-token").value.trim());
  });
  $("logout").addEventListener("click", () => logout(""));
  $("session-filter").addEventListener("input", renderSessions);
  $("more").addEventListener("click", () => {
    if (!state.cursor || state.loading) return;
    loadPage();
  });
  $("clear-filters").addEventListener("click", () => {
    $("filters").reset();
    applyFilters();
  });
  $("filters").addEventListener("input", (e) => {
    if (e.target && e.target.matches && e.target.matches("input")) scheduleFilters();
  });
  $("filters").addEventListener("change", (e) => {
    if (e.target && e.target.matches && e.target.matches("select")) applyFilters();
  });
  $("filters").addEventListener("submit", (e) => {
    e.preventDefault();
    applyFilters();
  });
  document.addEventListener("keydown", (e) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    const target = e.target;
    if (target && target.closest && target.closest("input, textarea, select, [contenteditable='true'], button, a, #detail")) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      moveSelection(1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      moveSelection(-1);
    } else if (e.key === "Home") {
      e.preventDefault();
      moveSelection(-1000000);
    } else if (e.key === "End") {
      e.preventDefault();
      moveSelection(1000000);
    }
  });
  wireConnectAgent();
  boot();
});
