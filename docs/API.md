# API Reference

Packetloom serves REST v1 and MCP Streamable HTTP on the same API listener. The embedded OpenAPI 3.1 document is the authoritative REST schema (`/openapi.json`). The MCP SDK generates and validates tool schemas. The default profile is bare (`core,search`) with `auth` OFF and open access.

## Features and capabilities

`GET /v1/capabilities` (and `HEAD`) is always public, contains no secrets, project IDs, limits or build metadata, and returns the effective feature surface:

```json
{
  "features": ["core", "search"],
  "auth": false,
  "search": true,
  "context": false,
  "active": false,
  "connect_agent": false,
  "tls": false,
  "limits": false,
  "network_guard": false,
  "redaction": false,
  "scope": false
}
```

`features` lists enabled names in canonical order (`core` is always included): `core`, `search`, `auth`, `tls`, `scope`, `redaction`, `limits`, `context`, `active`, `network_guard`, `connect_agent`. Default features are `core,search`; `features: []` or an empty `PACKETLOOM_FEATURES` is `core` only. Unknown features and `connect_agent` without `auth` fail startup.

Any route belonging to a disabled feature returns HTTP 404 with the stable error code `feature_disabled` before authentication/store work:

| Feature | Gated routes / tools |
|---|---|
| `auth` | `/v1/admin/tokens`, `/v1/admin/tokens/{id}` (dynamic token API); when `auth` is OFF `/v1/admin/tokens*` returns `feature_disabled` |
| `search` | `/v1/search` (default ON; OFF returns `feature_disabled`), MCP `traffic_search` (absent), panel search hidden; no FTS indexer is started and existing FTS tables/data are preserved |
| `context` | `/v1/context`, `/v1/captures/{id}/context`, MCP `traffic_context` (absent); no `correlation.hmac.key` is created while OFF |
| `active` | `/v1/captures/{id}/replay`, `/v1/captures/{id}/probe`, MCP `traffic_replay`/`traffic_probe` (absent); no active engine is built |
| `tls` | Listener TLS (API/panel and HTTPS-proxy listener); MITM HTTPS with the Packetloom CA is always core |
| `limits` | Policy quota/retention/truncation/admission/active limits; OFF = unlimited policy with technical guardrails |
| `redaction` | View redaction and raw requirement; OFF = redaction disabled and views raw |
| `scope` | Project destination filters; OFF = allow-all including private destinations |
| `network_guard` | `allowed_clients` CIDR and explicit Host allowlist; the Host/Origin guard core is always active |
| `connect_agent` | Panel dialog only; requires `auth`; no REST route of its own |

## Authentication and permissions

### Auth OFF (default, open access / `allow_all`)

- No `Authorization` header is needed for REST, MCP, `/docs`, `/docs/`, `/openapi.json`, `/metrics` or panel data endpoints. `/cert`, `/cert/download`, `/healthz`, `/readyz`, `/v1/capabilities` and `/ui*` are always public.
- API requests receive an anonymous principal (`agent_id: "anonymous"`, the configured `anonymous_project` or the sole/default project) with permissions `capture`, `read`, `raw`, plus `active` only when the `active` feature is ON. It never has `admin`.
- Proxy requests never return 407. An optional Basic username is used as the session label; the password is ignored except for the verified internal replay token. Reserved session labels `anonymous`, `panel`, `packetloom` and `packetloom-replay` normalize to an empty session.
- Owner/token files are not read, no auth rate limiter runs, and dynamic tokens are unavailable (`/v1/admin/tokens*` returns 404 `feature_disabled`).
- The panel boots from `/v1/capabilities`, shows an "Open access" badge, hides login/logout, does not read/write `localStorage`, and sends no `Authorization` header.

### Auth ON

- REST/MCP use `Authorization: Bearer <token>` (owner key, static identity token or dynamic token). The `project_id` comes from the credential and is never accepted as a request parameter; resources from another project return 404.
- Proxy uses `Proxy-Authorization: Basic base64(session:credential)`. Credentials are mandatory; missing/invalid credentials are rejected (407/429) and failed attempts are rate limited per client IP (process-local, resets on restart). The username sets the session label; the password is the owner key or a capture-capable token.
- Permissions: `capture`, `read`, `raw`, `active`, `admin`.
  - `read` allows metadata views, context packs, site map, status, metrics and
    sessions.
  - `raw` allows raw bodies, `view=raw`, raw filters, full-text search (the FTS
    index stores raw corpus values) and Context Pack correlations.
  - `active` allows replay and probe (`read` also required).
  - `admin` manages dynamic tokens (`/v1/admin/tokens*`); issued tokens cannot
    include `admin`.
- `/docs`, `/docs/`, `/openapi.json` require a `read` credential via Bearer or Basic (Basic password = key/token, username ignored). `/metrics`, REST, MCP and panel data require `read` via Bearer/panel token. `/cert`, `/cert/download`, `/healthz`, `/readyz`, `/v1/capabilities` and `/ui*` remain public (the panel shell contains no data).
- `/ui/session` always returns 404 (`panel_auto_login` was removed); the panel asks for a token when `auth` is ON and is open when `auth` is OFF. The panel stores the pasted token in `localStorage` only in auth ON mode.
- Auth ON requires an owner key or at least one configured identity; `auth` OFF configs with owner key/identities/proxy_auth fail startup.

## Redaction and raw access

- With feature `redaction` OFF (default), redaction is disabled: lists and default views expose raw URLs, headers and values. This does **not** grant implicit `raw` to `read` credentials when `auth` is ON (the bare anonymous principal already has explicit `raw`).
- With feature `redaction` ON, lists and default views replace credentials and sensitive values with `[REDACTED]`; `raw` is required for raw bodies, `view=raw`, raw substring/header filters, full-text search and Context Pack correlations. Config `redaction` defaults to `on`; explicit `redaction: "off"` conflicts with the feature.
- When `redaction` is ON and the principal lacks `raw`, `url_contains` and every `header=name:value` comparison are rejected (header-name-only filters remain allowed), and `content_type` accepts only a plain media-type prefix. With `redaction` OFF these filters are allowed because the default view already exposes raw metadata. Raw bodies are served only through the `/body` endpoints and are never redacted.
- Context Pack correlations (when `context` is ON) always require `raw` and return only opaque HMAC scopes; raw selector values are never emitted.

## Host, Origin and network guard

- Secure headers and Host/Origin validation are always active (core), regardless of features. Unknown or repeated query parameters are rejected with 400 for data endpoints. No CORS headers are emitted.
- `Origin`: missing Origin (CLI/agents) is allowed; exactly one same-origin `Origin` matching the request scheme+Host is allowed; foreign, repeated or malformed Origin returns 403 `origin_forbidden`. This mitigates browser CSRF.
- `Host` (DNS-rebinding mitigation):
  - `network_guard` OFF (default): accepts loopback (`localhost`), IP literals
    (IPv4/IPv6 with optional port) and single-label hostnames (such as
    `packetloom`); rejects dotted hostnames (`evil.example`, `example.com:18081`)
    with 403 `host_forbidden`.
  - `network_guard` ON: uses the explicit `api_allowed_hosts` allowlist (exact
    `host` or `host:port`); a non-loopback API listener requires a non-empty
    allowlist. If no list applies, concrete loopback names are accepted.
    `allowed_clients` CIDR restrictions apply to proxy/API clients; loopback is
    always allowed for local healthchecks/internal replay.
  - The MCP SDK's `DisableLocalhostProtection` is aligned with
    `network_guard` OFF because Packetloom's own Host/Origin guard applies.

## TLS

- MITM interception with the Packetloom CA and `/cert` is core and always available.
- Feature `tls` OFF (default): API/panel is plain HTTP and the proxy listener is plain HTTP-proxy. Declaring TLS cert/key with the feature OFF is an error.
- Feature `tls` ON: requires `tls_cert_file` and `tls_key_file` (or `PACKETLOOM_TLS_CERT`/`PACKETLOOM_TLS_KEY`), validates the pair and enforces TLS >= 1.2 on Packetloom listeners (API/panel and HTTPS-proxy mode). Internal replay verifies the configured certificate.
- With `auth` ON and `tls` OFF on non-loopback listeners, startup logs a warning that credentials travel in clear text; enable `tls` or terminate TLS at a trusted reverse proxy.

## Errors and pagination

JSON errors use:

```json
{"error":{"code":"invalid_argument","message":"..."},"request_id":"..."}
```

Error codes include `unauthorized`, `forbidden`, `not_found`, `feature_disabled`, `invalid_argument`, `invalid_cursor`, `body_unavailable`, `snapshot_invalidated`, `payload_too_large`, `quota_exceeded`, `conflict`, `operation_expired`, `unavailable`, `internal`, `origin_forbidden`, `host_forbidden`, `method_not_allowed`, `rate_limited`.

`feature_disabled` maps to HTTP 404 (fixed message "feature is disabled"). `quota_exceeded` remains for technical capacity/free-disk failures even when policy limits are OFF.

List endpoints paginate with `limit` (default 50, max 200), opaque `cursor` and `snapshot_seq`. A stale/expired snapshot returns 409 `snapshot_invalidated`. `HEAD` is supported for GET endpoints with identical status and headers and no body.

## Public endpoints

- `GET /healthz` — liveness, no data.
- `GET /readyz` — readiness (persistence/admission), no sensitive data. Returns 503 when degraded.
- `GET /cert` — public HTML page with proxy CA download and English trust instructions for macOS, Linux and Windows.
- `GET /cert/download` — public CA certificate attachment (`packetloom-ca.pem`); contains no private key.
- `GET/HEAD /v1/capabilities` — public feature/status surface described above.
- `GET /ui`, `/ui/`, `/ui/app.css`, `/ui/app.js` — public panel shell/assets; data endpoints follow auth rules. `/ui/session` always returns 404.
- `GET /docs`, `/docs/`, `/openapi.json` — public when `auth` is OFF; with `auth` ON they require a `read` credential via Bearer or Basic (Basic password = key/token, username ignored).
- `GET /v1/ca.pem` — public CA certificate; requires anonymous access (auth OFF) or any valid credential (auth ON), not `read`.
- `GET /metrics` — public in auth OFF (anonymous has `read`); requires `read` when auth is ON.

## REST endpoints

| Method | Path | Feature | Permission | Purpose |
|---|---|---|---|---|
| GET/HEAD | `/v1/capabilities` | core | public | Effective features/booleans |
| GET | `/v1/ca.pem` | core | anonymous (auth OFF) / any credential | Public proxy CA certificate (PEM) |
| GET | `/v1/captures` | core | read | List capture metadata (compact/full); always redacted when redaction ON |
| GET | `/v1/captures/{id}` | core | read; `view=raw` needs raw | Capture metadata; default view redacted only with `redaction` ON |
| GET | `/v1/captures/{id}/body` | core | read+raw | Stored request/response body (`side=request|response`, `decode=true` optional) |
| GET | `/v1/captures/{id}/websocket` | core | read | Page WebSocket messages |
| GET | `/v1/captures/{id}/websocket/{sequence}/body` | core | read+raw | Stored WebSocket payload |
| GET/POST | `/v1/captures/{id}/context` | context | read; correlations need raw | Context Pack for one capture; 404 `feature_disabled` when context OFF |
| GET/POST | `/v1/context` | context | read; correlations need raw | Context Pack for a filtered snapshot; 404 `feature_disabled` when context OFF |
| GET | `/v1/status` | core | read | Service status and counters |
| GET | `/metrics` | core | read (public auth OFF) | Prometheus text metrics |
| GET | `/v1/search` | search | read+raw | Full-text search over the raw FTS index (requires raw; default ON) |
| GET | `/v1/hosts` | core | read | Site map summary |
| GET | `/v1/sessions` | core | read | Session summaries |
| GET/POST/DELETE | `/v1/admin/tokens` / `/{id}` | auth | admin | Dynamic token list/issue/revoke; 404 `feature_disabled` when auth OFF |
| POST | `/v1/captures/{id}/replay` | active | read+active (auth ON); anonymous active (auth OFF) | Replay with mutations; 404 `feature_disabled` when active OFF |
| POST | `/v1/captures/{id}/probe` | active | read+active (auth ON); anonymous active (auth OFF) | Access-control probe templates; 404 `feature_disabled` when active OFF |

With `auth` OFF, "read" permissions are satisfied by the anonymous principal (`capture,read,raw`, plus `active` if the active feature is ON); `admin` is never granted. Filters: `capture_id`, `host`, `method`, `status`, `agent_id`, `since`, `until`, `session`, `path_prefix`, `url_contains`, `host_suffix`, `status_class`, `content_type`, `header`, `replay_of`. Some substring/header filters require `raw`.

## Limits (policy vs technical guardrails)

With feature `limits` OFF (default), policy limits are disabled:

- `quota_bytes=0` is unlimited: no policy quota check or policy `quota_exceeded`; store state reservation (`StateReserveBytes`) and minimum free disk checks still guard integrity and can fail controlled (`quota_exceeded`).
- No retention pass runs by age (`retention` off); existing data is not deleted.
- `max_body_bytes=0` streams request/response bodies without truncation; WebSocket payloads are not truncated by policy.
- Capture admission/concurrency (`max_concurrent_captures=0`, `admission_queue=0`) is a no-op limiter.
- Active replay/probe limiter is a no-op (`Unlimited`); no `rate_limited` from policy is produced.
- The panel shows `Unlimited`/`(unlimited)`/`—` for zero policy values.
- Technical guardrails remain active: store state reserve (256 MiB default when quota is set) and minimum free disk (64 MiB), SQLite reader pool (`APIReaders` default 32), API/MCP request body cap 1 MiB, REST/MCP response caps 1.125 MiB, MCP WS payload cap 64 KiB, WebSocket engine per-message memory cap (1 MiB default when configured 0) and per-connection stored cap, Context Pack caps (`MaxContextBytes` 1 MiB, `MaxContextCaptures` 2000), `search_max_bytes_per_side` default 16 KiB, and `probeConcurrency=4`.
- `auth` ON without `limits` still has no policy limits; enable `limits` for long-running deployments.

With `limits` ON, defaults/validations apply: `max_concurrent_captures=512`, `admission_queue=1024`, `api_readers=32`, `max_body_bytes=16 MiB`, `max_ws_message_bytes=1 MiB`, `quota_bytes=10 GiB`, `context_max_bytes=64 KiB`, `retention=168h`, `search_max_bytes_per_side=16 KiB`, `active_rps=50`, `active_burst=100`, `active_concurrency=16`. `rate_limited` (429) applies to active replay/probe policy caps when enabled. The active limiter is keyed by credential (`project_id + agent_id`, plus token ID for dynamic tokens); rotating the self-declared session does not create a new quota bucket.

## Context Packs and correlations

Feature `context` OFF by default: `/v1/context`, `/v1/captures/{id}/context` return 404 `feature_disabled`, MCP `traffic_context` is absent, and `correlation.hmac.key` is not created. When enabled, `ContextRequest` accepts `capture_id`, `filter`, `max_bytes`, `max_captures`, `snapshot_seq` and `correlations`. Correlations are allowed only with `raw` permission (403 without it); with `redaction` OFF this does not grant implicit `raw` to auth ON `read`. Up to 32 policies, each with 1-8 selectors:

```json
{
  "name": "account",
  "selectors": [
    {"source": "request", "location": "query", "name": "account_id"},
    {"source": "response", "location": "json", "path": "user.id"}
  ]
}
```

Each group contains an opaque HMAC-SHA-256 `scope`, counts, operations and bounded capture refs. Raw selector values are never emitted. Groups are reduced by the pack budget with explicit omissions.

## Replay and probe

Feature `active` OFF by default: `/v1/captures/{id}/replay` and `/probe` return 404 `feature_disabled` and MCP `traffic_replay`/`traffic_probe` are absent. When enabled, auth ON requires `read`+`active`; auth OFF the anonymous principal has `active` (never `admin`). Active policy rate/concurrency applies only when `limits` is ON; with `limits` OFF the limiter is a no-op.

`POST /v1/captures/{id}/replay` fields: `mutations` (`method`, `path`, `query_set`, `query_del`, `headers_set`, `headers_del`, `body`, `body_base64`, `json_set`), `session`, `follow_redirects`, `timeout_ms`, `max_body_bytes`, `client_operation_id`.

`POST /v1/captures/{id}/probe` fields: `template` (`auth_strip`, `method_swap`, `id_swap`), `params`, `session`, `max_variants`, `timeout_ms`, `client_operation_id`.

Both return an `operation_id`. Reusing the same operation ID with the same canonical parameters returns the recorded result without resending. Reusing the ID with different parameters returns 409 `conflict`. In-flight/unresolved operations return 409; expired operations return 410 `operation_expired`. Results are reconstructed from captured traffic and redacted according to the current caller's permissions/redaction feature.

## MCP Streamable HTTP

`POST /mcp` (stateless JSON-RPC 2.0, `Accept: application/json, text/event-stream`). Tools are registered conditionally:

- Always: `traffic_list`, `traffic_get`, `traffic_websocket`, `traffic_hosts`, `traffic_status`.
- `traffic_search`: only when feature `search` is ON (default).
- `traffic_context`: only when feature `context` is ON and a context builder is available.
- `traffic_replay`, `traffic_probe`: only when feature `active` is ON and the caller has `read`+`active` (auth ON) or is the anonymous principal with `active` (auth OFF, active ON).

`tools/list` reflects the enabled tools. MCP uses the same credentials, project ACLs, redaction and active journal as REST. With `auth` OFF no authorization header is required; with `auth` ON a Bearer token with `read` is required. Captured content is untrusted data; probe flags are heuristics, not confirmed vulnerabilities.

## Panel and Connect agent

- Boot calls public `/v1/capabilities`.
- `auth` OFF: no login, logout, token input, `localStorage` or `Authorization` header; shows an "Open access" badge and starts polling/live updates.
- `auth` ON: token login stored in `localStorage`; logout available; 401 returns to login.
- `search` OFF: hides the search box (clears `q`) and the Search index stat; no `/v1/search` calls.
- `connect_agent` OFF (default): no Connect agent control or token UI.
- `connect_agent` ON + `auth` ON: shows a "Connect agent" dialog that creates one scoped dynamic token via `POST /v1/admin/tokens` (requires an `admin` credential; owner or admin identity), displays the token once, offers copy and download of a `.env` snippet containing `PACKETLOOM_API_URL`, `PACKETLOOM_MCP_URL`, `PACKETLOOM_TOKEN`, `PACKETLOOM_CA_URL`, `HTTP_PROXY`/`HTTPS_PROXY` (agent/session + token + proxy host/port) and `NO_PROXY`. Tokens are never logged. The dialog is hidden whenever `auth` or `connect_agent` is OFF; `connect_agent` without `auth` is a startup error.
- `/ui/session` always returns 404 (`panel_auto_login` was removed).
