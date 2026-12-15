# Configuration

Packetloom can start with no configuration at all. The default profile is **bare**: features `core,search`, no config file, no secrets, no owner key, no tokens, no policy limits, no redaction, no destination scope, no TLS listener, no Context Packs, no replay/probes and no Connect agent UI.

- Default data directory: `./packetloom-data` (env-only; `/data` in the container).
- Default listeners: `0.0.0.0:18080` (proxy) and `0.0.0.0:18081` (API/panel).
- Default project: `default` with no credentials.
- Default features: `core,search`.

Environment variables override JSON fields.

## Precedence

1. `--config PATH` flag.
2. `PACKETLOOM_CONFIG` environment variable.
3. Env-only mode (defaults plus environment variables, project `default`).

A JSON file is decoded strictly: unknown keys, trailing data and legacy fields from removed features are rejected.

## Features

`features` is the opt-in switch for everything beyond bare capture + search:

- `core` is always enabled and implicit.
- `features` omitted (or JSON `null`) means default `core,search`.
- `features: []` explicitly means `core` only.
- `PACKETLOOM_FEATURES` unset means `core,search`; set but empty means `core` only.
- `PACKETLOOM_FEATURES=core,search,auth,...` overrides the JSON list.
- Names are trimmed, lowercased and deduplicated.
- Unknown names and empty list entries are errors.
- `connect_agent` requires `auth`; otherwise startup fails.
- `features` is the canonical list exposed by public `GET /v1/capabilities`.

| Feature | Default | What it activates / controls | Dependencies and validation |
|---|---:|---|---|
| `core` | ON fixed | MITM proxy for HTTP(S)/HTTP2/WebSocket/SSE, CA and public `/cert` + `/cert/download`, SQLite/CAS storage, basic read API, panel, `/v1/capabilities`, secure headers, Host/Origin guard | Always present; cannot be disabled |
| `search` | ON | FTS parser/indexer, `GET /v1/search`, MCP `traffic_search`, panel search box and Search index stat | When OFF: no indexer is started, `/v1/search` returns 404 `feature_disabled`, MCP tool is not registered, panel hides search; existing FTS tables/data are preserved. Search requires `raw` (the bare anonymous principal has `raw`) |
| `auth` | OFF | Owner key and/or static identities, proxy auth, Bearer/Basic credentials, dynamic tokens/admin API, auth rate limiter, panel login, protected `/docs`, `/openapi.json`, `/metrics` and API/MCP permissions | OFF = open access (`allow_all`): no key/token files are read and no login/token is required. ON requires an owner key or at least one identity (`PACKETLOOM_KEY`/`PACKETLOOM_KEY_FILE` or `identities`); `proxy_auth` is always required; `panel_auto_login` is always rejected |
| `tls` | OFF | TLS on Packetloom's own listeners: API/panel and HTTPS-proxy mode on the proxy listener (`tls_cert_file` + `tls_key_file`, TLS 1.2+) | ON requires both files and a valid cert/key pair; OFF rejects cert/key fields. MITM HTTPS with the Packetloom CA is core and still works without `tls`. `auth` ON on non-loopback listeners without `tls` logs a warning (TLS may terminate at a trusted reverse proxy) |
| `scope` | OFF | Per-project destination filters `allowed_hosts`, `allowed_cidrs`, `allow_private` | OFF = ALLOW ALL, including private/loopback destinations. Declaring `allowed_hosts`, `allowed_cidrs` or `allow_private` with the feature OFF is an error |
| `redaction` | OFF | Redaction of views, `raw` requirement for raw evidence/views/filters/correlations; when ON config `redaction` defaults to `on` and is effective | OFF = redaction disabled and default views/lists expose raw data. It does **not** grant implicit `raw` to `read` credentials when `auth` is ON. ON with `redaction: "off"` is a conflict error; `redaction: "on"` with feature OFF is an error |
| `limits` | OFF | Policy quota, retention, body/WS truncation, capture admission/concurrency, active rate/concurrency caps. OFF = unlimited policy (0/omitted): quota unlimited, no retention pass, bodies streamed without truncation (`max_body_bytes=0`), admission limiter no-op, active limiter no-op | Any declared policy limit field (including an explicit zero) while OFF is an error; omit the `limits` block. ON uses defaults/validations below, with technical guardrails always active |
| `context` | OFF | Context Packs, `/v1/context`, `/v1/captures/{id}/context`, MCP `traffic_context`, correlation HMAC key `correlation.hmac.key` | OFF: no ContextBuilder and no `correlation.hmac.key` is created; routes return 404 `feature_disabled` and the MCP tool is absent. Correlations always require `raw` |
| `active` | OFF | Replay and probes, `/v1/captures/{id}/replay|probe`, MCP `traffic_replay`/`traffic_probe`, `agentops.Active` engine | OFF: routes return 404 `feature_disabled`, MCP tools absent, no active engine. ON: with `auth` ON requires `read`+`active`; with `auth` OFF the anonymous principal gains `active`; with `limits` OFF active rate/concurrency limiter is no-op |
| `network_guard` | OFF | `allowed_clients` CIDR allowlist, explicit `api_allowed_hosts` Host allowlist, client IP restriction | OFF: `allowed_clients`/`api_allowed_hosts` declared are errors; the always-on Host guard accepts loopback, IP literals and single-label hostnames and rejects dotted names. ON: explicit Host allowlist; a non-loopback API listener requires `api_allowed_hosts`; loopback is always allowed for healthchecks/internal replay |
| `connect_agent` | OFF | Optional panel "Connect agent" dialog that issues one scoped dynamic token and lets the operator copy or download a `.env` snippet (API/MCP/proxy/CA) | Requires `auth`; requesting it without `auth` is a startup error. Hidden unless `auth` + `connect_agent` are both ON. Creating the token requires an `admin` credential (owner or admin identity); the token is shown once and never logged |

### Feature errors and legacy migration (fail-closed)

Configurations are never downgraded silently:

- A legacy config with `features` omitted and any auth, TLS, scope, redaction, policy-limit, network-guard or destination-filter setting fails with: `config: features is required when legacy settings are present; enable: ...` Add the required names to `features`.
- `PACKETLOOM_KEY`/`PACKETLOOM_KEY_FILE`, `identities`, `proxy_auth` or `panel_auto_login` without `auth` fail (`PACKETLOOM_KEY/PACKETLOOM_KEY_FILE require feature "auth"` / `auth settings require feature "auth"`). In auth OFF mode owner and token files are not read.
- `allowed_clients`/`PACKETLOOM_ALLOWED_CLIENTS` or `api_allowed_hosts`/`PACKETLOOM_API_ALLOWED_HOSTS` without `network_guard` fail.
- Project `allowed_hosts`/`allowed_cidrs` without `scope` fail.
- `tls_cert_file`/`tls_key_file` or `PACKETLOOM_TLS_CERT`/`PACKETLOOM_TLS_KEY` without `tls`, or `tls` without the pair, fail.
- `redaction: "on"` without `redaction` fails; `redaction: "off"` with `redaction` fails.
- Any declared policy limit field (including an explicit zero) without `limits` fails (`limits fields require feature "limits"`).
- `features: []`/empty env gives `core` only; `core` is always added back.
- Unknown features, empty feature entries and `connect_agent` without `auth` fail.
- `panel_auto_login: true` / `PACKETLOOM_PANEL_AUTOLOGIN=true` is no longer supported and fails startup: auth OFF is already open, auth ON requires login.
- Auth ON with no owner key and no identities fails.
- With auth OFF and multiple projects, `anonymous_project` is required and must name a declared project.

## Authentication modes

### Auth OFF (default, open access / `allow_all`)

- No owner key, token files, identity tokens or dynamic tokens are loaded or required. `PACKETLOOM_KEY`/`PACKETLOOM_KEY_FILE` are rejected when `auth` is off; static `identities` are rejected.
- The API injects an anonymous principal (`agent_id: "anonymous"`, project = `anonymous_project` or the sole/default project) with permissions `capture`, `read`, `raw`, plus `active` only when the `active` feature is ON. It never has `admin`.
- The proxy never responds 407. A Basic `Proxy-Authorization` username is used as the session label; the password is ignored unless it is the verified internal replay token (which keeps the internal replay principal). Reserved session labels `anonymous`, `panel`, `packetloom` and `packetloom-replay` normalize to an empty session.
- API, MCP, `/docs`, `/docs/`, `/openapi.json`, `/metrics` and panel data endpoints require no `Authorization` header. `/cert`, `/cert/download`, `/healthz`, `/readyz`, `/v1/capabilities` and `/ui*` are always public.
- `/v1/admin/tokens` is gated by the `auth` feature and returns HTTP 404 `feature_disabled`. Context, active and search routes return the same 404 `feature_disabled` when their feature is off.
- No auth rate limiter is instantiated.
- Panel boot reads `/v1/capabilities`, starts directly, shows an "Open access" badge, sends no `Authorization` header, does not read or write `localStorage`, and hides login/logout.

### Auth ON

- Requires an owner key or at least one configured identity token.
- Owner key: 64 hex chars or base64 encoding of at least 32 random bytes; file must be a regular file, <= 4 KiB, mode 0600 on POSIX, no symlink (`packetloom keygen`). It grants all permissions on the owner project.
- Static identities: `agent_id`, `project_id`, `token_file` (regular file,
> = 16 printable ASCII token characters, mode 0600), `permissions` (`capture`,
  `read`, `raw`, `active`, `admin`); `raw` requires `read`; duplicate tokens are rejected; `agent_id` `owner` is reserved when a key is configured.
- Proxy authentication is always mandatory (HTTP Basic, username = session label, password = key or capture-capable token); invalid/missing credentials get 407/401-style rejection and auth failures are rate limited per client IP with exponential backoff and a bounded in-memory map (process-local, resets on restart).
- REST/MCP use `Authorization: Bearer <token>`; the project comes from the credential and is never accepted as a request parameter.
- `/docs`, `/docs/`, `/openapi.json` require a `read` credential via Bearer or Basic (Basic password = token/key, username ignored). `/metrics`, REST, MCP and panel data endpoints require `read` through Bearer/panel token.
- Dynamic tokens are issued/list/revoked under `/v1/admin/tokens*` with `admin` permission; issued tokens cannot include `admin`. Expired dynamic tokens are removed on authentication checks and by a 30-second sweeper that also closes open proxy connections authenticated by that token.
- `/ui/session` always returns 404 (`panel_auto_login` was removed); the panel asks for a token when `auth` is ON and is open when `auth` is OFF.
- The panel stores the pasted token in `localStorage` only in auth ON mode.

## Environment variables

| Variable | Description |
|---|---|
| `PACKETLOOM_FEATURES` | Comma-separated feature list. Unset = `core,search`; present but empty = `core` only. Overrides JSON `features`. |
| `PACKETLOOM_CONFIG` | Path to the JSON config file. |
| `PACKETLOOM_DATA_DIR` | Durable data directory (default `./packetloom-data` in env-only mode; required in JSON). |
| `PACKETLOOM_PROXY_ADDR` | Proxy listen address (default `0.0.0.0:18080`). |
| `PACKETLOOM_API_ADDR` | API/panel listen address (default `0.0.0.0:18081`). |
| `PACKETLOOM_PROJECT_ID` | Owner project for the owner key / env-only project ID (default `default`). With a JSON config, must be declared when multiple projects exist. |
| `PACKETLOOM_KEY` / `PACKETLOOM_KEY_FILE` | Owner key (mutually exclusive). Requires feature `auth`. Key format as above; `_FILE` must be regular, <= 4 KiB, mode 0600, no symlink. |
| `PACKETLOOM_ALLOWED_CLIENTS` | Comma-separated CIDRs allowed to connect to proxy/API. Requires feature `network_guard`. Loopback is always allowed for local healthchecks/internal replay; empty = no CIDR restriction. |
| `PACKETLOOM_API_ALLOWED_HOSTS` | Comma-separated exact Host values (`host` or `host:port`) accepted by the API. Requires feature `network_guard`. A non-loopback API listener requires a non-empty list. |
| `PACKETLOOM_TLS_CERT` / `PACKETLOOM_TLS_KEY` | TLS certificate/key files for Packetloom listeners (API/panel and HTTPS-proxy mode). Require feature `tls`; both required together; TLS >= 1.2. Internal replay verifies the configured cert. |
| `PACKETLOOM_UPSTREAM_INSECURE` / `PACKETLOOM_UPSTREAM_INSECURE_PRIVATE` | Override JSON `upstream_insecure` / `upstream_insecure_private`. Both default to `true` for local compatibility; set to `false` (or env `false`) for strict upstream TLS verification. |
| `PACKETLOOM_PANEL_AUTOLOGIN` | Always rejected: auth OFF is open, auth ON requires login. |

## Host and Origin guard (always core)

Regardless of features:

- Secure response headers are always applied (`Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP, `Cross-Origin-Resource-Policy: same-origin`).
- `Origin` is validated before routing: missing `Origin` (CLI/agents) is allowed; exactly one `Origin` matching the request scheme+Host is allowed; foreign, repeated or malformed `Origin` gets 403 `origin_forbidden`. No CORS headers are emitted. This mitigates browser CSRF against the local API/panel.
- `Host` is validated before routing (DNS rebinding mitigation):
  - With `network_guard` OFF: accepts `localhost`, IP literals (IPv4/IPv6 with
    optional port) and single-label hostnames (for example `packetloom`);
    rejects dotted hostnames (`evil.example`, `example.com:18081`) with 403
    `host_forbidden`.
  - With `network_guard` ON: uses the explicit `api_allowed_hosts` allowlist
    (or the concrete API host when bound to a specific address); non-loopback
    API binds require a non-empty allowlist. If no list applies, only concrete
    loopback names are accepted.
  - The MCP SDK's localhost protection is disabled exactly when
    `network_guard` is OFF, because the always-on Packetloom Host/Origin guard
    applies instead.

## TLS

- MITM interception of HTTPS with the Packetloom CA and `/cert` is part of `core` and always available.
- The `tls` feature enables TLS on Packetloom's own listeners: the API/panel listener serves HTTPS and the proxy listener accepts HTTPS-proxy connections.
- `tls` OFF (default) requires empty cert/key; declaring them is an error.
- `tls` ON requires `tls_cert_file` and `tls_key_file` (or env equivalents), validates the pair, and requires TLS >= 1.2. Internal replay/probe verifies the configured certificate.
- When `auth` is ON and `tls` is OFF on a non-loopback listener, startup logs a warning: credentials travel in clear text. Either enable `tls` (recommended for VPS/non-loopback) or terminate TLS at a trusted reverse proxy and keep Host/Origin expectations consistent.
- For the cloud Compose healthcheck (`https://127.0.0.1:18081/readyz`), include `127.0.0.1` and/or `localhost` in the TLS certificate SANs.

## Limits

### `limits` OFF (default): no policy limits, technical guardrails remain

- Policy quota and retention are disabled: `quota_bytes=0` is unlimited (no policy `quota_exceeded`), and no retention goroutine deletes by age.
- Request/response bodies and WebSocket payloads are not truncated by policy (`max_body_bytes=0`, streaming with bounded memory); WebSocket storage still has the engine's memory cap.
- Capture admission/concurrency limiter is a no-op (`max_concurrent_captures=0`), and active rate/concurrency limiter is a no-op (`active.Unlimited=true`).
- The UI shows `Unlimited` / `(unlimited)` / `—` where a policy value is 0.
- Status/readiness still fail in a controlled way if the disk is full or persistence is degraded. Enable `limits` for long-running deployments.
- Technical guardrails are always active (not policy, not controlled by `limits`):
  - Store state reservation (`StateReserveBytes`, default 256 MiB when quota
    is set) and minimum free disk check (64 MiB) for readiness/admission.
  - SQLite reader pool (`ReaderLimit`/`APIReaders`, default 32; store
    fallback 8) and bounded snapshots.
  - API/MCP HTTP request body cap 1 MiB; REST JSON response cap and MCP tool
    response cap 1.125 MiB (`model.MaxContextBytes` 1 MiB + 128 KiB); MCP
    WebSocket payload cap 64 KiB.
  - WebSocket engine per-message memory cap (default 1 MiB when configured 0)
    and per-connection stored bytes cap.
  - Context Pack caps (`MaxContextBytes` 1 MiB, `MaxContextCaptures` 2000) and
    `search_max_bytes_per_side` indexing budget (default 16 KiB per side).
  - Probe variant concurrency cap (`probeConcurrency=4`).

### `limits` ON: policy defaults and validation

When enabled and a `limits` block is omitted, defaults are applied. If a `limits` block is present, omitted fields take these defaults unless explicitly set (explicit 0 fails validation for required fields).

| Field | Default | Validation |
|---|---:|---|
| `max_concurrent_captures` | 512 | >= 1 |
| `admission_queue` | 1024 | >= 1 |
| `api_readers` | 32 | >= 1 (technical reader pool) |
| `max_body_bytes` | 16777216 (16 MiB) | >= 1 and <= `quota_bytes` |
| `max_ws_message_bytes` | 1048576 (1 MiB) | >= 1 and <= `quota_bytes` |
| `quota_bytes` | 10737418240 (10 GiB) | >= 1 |
| `context_max_bytes` | 65536 (64 KiB) | >= 1 (technical pack budget) |
| `retention` | `168h` (7 days) | > 0 |
| `search_max_bytes_per_side` | 16384 (16 KiB) | >= 0 |
| `active_rps` | 50 | >= 0 |
| `active_burst` | 100 | >= 0 |
| `active_concurrency` | 16 | >= 0 |

## JSON configuration

Examples: [`deploy/config/packetloom.local.example.json`](../deploy/config/packetloom.local.example.json) and [`deploy/config/packetloom.docker.example.json`](../deploy/config/packetloom.docker.example.json) include explicit `features`. JSON decoding is strict: unknown keys are rejected.

Minimal feature examples:

```json
{
  "features": [],
  "data_dir": "/data",
  "projects": [{"id": "default"}]
}
```

```json
{
  "features": ["core", "search", "active", "context"],
  "data_dir": "/data",
  "proxy_addr": "0.0.0.0:18080",
  "api_addr": "0.0.0.0:18081",
  "projects": [{"id": "default"}]
}
```

Auth/TLS VPS example (fields shown only when their features are enabled):

```json
{
  "features": ["core", "search", "auth", "tls", "scope", "redaction", "limits", "context", "active", "network_guard", "connect_agent"],
  "data_dir": "/data",
  "proxy_addr": "0.0.0.0:18080",
  "api_addr": "0.0.0.0:18081",
  "api_allowed_hosts": ["packetloom.example.com:18081", "127.0.0.1:18081", "localhost:18081"],
  "allowed_clients": ["203.0.113.10/32"],
  "tls_cert_file": "/run/secrets/tls.crt",
  "tls_key_file": "/run/secrets/tls.key",
  "redaction": "on",
  "identities": [
    {
      "agent_id": "agent",
      "project_id": "lab",
      "token_file": "/run/secrets/agent.token",
      "permissions": ["capture", "read"]
    }
  ],
  "projects": [
    {
      "id": "lab",
      "allowed_hosts": [{"host": "example.com", "port": 443}],
      "allowed_cidrs": ["203.0.113.0/24"],
      "allow_private": false
    }
  ],
  "limits": {
    "max_concurrent_captures": 512,
    "admission_queue": 1024,
    "api_readers": 32,
    "max_body_bytes": 16777216,
    "max_ws_message_bytes": 1048576,
    "quota_bytes": 10737418240,
    "context_max_bytes": 65536,
    "retention": "168h"
  },
  "shutdown_timeout": "30s",
  "durability": "fast"
}
```

Key fields:

- `features`, `data_dir`, `proxy_addr`, `api_addr`, `api_allowed_hosts`, `allowed_clients`, `tls_cert_file`, `tls_key_file`, `identities`, `projects`, `limits`, `shutdown_timeout`, `durability` (`fast`/`full`), `redaction` (`on`/`off`), `capture_id_header`, `proxy_auth`, `anonymous_project`, `upstream_insecure`, `upstream_insecure_private`, `upstream_ca_file`.
- `panel_auto_login` is rejected.
- Destination filters are opt-in only with `scope` ON: empty `allowed_hosts` and `allowed_cidrs` allow any resolvable destination; `allow_private` controls loopback/private targets. With `scope` OFF the project is allow-all and private destinations are permitted.
- `upstream_insecure` and `upstream_insecure_private` accept invalid upstream certificates and default to `true` (local capture compatibility); set both to `false` in cloud/remote deployments.
- `redaction` semantics depend on the `redaction` feature as described above.

## Data directory

- `packetloom.db` plus WAL/SHM (SQLite: captures, versions, headers, bodies, blobs metadata, WebSocket messages, FTS tables, dynamic tokens and action journal; context snapshots are in memory with TTL).
- `blobs/` immutable content-addressed bodies.
- `ca/` proxy CA certificate and private key.
- `correlation.hmac.key` per-installation HMAC key for Context Pack correlations, generated at startup when the `context` feature is enabled. With `context` OFF this file is not created or read.
- `owner.lock.db` single-writer lock.

Back up the whole data directory while the service is stopped; backups contain private keys and captured secrets.
