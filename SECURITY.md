# Security Policy

Packetloom captures HTTP(S)/WebSocket traffic, stores captured data, and can replay captured requests when the `active` feature/permission is enabled. Use it only on systems you own or are explicitly authorized to test.

## Reporting a vulnerability

Report security issues privately through the repository's GitHub Security Advisory feature. Include a minimal reproduction, affected version/commit, and impact. Do not include real credentials, production traffic, or third-party data in reports.

## Security model

- **Default bare profile is intentionally open.** With no configuration, features are `core,search`, `auth` is OFF, and the Docker image listens on `0.0.0.0:18080`/`0.0.0.0:18081` with Compose publishing both ports on all host interfaces. There is no config/secrets/provisioning step, no owner key, no tokens, no login, no policy limits, no redaction, no destination scope, no TLS listener, no Context Packs, no replay/probes and no Connect agent UI. Any client that can reach the proxy can capture traffic, and any client that can reach the API can read it/configuration surfaces. Restrict exposure with a firewall, Docker/network policy or cloud security group; on Linux, Docker-published ports can bypass UFW rules. The owner controls exposure.
- **Auth OFF (`allow_all`).** When feature `auth` is OFF:
  - the API injects an anonymous principal (`agent_id: "anonymous"`) with
    `capture`, `read`, `raw`, plus `active` only when the `active` feature is ON;
    it never has `admin`;
  - the proxy never responds 407; an optional Basic username is used as the
    session label (reserved labels `anonymous`, `panel`, `packetloom`,
    `packetloom-replay` normalize empty); only the verified internal replay
    token keeps the internal principal;
  - REST, MCP, `/docs`, `/docs/`, `/openapi.json`, `/metrics` and panel data
    require no `Authorization` header;
  - owner/token files are not read, static identities/keys are rejected by
    configuration validation, dynamic tokens and `/v1/admin/tokens*` are
    unavailable (404 `feature_disabled`), and no auth rate limiter runs;
  - the panel has no login/logout, does not read/write `localStorage` and sends
    no `Authorization` header.
- **Auth ON.** Requires an owner key or at least one configured identity. The owner key grants all permissions on the owner project; it authenticates:
  - proxy requests through `Proxy-Authorization: Basic` (username = session
    label, password = key);
  - REST and MCP through `Authorization: Bearer <key>`;
  - docs/openapi via Bearer or Basic (password = key/token, username ignored). Proxy authentication is always mandatory in auth ON mode (missing/invalid credentials are rejected), the panel requires a token and stores it in `localStorage`, `/metrics`/REST/MCP require `read`, and `/v1/admin/tokens*` requires `admin`. `panel_auto_login` is rejected; `/ui/session` normally returns 404. Failed auth attempts are rate limited per client IP with exponential backoff and a bounded in-memory map (process-local, resets on restart). Dynamic tokens issued by admin cannot include `admin`.
- **Static identities and permissions.** JSON config can define multiple identities/projects with `capture`, `read`, `raw`, `active`, `admin` and token files (regular files, mode 0600, >= 16 printable ASCII chars, no duplicate tokens). `raw` requires `read`.
- **Host/Origin guard (always core; DNS rebinding and CSRF).** Secure response headers and Origin validation are always active: a missing Origin (CLI/agents) is allowed, exactly one same-origin Origin matching the validated Host is allowed, and foreign/repeated/malformed Origin gets 403 `origin_forbidden`. No CORS is emitted. Host validation runs before routing: with `network_guard` OFF (default) it accepts loopback, IP literals and single-label hostnames and rejects dotted hostnames with 403 `host_forbidden`; a dotted DNS name needs `network_guard` ON plus an explicit allowlist. With `network_guard` ON, `api_allowed_hosts` is an exact Host allowlist and is required for non-loopback API listeners; `allowed_clients` restricts client CIDRs (loopback is always allowed for local healthchecks/internal replay). The MCP SDK localhost protection is disabled exactly when `network_guard` is OFF so Packetloom's own guard applies.
- **Upstream TLS verification.** `upstream_insecure` and `upstream_insecure_private` default to `true` for local compatibility; set both to `false` (or via `PACKETLOOM_UPSTREAM_INSECURE*`) in deployments that must reject invalid upstream certificates. The cloud example sets both false.
- **TLS.** MITM HTTPS with the Packetloom CA and public `/cert` are always core. Feature `tls` (OFF by default) enables TLS (minimum 1.2) on Packetloom's own listeners (API/panel and HTTPS-proxy mode) and requires a valid cert/key pair; internal replay/probe verifies the configured certificate. Auth ON on non-loopback listeners without `tls` logs a warning and sends credentials in clear text; enable `tls` or terminate TLS at a trusted reverse proxy. Include `127.0.0.1`/`localhost` SANs when the healthcheck uses HTTPS loopback. Behind a TLS-terminating reverse proxy, keep Host/Origin expectations consistent and do not trust forwarded client IPs for the allowlist.
- **Redaction and raw access.** Feature `redaction` is OFF by default: redaction is disabled and lists/views expose raw data. This does not grant implicit `raw` to `read` credentials when `auth` is ON. With `redaction` ON, default views redact sensitive headers, URLs, query parameters and JSON values unless the credential has `raw`; `raw` is required for raw bodies, `view=raw`, raw filters, full-text search and Context Pack correlations; `redaction: "off"` conflicts with the feature. Correlations emit only opaque HMAC scopes, never selector values. `correlation.hmac.key` is created at startup when `context` is enabled and is included in backups.
- **Limits.** Feature `limits` is OFF by default: no policy quota (quota 0 = unlimited; no policy `quota_exceeded`), no age retention, no body/WS truncation (`max_body_bytes=0` streaming), admission limiter no-op, active rate/concurrency limiter no-op. Technical guardrails remain active to prevent resource exhaustion: store state reserve/free disk checks, SQLite reader pool, API/MCP request/response caps (1 MiB request, 1.125 MiB responses, 64 KiB MCP WS payload), WebSocket engine memory cap/per-connection cap, Context Pack caps (1 MiB / 2000 captures), search bytes per side (16 KiB), and probe concurrency (4). Disk full or persistence degradation can fail writes/readiness in a controlled way; enable `limits` for long-running deployments.
- **Context, active and connect_agent features are off by default.**
  - `context` OFF: no ContextBuilder and no new `correlation.hmac.key`;
    `/v1/context*` returns 404 `feature_disabled`; MCP tool absent.
  - `active` OFF: no active engine; replay/probe routes return 404
    `feature_disabled`; MCP tools absent. When ON, replay/probe use an
    idempotent SQLite action journal with atomic reservation, conflict
    detection, fail-closed `unresolved` states and offline recovery
    (`packetloom recover`). Internal action headers are honored only for
    internal replay connections and stripped from external clients.
  - `connect_agent` OFF: no token/connection UI. It requires `auth`; when ON with
    `auth`, the panel dialog creates one scoped dynamic token via
    `/v1/admin/tokens` (requires an `admin` credential), shows it once and offers
    copy/download of a `.env` snippet; tokens are never logged.
- **Feature validation.** Unknown features, empty entries, `connect_agent` without `auth`, and feature-specific settings while their feature is OFF fail startup. Legacy configs without `features` but with auth/TLS/scope/redaction/ policy-limit/network settings fail with a clear error listing required features; no silent downgrade.
- **Logs and metadata.** The owner key, agent tokens, authorization headers, captured bodies and query strings are never logged; error codes are bounded. `/v1/capabilities` is public and minimal (feature names/booleans, no secrets, project IDs, paths, owners, limits or build metadata). `/healthz`, `/readyz`, `/cert`, `/cert/download`, `/v1/capabilities` and `/ui*` are always public and data-free. With `auth` ON, `/docs`, `/docs/`, `/openapi.json` and `/metrics` require authentication; with `auth` OFF they are public.

## Known limitations

- The repository stores traffic data unencrypted at rest. Use full-disk or volume encryption when required.
- The default bare profile provides no access control, redaction, destination scope or policy limits and publishes ports on all interfaces; do not expose it to untrusted networks.
- `/metrics` and authentication rate limiting are process-local; there is no built-in distributed rate limiter or HA/cluster mode. Run one writer per data directory.
- SSRF/destination scope is controlled by project `allowed_hosts`, `allowed_cidrs` and `allow_private` only when feature `scope` is ON; with `scope` OFF all destinations including private/loopback are allowed. The owner key and admin credentials are privileged; do not share them with untrusted clients.
- Captured data is untrusted input. Packetloom never renders captured content as HTML and serves bodies as attachments, but consumers must treat captured values as suspicious.
- With `limits` OFF, disk exhaustion is possible; monitor free space or enable `limits`.
- The project is provided without warranty; see [`LICENSE`](LICENSE).
