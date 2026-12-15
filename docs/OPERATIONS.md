# Operations

## Running the service

- One process per data directory (`owner.lock.db` prevents concurrent writers).
- Primary deployment (Docker image):
  - Default bare profile: `docker compose up -d` with no config, secrets,
    provisioning, login, tokens or owner key. Default features are `core,search`.
    The container listens on `0.0.0.0:18080`/`0.0.0.0:18081`; Compose publishes
    `${PACKETLOOM_PROXY_PORT:-8888}:18080` and
    `${PACKETLOOM_API_PORT:-18081}:18081` on all host interfaces. Firewall or
    security-group exposure is the owner's responsibility, and the proxy is an
    open MITM proxy in this profile.
  - Auth/cloud profile: use `deploy/compose.cloud.example.yaml` (owner key, TLS,
    client CIDRs, exact Host allowlists, explicit features), or
    `sh deploy/provision.sh --project lab ...` for an auth-enabled config and
    `owner.key` + `agent.token` (`capture,read` by default;
    `--universal-agent` opt-in gives `capture,read,raw,active`; no worker
    tokens).
- Healthcheck: `packetloom healthcheck --url http://127.0.0.1:18081/readyz` (the bare Compose healthcheck) returns 0 only when persistence and capture admission are ready. For HTTPS use `--url https://.../readyz` with the correct SAN and `--cacert`; the cloud example uses `https://127.0.0.1:18081/readyz --cacert /run/secrets/tls.crt`.
- Optional native development build: `go build ./cmd/packetloom` and run `packetloom serve` with environment variables or `--config`; with no config it starts the bare profile on `0.0.0.0:18080`/`0.0.0.0:18081`, data directory `./packetloom-data`. Native binaries are for development and CI, not the primary deployment path.
- Startup logs the effective `features` list. On non-loopback listeners it logs warnings when `auth` is OFF (open proxy/API) and when `auth` is ON without `tls`.

## Configuration changes and migrations

- Features are selected by `PACKETLOOM_FEATURES` or JSON `features`; changing them requires a restart. Defaults are `core,search`; `features: []` or an empty `PACKETLOOM_FEATURES` is `core` only; unknown/empty entries and `connect_agent` without `auth` fail startup.
- Legacy configs without `features` that contain auth, TLS, scope, redaction, policy-limit or network-guard settings fail with a clear error listing the required features; they are never downgraded silently. Configs with feature-specific fields while the feature is OFF also fail (for example `allowed_clients` requires `network_guard`, project destination filters require `scope`, TLS files require `tls`, policy limit fields require `limits`).
- Turning features OFF has these operational effects:
  - `context` OFF: no Context Pack builder and no new `correlation.hmac.key` is
    created or read; `/v1/context*` returns 404 `feature_disabled`. An existing
    key file from a previous enablement is not deleted automatically; protect
    it as a secret.
  - `search` OFF: the FTS indexer does not start, `/v1/search` and MCP
    `traffic_search` are unavailable, the panel hides search; existing FTS
    tables/data are retained and not deleted.
  - `active` OFF: replay/probe routes and MCP tools are unavailable
    (`feature_disabled`); no active engine is built.
  - `limits` OFF: no policy quota/retention pass/body truncation/admission or
    active caps; existing data is not deleted by retention.
  - `redaction` OFF: redaction is disabled and views expose raw data; with
    `auth` ON this does not grant implicit `raw` to `read`.
  - `tls` OFF: listeners are plain HTTP/HTTP-proxy; MITM with the CA remains
    core.
  - `auth` OFF: config cannot declare owner key/identities/proxy_auth; owner and
    token files are not read; open access applies.
- Run `packetloom migrate` (with `--config PATH` or env-only configuration) to apply schema migrations and compact when needed before/after upgrades. In the bare Compose profile there is no config file: `docker compose run --rm --no-deps packetloom migrate`. The binary refuses to open a schema newer than it understands.
- Old JSON keys from removed features (for example `passive_socket`, `worker_token_file`, `snapshot_max_bytes`, `snapshot_max_transactions`) are rejected by strict decoding; `panel_auto_login` is rejected in all modes.
- Store migrations are transactional; v3 drops removed analysis tables and v4 adds the action journal and capture action columns.

## Backup and restore

Stop the service before copying the data directory or volume. Back up:

- The entire data directory while stopped: `packetloom.db` (+ WAL/SHM), `blobs/`, `ca/` (includes the proxy CA private key), `owner.lock.db`, and `correlation.hmac.key` when the `context` feature has been enabled and used (it is not created while `context` is OFF).

Backups contain captured credentials and private keys. Encrypt and restrict access to them. Restore by replacing the data directory contents and starting the service; the schema version and owner lock are checked on startup.

## Recovery of active operations

Replay and probe are idempotent by `client_operation_id` and require the `active` feature. A crash between dispatch and capture persistence can leave an action `unresolved`; Packetloom fails closed and will not resend it.

1. Stop packetloom (the CLI needs the exclusive data-directory lock).
2. Run `packetloom recover [--config PATH] [--project ID]`. In the bare Compose profile (no config file) use `docker compose run --rm --no-deps packetloom recover` so the Compose data directory/environment applies; for a config-mounted deployment pass `--config PATH`. This releases unsent reservations, closes actions whose complete capture exists, and reports remaining unresolved actions.
3. Inspect an unresolved action. If it must not be retried, close it with `packetloom recover [--config PATH] --abandon ACTION_ID --reason "..."`. The database records an audit entry; the operation stays non-resendable.

If a retry finds its captured evidence pruned by retention, it returns `operation_expired` (410) and is never retried automatically. Retention only prunes when the `limits` feature is ON.

## Retention, quotas and limits

- With `limits` OFF (default), there are no policy limits: `quota_bytes=0` is unlimited (no policy `quota_exceeded`), no retention pass deletes by age, request/response bodies and WebSocket payloads are not truncated by policy (`max_body_bytes=0`, streaming), capture admission/concurrency is unlimited, and active rate/concurrency limiting is a no-op. The UI shows `Unlimited`/ `(unlimited)`/`—` when a policy value is 0.
- Technical guardrails remain active regardless of `limits`: store state reservation and minimum free disk checks, SQLite reader pool (`APIReaders`; default 32), API/MCP request and response caps (1 MiB request; 1.125 MiB REST/MCP JSON responses; 64 KiB MCP WS payload), WebSocket engine memory cap (default 1 MiB per message when configured 0) and per-connection stored cap, Context Pack caps (1 MiB / 2000 captures), search bytes per side (16 KiB), and probe variant concurrency (4). Disk full or persistence degradation still fails readiness/writes in a controlled way. Enable `limits` for long-running deployments.
- With `limits` ON, captures, blobs and derived indexes are subject to `limits.quota_bytes`, `limits.retention`, body/WS truncation and admission/ active caps with the defaults/validations in [`CONFIGURATION.md`](CONFIGURATION.md).
- Captures referenced by active actions (`reserved`, `dispatching`, `unresolved`) are not deleted by retention.
- Full-text indexing runs in the background only when `search` is ON; `search_index_lag` indicates pending captures. With `search` OFF no indexer runs; existing FTS data is preserved.

## Hardening checklist

- Do not expose the default bare profile to untrusted networks. The proxy never returns 407, API/MCP/docs/metrics/panel are open, scope is allow-all (including private targets), redaction is off and policy limits are unlimited.
- For shared/remote use, enable `auth`, `tls`, `scope`, `redaction`, `limits` and `network_guard`; add `context`/`active`/`connect_agent` only if needed. Remember `connect_agent` requires `auth`.
- Configure `PACKETLOOM_KEY_FILE` (or `PACKETLOOM_KEY`) with `auth` ON; auth ON requires an owner key or configured identities. `panel_auto_login` is always rejected; `/ui/session` normally returns 404.
- Restrict Docker-published ports with the host firewall, Docker/iptables policy or cloud security group. On Linux, Docker can bypass UFW; bind an explicit host IP or configure the Docker forwarding path. Keep bare proxy/API on trusted networks only.
- Enable `tls` (`PACKETLOOM_TLS_CERT`/`PACKETLOOM_TLS_KEY`) or terminate TLS at a trusted reverse proxy; do not transmit credentials in clear text. Packetloom does not trust `X-Forwarded-Proto`; keep Host and Origin expectations consistent or terminate TLS directly in Packetloom. Include `127.0.0.1`/`localhost` SANs when the healthcheck uses HTTPS loopback.
- Keep the always-on Host/Origin guard in mind: with `network_guard` OFF dotted Host names are rejected (loopback, IP literals and single-label hostnames are accepted); with `network_guard` ON set `PACKETLOOM_ALLOWED_CLIENTS` and `PACKETLOOM_API_ALLOWED_HOSTS` explicitly (non-loopback API requires the allowlist). No CORS is emitted.
- Keep `panel_auto_login` disabled (it is rejected). Do not share `admin` credentials; dynamic tokens issued by `/v1/admin/tokens` cannot include `admin`. The `connect_agent` dialog requires an `admin` credential, shows the token once and never logs it.
- Set project destination filters (`allowed_hosts`, `allowed_cidrs`) with `scope` ON and avoid `allow_private`/`upstream_insecure*` unless required.
- Protect `/data`, backups, `ca/` private key, owner key/agent tokens and `correlation.hmac.key` when `context` is enabled.
- Never log or share the owner key, agent tokens or captured corpus.
- `/healthz`, `/readyz`, `/cert`, `/cert/download`, `/v1/capabilities` and `/ui*` are public and contain no corpus data. With `auth` OFF, `/docs`, `/docs/`, `/openapi.json`, `/metrics`, REST and MCP are also public; with `auth` ON they require credentials (docs/openapi accept Bearer or Basic with `read`; metrics/REST/MCP require Bearer/read).

## Logs and monitoring

Logs are structured JSON on stderr. The service logs startup/shutdown, feature set, degradation, warnings (auth OFF on non-loopback, auth ON without TLS on non-loopback, redaction disabled) and API errors with request IDs; it never logs credentials, authorization headers, query strings, bodies or issued tokens. `/metrics` exposes Prometheus text metrics for status, storage, FTS lag, admission and active operations (with `auth` OFF, the anonymous principal has `read` and the endpoint is public; with `auth` ON it requires `read`).
