# Architecture

Packetloom is a single Go service with a local panel and embedded OpenAPI documentation served from the API listener. It is OS-agnostic: no Unix sockets are required and platform-specific filesystem behavior is isolated behind build-tagged helpers. The default profile is bare (`core,search`); optional features are selected at startup and wired through the configuration, composition, API/MCP and panel layers.

## Components

- **`cmd/packetloom`** — CLI (`serve`, `migrate`, `recover`, `keygen`, `healthcheck`, `version`), feature-based composition, readiness, signals and shutdown. Startup conditions retention, FTS indexing, ContextBuilder and HMAC key, active engine, TokenAdmin loading, auth rate limiter, TLS listeners, network guard and redaction on the resolved feature set.
- **`internal/config`** — strict JSON/env loading, feature set parsing and defaults (`Features` bitmask; `core` implicit; absent = `core,search`; explicit empty = `core`), conditional validation and fail-closed legacy migration, key and token authentication (constant-time comparisons), principal permissions, and the open-access (`auth` OFF) anonymous principal. Open access builds an anonymous principal with `capture|read|raw` plus `active` when the active feature is ON (never `admin`); auth OFF does not read owner/token files. Auth ON builds the owner key and static identities, enables proxy auth and auth rate limiting, and requires at least one credential.
- **`internal/capture`** — MITM proxy (fork of the MIT go-mitmproxy engine) with streaming request/response/WebSocket/SSE capture, destination scope checks (allow-all/private when `scope` is OFF), CA management (always core), optional TLS on the proxy listener (`tls`), admission limits (no-op when `limits` is OFF) and internal replay header handling. Auth OFF never returns 407; the Basic username is used as session label (reserved labels dropped) and only a verified internal replay token keeps the internal principal. Auth ON enforces proxy credentials, client CIDRs (`network_guard`) and auth rate limits.
- **`internal/store`** — single-writer SQLite (WAL) plus immutable content-addressed blobs. Tables cover captures, versions, headers, bodies, blobs, WebSocket messages, FTS index, dynamic tokens, and the idempotent action journal (`actions`, `action_variants`, `action_audit`). Context snapshots are in memory with TTL. With `limits` OFF, quota 0 is unlimited and retention is not scheduled; technical guardrails (state reserve, free disk, reader pool) remain. The FTS indexer is started only when `search` is ON, and existing FTS tables are preserved when it is OFF.
- **`internal/context`** — deterministic, budgeted, redacted Context Packs, extracted only when the `context` feature is ON. Extraction groups operations by method/host/path template, field distributions, WebSocket transitions, omissions and completeness. Optional HTTP correlations emit only opaque HMAC-SHA-256 scopes using a per-installation key (`correlation.hmac.key`, created only when `context` is enabled) and require the `raw` permission. The feature OFF path has no builder and does not create the key; `/v1/context*` and MCP `traffic_context` are unavailable. Redaction behavior is controlled by the `redaction` feature: OFF disables redaction and exposes raw views (without granting implicit `raw` to `read` when `auth` is ON); ON enables redaction and `raw` requirements.
- **`internal/agentops`** — search/site-map/status/metrics, dynamic tokens, replay and access-control probes (same-host only, captured through the local proxy with an internal principal), idempotent action journal orchestration, canonical operation digests and offline recovery. Search is gated by the `search` feature; dynamic tokens and admin by `auth`; replay/probes and the active engine by `active`. With `limits` OFF the active limiter is a no-op (`Unlimited` flag) while probe variant concurrency remains a technical guardrail.
- **`internal/api`** — REST v1, MCP Streamable HTTP, middleware (always-on Host/Origin guard, secure headers, body limits, request IDs, optional client CIDs/network_guard), public `/v1/capabilities`, local panel and embedded OpenAPI/Swagger UI. Feature-gated routes return HTTP 404 `feature_disabled` before auth/store work. Auth OFF injects the anonymous principal and makes docs/openapi/metrics/panel public; Auth ON requires Bearer/Basic credentials (docs accept Bearer or Basic with `read`) and protects REST/MCP/metrics. `/cert`, `/v1/capabilities`, `/healthz`, `/readyz` and `/ui*` are always public. The panel boots from `/v1/capabilities`, hides login/token storage in auth OFF, hides search when `search` is OFF, and shows the single-agent Connect dialog only when `auth` and `connect_agent` are ON.
- **`internal/bodytext`** — bounded decoding of compressed bodies (gzip, deflate, brotli, zstd) and text detection.

## Data flow

1. A client sends HTTP/HTTPS/WebSocket/SSE traffic through the proxy. With `auth` OFF no proxy credentials are required; with `auth` ON Basic credentials are required. The optional Basic username sets the session label in both modes.
2. `internal/capture` validates destination scope (allow-all/private when `scope` is OFF) and streams observed traffic to the store. With `limits` OFF, body/WS storage is not truncated by policy (`max_body_bytes=0`) and capture admission is unlimited, while technical memory/streaming caps remain.
3. The store persists the capture transactionally. When `search` is ON the FTS indexer updates the index in the background; when OFF no indexer runs.
4. Agents query the corpus through REST/MCP using the anonymous principal (auth OFF) or the project/permissions derived from their credential (auth ON). With `redaction` OFF views expose raw data; with it ON default views and lists redact unless the credential has `raw`. Read views still require `read`, and raw bodies/views/raw filters require `raw`.
5. Context Pack requests (feature `context`) anchor all pages to a fixed `snapshot_seq` watermark (`ErrSnapshotExpired` fails closed if it ages out). Correlations require `raw` and emit only opaque HMAC scopes.
6. Replay/probe operations (feature `active`) validate input, reserve an operation identity in SQLite, dispatch through the local proxy, and record terminal/unresolved state. Retries reconstruct results from stored captures without resending. Auth ON requires `read+active`; auth OFF the anonymous principal includes `active` only when the feature is ON.

## Host, Origin and TLS

- `secureHeadersMiddleware` and `originMiddleware` are always active core protections. Origin must be absent (non-browser clients) or exactly one same-origin value matching the validated Host; no CORS is emitted. This is the CSRF boundary for local panels/APIs.
- `hostMiddleware` is always active for DNS-rebinding protection. With `network_guard` OFF it accepts loopback, IP literals and single-label hostnames and rejects dotted hostnames; with `network_guard` ON it uses the explicit Host allowlist (`api_allowed_hosts`, mandatory for non-loopback API) and client CIDR allowlist (`allowed_clients`, loopback always allowed). The MCP SDK's `DisableLocalhostProtection` is aligned with `network_guard` OFF because Packetloom's own guard applies.
- MITM HTTPS with the Packetloom CA is core. The `tls` feature only enables TLS on Packetloom's own listeners (API/panel and HTTPS-proxy mode); it requires a valid cert/key pair. Auth ON without TLS on non-loopback listeners logs a warning.

## Action journal and recovery

- `actions` holds `(project_id, action, operation_id)` identity, canonical `command_sha256`, state (`reserved`, `dispatching`, `terminal`, `unresolved`, `abandoned`, `expired`), safe error class and metadata.
- `action_variants` tracks each probe variant (or the single replay operation) with its own digest, state and capture ID.
- Captures generated by an action carry `action_operation_id`, `action_kind` and `action_variant_index`. `FinalizeCapture` marks the variant terminal in the same transaction as the capture, and refreshes the parent action state.
- On startup, recovery releases unsent reservations, closes actions with complete captured evidence as terminal, and leaves ambiguous states unresolved. `packetloom recover` (offline; works with env-only config and a `--config` path) reconciles and can abandon an unresolved action with an audit record.
- Retention (only when `limits` is ON) excludes captures referenced by reserved/dispatching/unresolved actions. Terminal actions become `expired` tombstones when their evidence is pruned; retries return `operation_expired` and are never resent.

## Concurrency and durability

- One process owns a data directory via `owner.lock.db`; SQLite uses WAL and a single writer connection. Readers use separate read connections bounded by `APIReaders`/`ReaderLimit` (technical guardrail, default 32).
- Capture writes use group commit; `durability: fast` uses `synchronous=NORMAL`, `durability: full` syncs every blob and uses `synchronous=FULL`.
- Context snapshots and pagination cursors live in memory with a TTL; expiry fails closed.
- Internal replay connections are authenticated with an in-memory token and are the only principals allowed to set internal replay/action headers. All `X-Packetloom-*` headers are stripped from external requests and never forwarded upstream.
- With `limits` OFF technical guardrails still bound memory and concurrency: store state reserve/free disk, reader pool, API/MCP request/response caps, WS engine per-message memory cap, Context Pack caps, search indexing bytes per side and probe concurrency.

## Platform support

- Linux, macOS and Windows (amd64/arm64) are supported for the Go binary.
- Platform-specific operations (`syncDir`, disk free space, managed-directory ownership checks) live in files with build tags.
- Docker Compose is the primary deployment path; nothing in the product requires a shell or Unix socket.
