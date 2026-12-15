# Packetloom Documentation

Packetloom is an autonomous HTTP(S)/HTTP2/WebSocket/SSE capture, storage and query service for authorized users. The default profile is bare: `docker compose up -d` runs with features `core,search`, no config/secrets/provisioning, no login/tokens/owner key, no policy limits, no redaction, no destination scope, no TLS listener, no Context Packs, no replay/probes and no Connect agent UI. Use the authenticated/cloud deployment for shared or remote hosts.

## Reading order

1. [`../README.md`](../README.md) — overview, feature table and quick start.
2. [`QUICKSTART.md`](QUICKSTART.md) — bare Docker capture/query walkthrough and auth/cloud path.
3. [`CONFIGURATION.md`](CONFIGURATION.md) — feature matrix, defaults, conditional validation, environment variables, JSON configuration and limits.
4. [`API.md`](API.md) — REST v1, MCP, auth modes, feature gating, capabilities and panel behavior.
5. [`ARCHITECTURE.md`](ARCHITECTURE.md) — components, feature wiring, storage and data flow.
6. [`OPERATIONS.md`](OPERATIONS.md) — backup, restore, migrations, recovery, limits and hardening.
7. [`DEPLOYMENT.md`](DEPLOYMENT.md) — bare Docker exposure, auth/TLS cloud deployment and provisioning.
8. [`AUTHORIZED_USE.md`](AUTHORIZED_USE.md) — authorized-use notice.
9. [`../SECURITY.md`](../SECURITY.md) and [`../CONTRIBUTING.md`](../CONTRIBUTING.md).

## What Packetloom does

- Runs an MITM proxy with its own CA and optional destination filters (`scope` feature), capturing HTTP(S), HTTP/2, WebSocket and SSE traffic. The MITM CA is core; listener TLS is the opt-in `tls` feature.
- Persists a per-project corpus in SQLite WAL and immutable blobs, with optional policy limits (`limits` feature: quota, retention, body truncation, admission and active caps). With `limits` off (default), policy limits are unlimited and technical memory/streaming guardrails remain.
- Exposes REST v1 and MCP Streamable HTTP with open access when `auth` is OFF (anonymous principal `capture,read,raw`, plus `active` when enabled; never `admin`) or owner key/identity credentials when `auth` is ON. Full-text search is enabled by default (`search`); Context Packs (`context`) and replay/probes (`active`) are opt-in.
- Uses an always-on Host/Origin guard for DNS-rebinding and CSRF mitigation, with optional `network_guard` for explicit Host allowlists and client CIDR restrictions.
- Serves a local panel and OpenAPI/Swagger UI on the API listener; the panel boots from public `/v1/capabilities`, hides login in auth OFF, hides search when `search` is OFF, and shows the Connect agent dialog only when `auth` and `connect_agent` are ON.
- Supports authenticated/cloud deployment via `deploy/compose.cloud.example.yaml` (owner key, TLS, allowlists, explicit features) and `deploy/provision.sh` (owner key + agent token, default `capture,read`; `--universal-agent` for `capture,read,raw,active`; no worker tokens).

## What Packetloom does not do

- No crawling, automated scanning, fuzzing or agent dispatch.
- No arbitrary URL fetch or command execution from the API.
- No high availability or multi-writer clustering: one process owns a data directory.
- No security verdicts: probe flags and completions are not vulnerability confirmations.
- No login, tokens, owner key, policy limits, redaction, destination scope, listener TLS, Context Packs, replay/probes or Connect agent UI in the default bare profile.
