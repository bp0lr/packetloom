# Deployment

## Default bare Docker profile

`docker compose up -d` with the repository's `compose.yaml` starts the bare profile: no config file, no secrets, no provisioning step, no owner key, no tokens, no login, no policy limits, no redaction, no destination scope, no TLS listener, no Context Packs, no replay/probes and no Connect agent UI. Default features are `core,search` (`core` implicit).

- Container listeners: `0.0.0.0:18080` (proxy) and `0.0.0.0:18081` (API/panel).
- Host publication: `${PACKETLOOM_PROXY_PORT:-8888}:18080` and `${PACKETLOOM_API_PORT:-18081}:18081` on **all interfaces**.
- Data: a minimal `packetloom-data-init` service creates the Docker volume directory and chowns it to `10001:10001`; the service runs as UID/GID 10001 with a read-only root filesystem, dropped capabilities and `/tmp` tmpfs.
- Healthcheck: `http://127.0.0.1:18081/readyz` inside the container.

Because Compose publishes ports on all interfaces, **the owner controls exposure** with the host firewall, Docker/iptables policy or cloud security group. On Linux, Docker-published ports can bypass UFW rules; apply rules to the Docker forwarding path (for example the `DOCKER-USER` chain) or bind an explicit host IP in the port mapping. Restrict or replace the mapping when only loopback access is intended. Optional Compose variables: `PACKETLOOM_PROXY_PORT`, `PACKETLOOM_API_PORT`, `PACKETLOOM_DATA_VOLUME`, `PACKETLOOM_SUBNET`, `PACKETLOOM_FEATURES`.

### Warning: open MITM proxy and no policy limits

In bare mode the proxy never returns 407, the API/MCP/docs/metrics/panel are open without credentials, the anonymous principal has `capture,read,raw` (plus `active` when enabled) and never `admin`, destination scope is ALLOW ALL (including private/loopback targets), redaction is disabled, and policy limits are unlimited. Any client that can reach the published proxy can capture traffic through it and any client that can reach the API can read the corpus. Use this profile only on trusted networks or behind a firewall, and enable `auth`, `tls`, `scope`, `redaction`, `limits` and `network_guard` for shared or remote deployments.

### Enabling features in the default Compose file

Set `PACKETLOOM_FEATURES` in the environment or `.env`:

```sh
PACKETLOOM_FEATURES=core,search,active,context docker compose up -d
```

`features: []` or an empty `PACKETLOOM_FEATURES` means `core` only. Unknown features, empty entries and `connect_agent` without `auth` fail startup. Legacy configs declaring auth/TLS/scope/redaction/policy-limit/network settings without `features` fail with a clear error naming the required features.

## Authenticated cloud deployment

[`../deploy/compose.cloud.example.yaml`](../deploy/compose.cloud.example.yaml) is the managed auth/TLS example. It enables:

```text
PACKETLOOM_FEATURES=core,search,auth,tls,scope,redaction,limits,network_guard
```

Add `connect_agent` if you want the panel's single-agent connection dialog (it requires `auth`). The example requires:

- an owner key file mounted as a secret (`PACKETLOOM_KEY_FILE`);
- TLS certificate/key mounted read-only (`PACKETLOOM_TLS_CERT`/ `PACKETLOOM_TLS_KEY`) and feature `tls`;
- a client CIDR allowlist (`PACKETLOOM_ALLOWED_CLIENTS`);
- an exact Host allowlist (`PACKETLOOM_API_ALLOWED_HOSTS`);
- `PACKETLOOM_UPSTREAM_INSECURE=false` and `PACKETLOOM_UPSTREAM_INSECURE_PRIVATE=false`;
- durable data and secrets volumes, non-root UID 10001, read-only root filesystem, dropped capabilities and memory/CPU/PID limits.

The TLS certificate must be valid for the public hostname and include `127.0.0.1` and/or `localhost` in its SANs because the cloud healthcheck queries `https://127.0.0.1:18081/readyz` with `--cacert /run/secrets/tls.crt`, and internal replay connects to the HTTPS proxy over loopback.

### Provisioning for auth deployments

`deploy/provision.sh` is for auth-enabled deployments, **not** for the default bare Compose profile:

```sh
sh deploy/provision.sh --project lab --host example.com:443
```

It generates:

- `deploy/secrets/owner.key` (owner key, all permissions);
- `deploy/secrets/agent.token` with `capture` and `read` permissions by default (`--universal-agent` opt-in gives that single token `capture,read,raw,active` and adds the `active` feature);
- a config with explicit `features`: `core,search,auth,scope,redaction,limits,network_guard` (enable `context` or `active` explicitly when needed), `redaction: "on"`, explicit `limits`, project scope and one identity using `/run/secrets/agent.token`.

It does not generate worker tokens. Options: `--host HOST:PORT` and `--cidr CIDR` are opt-in destination restrictions (repeatable; without them the project is allow-all); `--allow-private` permits private destinations; `--force-rotate` rotates existing secrets; `--secrets-dir` and `--config-out` override output paths. To enable listener TLS, mount the cert/key, set `PACKETLOOM_TLS_CERT`/`PACKETLOOM_TLS_KEY` and add `tls` to `features`. The provisioned config is not mounted by the bare `compose.yaml`; use the cloud example or an explicit `--config`/secret mount for auth deployments.

### Environment variables for a single-owner cloud instance

```sh
PACKETLOOM_FEATURES=core,search,auth,tls,scope,redaction,limits,network_guard
PACKETLOOM_KEY_FILE=/run/secrets/packetloom-key       # 64-hex or base64, mode 0600
PACKETLOOM_DATA_DIR=/data
PACKETLOOM_PROXY_ADDR=0.0.0.0:18080
PACKETLOOM_API_ADDR=0.0.0.0:18081
PACKETLOOM_API_ALLOWED_HOSTS=packetloom.example.com:18081,127.0.0.1:18081,localhost:18081
PACKETLOOM_ALLOWED_CLIENTS=203.0.113.10/32,127.0.0.1/32,::1/128
PACKETLOOM_TLS_CERT=/run/secrets/tls.crt
PACKETLOOM_TLS_KEY=/run/secrets/tls.key
```

Generate the key with `packetloom keygen`. Do not put keys in the image, repository, logs or command line arguments; mount them as secret files (regular files, <= 4 KiB, mode 0600, no symlink). `panel_auto_login` is rejected in all modes: auth OFF is already open, auth ON requires login.

Auth ON requires an owner key or at least one configured identity. With `tls` OFF on a non-loopback listener, Packetloom logs a warning that tokens and captured credentials travel in clear text; enable `tls` or terminate TLS at a trusted reverse proxy. Tunnel configuration of the client (CA trust, proxy host and port, `AllowedClients` CIDRs, Host allowlist) must match the deployment.

## Reverse proxy considerations

- `PACKETLOOM_ALLOWED_CLIENTS` checks the direct TCP peer address, never `X-Forwarded-For`. If a reverse proxy connects locally, allow its address and protect the proxy itself. Loopback is always allowed for local healthchecks and internal replay.
- With `network_guard` ON, the Host guard requires the exact `host` or `host:port` presented to Packetloom to match `PACKETLOOM_API_ALLOWED_HOSTS`/ `api_allowed_hosts`; a non-loopback API listener requires a non-empty allowlist. Add the public hostname and port.
- The Origin guard is always on and accepts only the same origin as the validated Host (missing Origin is allowed for CLI/agents; foreign/repeated Origin returns 403 `origin_forbidden`). No CORS is emitted. Keep Host, Origin and TLS scheme consistent behind a reverse proxy; `X-Forwarded-Proto` is not trusted.
- With `network_guard` OFF (default), the Host guard accepts loopback, IP literals and single-label hostnames and rejects dotted hostnames with 403 `host_forbidden`. Do not access a bare deployment via a dotted DNS name without enabling `network_guard` and adding it to the allowlist.
- With `auth` ON, `/docs`, `/docs/`, `/openapi.json` and `/metrics` require a `read` credential; `/cert`, `/cert/download`, `/healthz`, `/readyz`, `/v1/capabilities` and `/ui*` remain public (panel data endpoints require auth). With `auth` OFF, all of these are public.
- Keep one Packetloom process per data volume; do not scale writers behind a shared volume.

## Optional native build (development only)

The container image is the primary deployment. Native binaries are intended for development, tests and CI:

```sh
CGO_ENABLED=0 go build -trimpath -o packetloom ./cmd/packetloom
```

With no config or env overrides, the native binary starts the bare profile on `0.0.0.0:18080`/`0.0.0.0:18081` with data directory `./packetloom-data`. Set `PACKETLOOM_PROXY_ADDR`/`PACKETLOOM_API_ADDR` to loopback for local-only use. Keep the data directory on a local filesystem (avoid network filesystems for SQLite) and protect the key/token files, TLS key, data directory and backups with appropriate OS permissions.
