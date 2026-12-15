# Quickstart

Packetloom's primary deployment is the Docker image (Linux containers). The default profile is **bare**: `docker compose up -d` requires no config file, secrets, provisioning script, login, token, owner key, policy limits, redaction, destination scope, TLS listener, Context Packs, replay/probes or Connect agent UI. Native Go builds are for development and CI only.

## 1. Start the default bare profile

```sh
docker compose up -d
docker compose ps
```

`compose.yaml` builds/starts the `packetloom:local` image with:

- `PACKETLOOM_FEATURES` defaulting to `core,search` (search ON, everything else opt-in OFF);
- `PACKETLOOM_DATA_DIR=/data`, `PACKETLOOM_PROXY_ADDR=0.0.0.0:18080`, `PACKETLOOM_API_ADDR=0.0.0.0:18081`;
- published ports `${PACKETLOOM_PROXY_PORT:-8888}:18080` (proxy) and `${PACKETLOOM_API_PORT:-18081}:18081` (API/panel) on **all host interfaces**;
- a minimal init service that creates `/vol/data` and chowns it to `10001:10001` (the service runs non-root with a read-only root filesystem);
- healthcheck `http://127.0.0.1:18081/readyz`.

Because ports are published on all interfaces, the owner must restrict access with a host firewall, Docker network policy or cloud security group. On Linux, Docker-published ports can bypass UFW rules; use the Docker/iptables policy or bind an explicit host IP. **An unauthenticated MITM proxy is an open proxy**; run this profile only on trusted networks or behind a firewall.

There is no policy quota, retention, body truncation, redaction, destination scope, TLS on Packetloom listeners, Context Packs, replay/probes or Connect agent dialog in this default profile. The proxy never responds 407 and API/MCP/docs/metrics/panel need no `Authorization` header.

## 2. Install the client CA

The CA page and download are public:

```sh
curl --noproxy '*' http://127.0.0.1:18081/cert/download -o packetloom-ca.pem
# or open http://127.0.0.1:18081/cert in a browser for trust instructions
```

The same public certificate is available at `/v1/ca.pem` (anonymous access in the bare profile; with auth ON any valid credential is required).

## 3. Capture traffic without credentials

With `auth` OFF, the proxy never asks for credentials. An optional HTTP Basic username is used as the session label; no password or token is required:

```sh
curl --proxy http://session-a@127.0.0.1:8888 \
  --cacert packetloom-ca.pem \
  https://example.com/ -i
```

Reserved session labels (`anonymous`, `panel`, `packetloom-replay`) normalize to no session. Responses include `X-Packetloom-Capture-Id` with the new capture ID (unless disabled by config). The MITM CA is core and works without TLS listeners. With `scope` OFF (default), destinations are allow-all, including private/loopback destinations; enable `scope` and configure `allowed_hosts`/`allowed_cidrs`/`allow_private` to restrict them.

## 4. Query, search and open the panel

No token is needed in auth OFF mode. The anonymous principal has `capture`, `read` and `raw` (plus `active` when the `active` feature is ON) and never `admin`.

```sh
curl --noproxy '*' 'http://127.0.0.1:18081/v1/capabilities'
curl --noproxy '*' 'http://127.0.0.1:18081/v1/captures?view=compact&session=session-a'
curl --noproxy '*' 'http://127.0.0.1:18081/v1/search?q=example&session=session-a'
curl --noproxy '*' 'http://127.0.0.1:18081/v1/status'
```

Search is enabled by default and requires `raw` permission (the anonymous principal has it). MCP clients use `POST http://127.0.0.1:18081/mcp` with `Accept: application/json, text/event-stream` and no authorization header.

- Panel: `http://127.0.0.1:18081/ui/` — boots from `/v1/capabilities`, shows an "Open access" badge, has no login/logout, stores no token and sends no `Authorization` header.
- Swagger UI/OpenAPI: `http://127.0.0.1:18081/docs/` and `/openapi.json` are public in auth OFF mode.
- `/v1/context`, `/v1/captures/{id}/context`, replay/probe and `/v1/admin/tokens` return HTTP 404 with code `feature_disabled` while their features are off.

## 5. Opt into features in the bare profile

Set `PACKETLOOM_FEATURES` in the environment or `.env` and restart:

```sh
PACKETLOOM_FEATURES=core,search,context,active docker compose up -d
```

- `context` ON enables Context Packs and creates `correlation.hmac.key` on first use. Correlations require `raw` (present in the bare anonymous principal).
- `active` ON enables replay/probes and adds `active` to the anonymous principal (never `admin`). With `limits` OFF the active rate/concurrency limiter is a no-op.
- `search` can be disabled with `PACKETLOOM_FEATURES=core` (or empty JSON `features: []`): no indexer starts, `/v1/search` returns `feature_disabled`, the MCP tool is absent and the panel hides search and the Search index stat; existing FTS tables/data remain.
- Unknown feature names and `connect_agent` without `auth` are startup errors.
- A setting belonging to a disabled feature fails startup; legacy configs without `features` and with auth/TLS/scope/redaction/policy-limit/network settings fail with a clear error listing required features.

Context correlation example (with `context` enabled, no Authorization needed):

```sh
curl --noproxy '*' -X POST -H "Content-Type: application/json" \
  http://127.0.0.1:18081/v1/context -d '{
    "filter": {"session": "session-a"},
    "correlations": [{
      "name": "account",
      "selectors": [{"source": "request", "location": "query", "name": "account_id"}]
    }]
  }'
```

Replay/probe example (with `active` enabled):

```sh
curl --noproxy '*' -X POST -H "Content-Type: application/json" \
  http://127.0.0.1:18081/v1/captures/cap_ID/replay -d '{
    "client_operation_id": "op-001",
    "mutations": {"headers_set": {"X-Role": "admin"}}
  }'

curl --noproxy '*' -X POST -H "Content-Type: application/json" \
  http://127.0.0.1:18081/v1/captures/cap_ID/probe -d '{
    "client_operation_id": "probe-001",
    "template": "auth_strip"
  }'
```

A repeated request with the same operation identity returns the recorded result without resending. Different parameters under the same ID return 409 conflict; ambiguous crashes remain unresolved and require offline recovery.

## 6. Auth-enabled flow (cloud/remote deployments)

Do **not** use the bare default Compose profile for untrusted networks. For an authenticated deployment:

```sh
sh deploy/provision.sh --project lab --host example.com:443
# creates deploy/secrets/owner.key and deploy/secrets/agent.token
# (default permissions capture,read), and a config with explicit features:
# core,search,auth,scope,redaction,limits,network_guard
```

`--universal-agent` is optional and makes that single `agent.token` have `capture,read,raw,active` and adds the `active` feature. Enable `context` or `active` explicitly when needed. Provisioning generates no worker tokens. Use `--host`/`--cidr` to restrict destinations (opt-in; without them the project is allow-all), `--allow-private` for private targets, and `--force-rotate` to rotate existing credentials.

For cloud TLS, client CIDRs, exact Host allowlists and the owner key secret, use [`../deploy/compose.cloud.example.yaml`](../deploy/compose.cloud.example.yaml) (see [`DEPLOYMENT.md`](DEPLOYMENT.md)). It enables `core,search,auth,tls,scope,redaction,limits,network_guard` (plus opt-in `context`/`active`) and mounts the owner key and TLS cert/key as secrets. Its TLS healthcheck queries `https://127.0.0.1:18081/readyz`, so the certificate must include `127.0.0.1`/`localhost` in its SANs.

With auth ON:

- Proxy requests use `Proxy-Authorization: Basic` (username = session label, password = owner key or agent token); missing/invalid credentials are rejected.
- REST/MCP use `Authorization: Bearer <token>`.
- `/docs`, `/docs/`, `/openapi.json` require a `read` credential via Bearer or Basic (Basic password = key/token); `/metrics` and panel data require `read`; the panel asks for a token (no auto-login). `/ui/session` normally returns 404 because `panel_auto_login` is rejected.
- `/v1/admin/tokens*` are available only with `auth` ON and require `admin` (owner key or admin identity); the panel's "Connect agent" dialog appears only when `connect_agent` is also enabled.

```sh
KEY=$(cat deploy/secrets/owner.key)
curl --proxy http://session-a:"$KEY"@127.0.0.1:8888 \
  --cacert packetloom-ca.pem https://example.com/ -i
curl --noproxy '*' -H "Authorization: Bearer $KEY" \
  'http://127.0.0.1:18081/v1/captures?view=compact&session=session-a'
```

## 7. Offline recovery

`packetloom recover` opens the data directory exclusively (stop the service first) and reconciles unresolved active operations from captured evidence. In the bare Compose profile there is no config file; run it with the same Compose environment:

```sh
docker compose stop packetloom
docker compose run --rm --no-deps packetloom recover
# Review an unresolved action and abandon it if it must never be retried:
docker compose run --rm --no-deps packetloom recover \
  --abandon act_ID --reason "operator reviewed; not sent"
```

For a config-mounted deployment pass `--config /path/config.json`. Run `docker compose run --rm --no-deps packetloom help` for `serve`, `migrate`, `recover`, `keygen`, `healthcheck` and `version`.
