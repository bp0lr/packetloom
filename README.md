# Packetloom

Packetloom is a self-hosted traffic proxy designed for swarms of agents that need a transparent place to send requests, search for what went out, and verify the responses that come back.

Think of it as a cheap, fast alternative to Burp Suite for everyday capture, search and response inspection.

It is not meant to be an offensive tool out of the box; it is built for visibility, debugging and repeatable verification. Some optional testing features may be added later.

Packetloom speaks HTTP, HTTPS, HTTP/2, WebSockets and SSE, keeps traffic locally, and ships its own CA so HTTPS can be inspected without external tooling.

Start it with Docker, point your agents or browser at the proxy, and watch traffic show up in the panel or query it through the API/MCP.

## Quick start

You only need Docker. No config file, account, token or setup script is required for the default profile.

```sh
docker compose up -d
```

Then open the panel:

- Panel: <http://localhost:18081/ui/>
- CA certificate and setup instructions: <http://localhost:18081/cert>
- API reference: <http://localhost:18081/docs/>

The first time, download the CA certificate from `/cert` and trust it on the machine or browser you want to inspect. The page includes instructions for macOS, Linux and Windows.

Point your client at the proxy:

```sh
curl --proxy http://127.0.0.1:8888 \
  --cacert packetloom-ca.pem \
  https://example.com/
```

You can also use the proxy address `127.0.0.1:8888` in a browser, a mobile emulator, or any tool that supports an HTTP/HTTPS proxy. The optional proxy username is saved as the session name, so `http://my-test@127.0.0.1:8888` lets you separate one run from another in the panel.

Open the panel and the request is already there. Click a row to see headers, bodies and timing; use the search and filters to narrow things down. You can move through requests with the `↑`/`↓` keys, and text filters apply one second after you stop typing.

If you do not have a local `packetloom-ca.pem` yet, download it with:

```sh
curl --noproxy '*' http://127.0.0.1:18081/cert/download -o packetloom-ca.pem
```

## What the default profile does

Out of the box, Packetloom starts as a bare, open capture proxy:

- captures HTTP, HTTPS, HTTP/2, WebSocket and SSE traffic;
- generates a local CA and serves it at `/cert` and `/cert/download`;
- stores traffic locally in SQLite plus content-addressed body files;
- gives you a web panel, REST API and MCP endpoint;
- enables full-text search;
- requires no login and no token;
- has no quota or retention policy, so keep an eye on disk usage for long-running instances.

> **Keep it on a trusted network.** The default Compose file publishes the proxy (`8888`) and panel/API (`18081`) on all host interfaces, with no authentication. Restrict those ports with your firewall or cloud security group before using it on any shared network. On Linux, remember that Docker port publishing can bypass UFW; configure Docker/iptables or bind to a specific host interface if you only want local access.

## Turning on only what you need

Packetloom starts small and lets each installation enable the pieces it needs. Set the features with `PACKETLOOM_FEATURES` (or a `features` list in the JSON config). If you do not set anything, you get `core,search`.

| Feature | Default | What it adds |
|---|---:|---|
| `core` | always on | Proxy, capture, CA, local storage, panel, basic API |
| `search` | on | Full-text search in the panel and API |
| `auth` | off | Owner key or configured identities, login, tokens, protected API/docs/panel |
| `tls` | off | HTTPS on Packetloom's own proxy/API listeners |
| `scope` | off | Optional destination allowlists and private-network restrictions |
| `redaction` | off | Masks sensitive headers, URLs and values in the default view |
| `limits` | off | Quota, retention, body/size limits and rate/concurrency caps |
| `context` | off | Context Packs and correlations for larger agent workflows |
| `active` | off | Replaying captured requests and running minimal access-control probes |
| `network_guard` | off | Explicit Host allowlists and client CIDR allowlists |
| `connect_agent` | off | Optional panel dialog to create one scoped agent token and copy its `.env` |

Some common combinations:

```sh
# Keep search, add login and quieter logs:
PACKETLOOM_FEATURES=core,search,auth,redaction docker compose up -d

# Longer-running lab instance with quota and retention:
PACKETLOOM_FEATURES=core,search,limits docker compose up -d

# Replay/probes enabled for a controlled test environment:
PACKETLOOM_FEATURES=core,search,active docker compose up -d
```

For a deployment that other people or agents use over a network, the repository includes an authenticated setup path with an owner key, TLS, destination and client controls, and optional cloud Compose example. See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) and [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).

## Using the panel

The panel is intentionally simple:

- **Traffic list** - every captured request, newest first.
- **Filters** - session, host, method, status, path, search text. Text inputs apply automatically after you stop typing; the Clear button resets them.
- **Request detail** - headers, response status, body preview and timing.
- **Keyboard navigation** - `↑` and `↓` move through requests and load their details. Home/End jump to the ends of the list.
- **CA certificate** - the link in the header opens `/cert` for download and trust instructions.

If `auth` is enabled, the panel asks for a token. If `auth` is off, it opens straight into the traffic list with an **Open access** badge.

## Using the API and MCP

The same data is available over the API and over MCP at `/mcp`. With the default profile there is no token to manage:

```sh
# What features are enabled?
curl --noproxy '*' http://127.0.0.1:18081/v1/capabilities

# Latest captured requests
curl --noproxy '*' 'http://127.0.0.1:18081/v1/captures?view=compact&limit=10'

# Search the captured text
curl --noproxy '*' 'http://127.0.0.1:18081/v1/search?q=example'

# One capture in detail
curl --noproxy '*' http://127.0.0.1:18081/v1/captures/<id>
```

The API reference is at `/docs/` and in [`docs/API.md`](docs/API.md). MCP clients can connect to `http://127.0.0.1:18081/mcp`.

## Storage and backups

Everything durable lives in the `packetloom-data` volume: the SQLite database, body files and the proxy CA. If you need to move or back it up, stop the container and copy the volume. Captured traffic can contain credentials and session data, and backups also include the CA private key; keep them private.

Packetloom does not delete old traffic in the default profile. For a long-running instance, enable `limits` and set a retention period or quota.

## Running from source

Docker is the recommended way to run Packetloom. Building from source is useful for development and tests. Go 1.26.12 or newer is required:

```sh
go build -trimpath -o packetloom ./cmd/packetloom
./packetloom serve
```

With no config file or environment variables, the binary uses the same default profile on `0.0.0.0:18080` (proxy) and `0.0.0.0:18081` (API/panel), storing data under `./packetloom-data`. You can change the bind addresses with `PACKETLOOM_PROXY_ADDR` and `PACKETLOOM_API_ADDR`; see [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).

## Documentation

| Document | What it covers |
|---|---|
| [`docs/QUICKSTART.md`](docs/QUICKSTART.md) | Step-by-step Docker walkthrough and authenticated setup |
| [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) | Features, environment variables, JSON config and limits |
| [`docs/API.md`](docs/API.md) | REST and MCP endpoints, errors and filters |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | How the pieces fit together |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | Backups, restore, migrations, recovery and hardening |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | Docker, authenticated/cloud deployment and TLS |
| [`SECURITY.md`](SECURITY.md) | Security model, warnings and limitations |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development and contribution guide |
| [`docs/AUTHORIZED_USE.md`](docs/AUTHORIZED_USE.md) | Authorized-use notice |
| [`docs/README.md`](docs/README.md) | Full documentation index |

## Good to know

- Packetloom records the traffic that passes through its proxy. Use it only on systems and accounts you own or are explicitly authorized to inspect.
- The default profile is intentionally open for quick local use. Enable `auth` and `tls` (or terminate TLS at a trusted reverse proxy) before exposing it to other people or networks.
- Captured content, the proxy CA private key and backups can contain sensitive data. Protect the data volume and backups.
- `active` enables replay and probes; keep it off unless you are working in a controlled environment.

## License

MIT. See [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
