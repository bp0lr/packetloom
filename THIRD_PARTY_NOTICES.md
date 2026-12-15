# Third-Party Notices

Packetloom is distributed under the MIT License (`LICENSE`). This file lists third-party software included in or required by Packetloom and its licenses.

## Vendored / embedded components

| Component | Version / source | License | License files |
|---|---|---|---|
| go-mitmproxy fork | Local fork of `github.com/lqqyt2423/go-mitmproxy` v1.9.4 in `third_party/go-mitmproxy/` | MIT | `third_party/go-mitmproxy/LICENSE` |
| Swagger UI embedded assets | 5.34.1 bundle under `internal/api/swaggerui/` | Apache-2.0 | `internal/api/swaggerui/LICENSE`, `internal/api/swaggerui/NOTICE`, `internal/api/swaggerui/PROVENANCE.md`, `internal/api/swaggerui/swagger-ui-bundle.js.LICENSE.txt` |

## Go module dependencies

The build uses Go modules pinned in `go.mod`/`go.sum`. Their license files are available from the Go module cache after `go mod download`.

| Module | License |
|---|---|
| `github.com/andybalholm/brotli` | MIT |
| `github.com/google/uuid` | BSD-3-Clause |
| `github.com/klauspost/compress` | BSD-3-Clause |
| `github.com/modelcontextprotocol/go-sdk` | MIT / Apache-2.0 (transition) |
| `modernc.org/sqlite` | BSD-3-Clause |
| `modernc.org/libc`, `modernc.org/mathutil`, `modernc.org/memory` | BSD-3-Clause |
| `github.com/dustin/go-humanize` | MIT |
| `github.com/golang/groupcache` | Apache-2.0 |
| `github.com/google/jsonschema-go` | MIT |
| `github.com/gorilla/websocket` | BSD-2-Clause |
| `github.com/mattn/go-isatty` | MIT |
| `github.com/ncruces/go-strftime` | MIT |
| `github.com/remyoudompheng/bigfft` | BSD-3-Clause |
| `github.com/segmentio/asm` | MIT |
| `github.com/segmentio/encoding` | MIT |
| `github.com/sirupsen/logrus` | MIT |
| `github.com/yosida95/uritemplate/v3` | BSD-3-Clause |
| `golang.org/x/net`, `golang.org/x/oauth2`, `golang.org/x/sync`, `golang.org/x/sys`, `golang.org/x/text`, `golang.org/x/time` | BSD-3-Clause |

Copyright notices and full license texts remain with their respective authors. Full license texts for the Go module dependencies, the vendored fork and the embedded Swagger UI assets are collected under `third_party_licenses/` and copied into the container image under `/usr/share/doc/packetloom/`.
