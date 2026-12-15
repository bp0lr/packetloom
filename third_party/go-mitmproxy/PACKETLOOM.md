# Packetloom fork of go-mitmproxy

This directory vendors a minimal fork of [`github.com/lqqyt2423/go-mitmproxy`](https://github.com/lqqyt2423/go-mitmproxy) for Packetloom's HTTP(S)/WebSocket/SSE capture proxy.

| Item | Value |
|---|---|
| Upstream tag | `v1.9.4` |
| Upstream commit | `6efdf1b0d17258e5f437e04632676e16d4adaf84` |
| License | MIT (`LICENSE` preserved) |
| Patch | `patches/0001-packetloom-adaptations.patch` (`patch -p1`) |
| Manifest | `MANIFEST.upstream.txt` |
| Patch SHA-256 | `44c56b0ab85d65e8761c1d0eecb76e91c18d2389bbbe81dd73ad814661f45449` |
| Manifest SHA-256 | `f45fb5d6b5d41c79b9a7bea5db6112aba75c532b5f70d3657fd68d111960f540` |

`MANIFEST.upstream.txt` records, per adopted file, the upstream blob SHA-1, fork blob SHA-1 and vendored SHA-256. Files marked `unmodified` match the upstream content; `patched` files are covered by the patch; `added-by-fork` files are Packetloom additions. Excluded upstream paths are listed at the end of the manifest.

## Fork changes (summary)

- Incremental streaming body hooks and SSE/WebSocket event hooks so callers can persist captured bytes without buffering full bodies.
- Controlled upstream dial hook with proxy/dial conflict detection and checks for loopback/private destinations.
- Optional TLS on the proxy listener (HTTPS-proxy mode) with safe connection half-close handling for TLS connections.
- Structured auth failures for proxy listeners: `403` for forbidden clients, `429` with `Retry-After` when rate limited, `407` for missing/invalid auth.
- Defense-in-depth log redaction and tests for logsafe behavior.
- Minimal `gofmt` normalization of adopted Go files.

## Updating or verifying

1. Check out the upstream tag/commit in a clean directory.
2. Copy `cert/`, `internal/`, `proxy/`, `go.mod`, `go.sum` and `LICENSE` into a temporary `a/` (upstream) and `b/` (fork) tree and regenerate `diff -ruN a b` as the patch (`-p1` applies from this directory).
3. Regenerate `MANIFEST.upstream.txt` with `git hash-object --no-filters` and `sha256sum`.
4. Keep `LICENSE` and update this file's hashes.

Verification performed here: the patch round-trips to reproduce the vendored tree byte-for-byte. `go build ./...` compiles the fork as a local `replace`. Run `go test ./...` in this directory when updating; some upstream tests are timing-sensitive on Windows hosts.
