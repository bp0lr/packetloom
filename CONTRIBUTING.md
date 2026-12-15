# Contributing to Packetloom

Thanks for helping improve Packetloom. Please keep changes focused, tested and compatible across Linux, macOS and Windows.

## Development setup

- Go 1.26.12 (see `go.mod`).
- `CGO_ENABLED=0` is supported for builds (SQLite uses the pure-Go driver).
- Run tests with a short temp path on Windows:

```sh
gofmt -l .
go vet ./...
go test ./...
# Windows:
TMP='C:\t' TEMP='C:\t' go test ./...
# Race detector:
go test -race ./...
```

Cross-compile check:

```sh
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build ./...
  done
done
```

## Code quality

- Keep packages focused and interfaces small.
- Avoid new dependencies unless necessary; check license compatibility (MIT, BSD, Apache-2.0, ISC are allowed).
- Never commit secrets, tokens, private keys, captured traffic, local absolute paths, personal domains/emails, target names, or internal tool names.
- Add tests for behavior changes, security boundaries and edge cases.
- Fuzz targets live with their parsers; keep fuzz inputs bounded.
- All responses and logs must be safe with untrusted captured content.
- Public documentation in `README.md`, `docs/`, `SECURITY.md` and this file is in English.

## Reference gate and hooks

This repository ships a Go-based reference gate (`cmd/reference-gate`) that checks tracked files for forbidden references using an external denylist or hash list. The full denylist is kept outside the repository; a hash-only list is available for pull requests.

```sh
go run ./cmd/reference-gate --hashes .reference-gate.hashes
 # With the external full denylist:
REFERENCE_GATE_DENYLIST=/path/to/denylist go run ./cmd/reference-gate --history --hashes .reference-gate.hashes
```

The gate scans git index blobs by default (matching staged/committed content); use `--worktree` only for local convenience. History scanning is a release/new repository gate; the existing pre-publication branch history still contains old internal material until the clean repository is created. History mode scans commit metadata, text diffs (including combined merge diffs) and added/removed lines; binary patches are not decoded, so release review must also inspect binary artifacts.

To enable the local pre-commit hook (optional, POSIX shell/Git Bash):

```sh
chmod +x .githooks/pre-commit
git config core.hooksPath .githooks
```

Hooks are developer tooling; the Packetloom binary has no shell dependency.

## Pull requests

- Describe the problem, the approach and the tests you ran.
- Keep commits small and messages neutral.
- Do not commit generated binaries, coverage output, `.env`, local data volumes or test artifacts.
- By contributing you agree that your contributions are licensed under the MIT License (see `LICENSE`).
