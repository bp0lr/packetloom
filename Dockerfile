# syntax=docker/dockerfile:1.7
#
# Single image for the Go service (store, capture, context, API/MCP).

ARG GO_VERSION=1.26.12
# Index digests (linux multi-arch) pinned for reproducible builds.
ARG GO_IMAGE_DIGEST=sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG DEBIAN_IMAGE_DIGEST=sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ARG UID=10001
ARG GID=10001

# ---------------------------------------------------------------------------
# Build of the Go binary. The MITM fork is resolved by a local replace to
# third_party/go-mitmproxy, so it must be copied before `go mod download`.
# This stage keeps toolchain, deps and sources (tests included) so the main
# target can run isolated Linux tests against the same stage.
# ---------------------------------------------------------------------------
FROM golang:${GO_VERSION}-bookworm@${GO_IMAGE_DIGEST} AS go-build

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

WORKDIR /src

COPY go.mod go.sum ./
COPY third_party/go-mitmproxy ./third_party/go-mitmproxy
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

# CGO disabled: SQLite is modernc.org/sqlite (pure Go) and the rest of the
# dependencies do not require cgo. The resulting binary is static.
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -buildvcs=false \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/packetloom ./cmd/packetloom

# ---------------------------------------------------------------------------
# Runtime for the Go service.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim@${DEBIAN_IMAGE_DIGEST} AS packetloom

ARG UID=10001
ARG GID=10001

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid "${GID}" packetloom \
    && useradd --uid "${UID}" --gid "${GID}" --no-create-home \
         --home-dir /data --shell /usr/sbin/nologin packetloom \
    && mkdir -p /data /run/packetloom /etc/packetloom \
    && chown "${UID}:${GID}" /data /run/packetloom \
    && chmod 0700 /data /run/packetloom

COPY --from=go-build /out/packetloom /usr/local/bin/packetloom
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/packetloom/
COPY third_party_licenses /usr/share/doc/packetloom/third_party_licenses

USER ${UID}:${GID}

EXPOSE 18080 18081

# The default command is the bare proxy profile. Auth/config deployments pass
# `serve --config /etc/packetloom/config.json` explicitly.
ENTRYPOINT ["/usr/local/bin/packetloom"]
CMD ["serve"]
