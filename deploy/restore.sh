#!/bin/sh
# Restore of a volume backup into a NEW isolated volume.
#
# Does not start the service. Extracts the archive into an explicit volume,
# stops (if running) the services of the given Compose project and leaves the
# exact commands to validate with ANOTHER project name, so that network,
# config and secrets are not reused.
#
# Usage: [PACKETLOOM_PROJECT=name] deploy/restore.sh ARCHIVE.tgz [NEW_VOLUME]
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
COMPOSE_FILE="$ROOT_DIR/compose.yaml"
PROJECT=${PACKETLOOM_PROJECT:-packetloom}
ARCHIVE=${1:-}
if [ -z "$ARCHIVE" ]; then
  echo "Usage: [PACKETLOOM_PROJECT=name] deploy/restore.sh ARCHIVE.tgz [NEW_VOLUME]" >&2
  exit 2
fi
[ -f "$ARCHIVE" ] || { echo "restore: $ARCHIVE does not exist" >&2; exit 2; }

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
VOLUME=${2:-"${PROJECT}-data-restored-$STAMP"}
case "$ARCHIVE" in
  /*|[A-Za-z]:/*) ARCHIVE_ABS=$ARCHIVE ;;
  *) ARCHIVE_ABS=$(CDPATH= cd -- "$(dirname -- "$ARCHIVE")" && pwd)/$(basename -- "$ARCHIVE") ;;
esac
ARCHIVE_DIR=$(dirname -- "$ARCHIVE_ABS")
ARCHIVE_NAME=$(basename -- "$ARCHIVE_ABS")
RESTORE_PROJECT="${PROJECT}-restore"

# Git Bash: docker.exe expects native host paths and must not rewrite container
# paths (/data, /backup).
native_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m -- "$1"
  else
    printf '%s\n' "$1"
  fi
}
COMPOSE_FILE_NATIVE=$(native_path "$COMPOSE_FILE")
ARCHIVE_DIR_NATIVE=$(native_path "$ARCHIVE_DIR")

case "$VOLUME" in
  ""|*[!A-Za-z0-9_.-]*) echo "restore: invalid volume name: $VOLUME" >&2; exit 2 ;;
esac

if docker volume inspect "$VOLUME" >/dev/null 2>&1; then
  echo "restore: volume $VOLUME already exists; choose a new name" >&2
  exit 1
fi

if [ -f "$ARCHIVE_ABS.sha256" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    expected=$(cut -d ' ' -f1 "$ARCHIVE_ABS.sha256")
    actual=$(sha256sum "$ARCHIVE_ABS" | cut -d ' ' -f1)
  elif command -v shasum >/dev/null 2>&1; then
    expected=$(cut -d ' ' -f1 "$ARCHIVE_ABS.sha256")
    actual=$(shasum -a 256 "$ARCHIVE_ABS" | cut -d ' ' -f1)
  else
    expected=""; actual=""
    echo "restore: no sha256sum/shasum; checksum not verified" >&2
  fi
  if [ -n "$expected" ] && [ "$expected" != "$actual" ]; then
    echo "restore: checksum mismatch; corrupt backup" >&2
    exit 1
  fi
fi

echo "restore: stopping services for project $PROJECT (if running)" >&2
docker compose -p "$PROJECT" -f "$COMPOSE_FILE_NATIVE" stop packetloom >/dev/null 2>&1 || true

docker volume create "$VOLUME" >/dev/null

echo "restore: extracting $ARCHIVE_NAME into $VOLUME" >&2
MSYS_NO_PATHCONV=1 docker run --rm \
  --user 0:0 \
  -v "$VOLUME":/data \
  -v "$ARCHIVE_DIR_NATIVE":/backup:ro \
  alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc \
  sh -c 'set -eu; tar -C /data -xzf "/backup/$1"; chown -R 10001:10001 /data; sync' sh "$ARCHIVE_NAME"

cat >&2 <<EOF
restore: volume restored: $VOLUME

Isolated validation: separate Compose project ($RESTORE_PROJECT), so the
network is new and the source project's containers are not reused. Use unique
ports and the same feature/credential environment as the source deployment:

  PACKETLOOM_DATA_VOLUME=$VOLUME \\
  PACKETLOOM_PROXY_PORT=28080 PACKETLOOM_API_PORT=28081 \\
  PACKETLOOM_SUBNET=10.78.0.0/24 \\
    docker compose -p $RESTORE_PROJECT up -d

  docker compose -p $RESTORE_PROJECT ps
  curl -fsS http://127.0.0.1:28081/readyz
  curl -fsS 'http://127.0.0.1:28081/v1/captures?limit=1'

For auth-enabled deployments also pass the same PACKETLOOM_FEATURES and
PACKETLOOM_KEY/PACKETLOOM_KEY_FILE (or provisioned config mount) and use the
owner key or agent token in Authorization during validation.

Verify that the public CA matches the expected one and that captures
reference existing blobs. If it fails, do NOT accept traffic and keep the
volume for diagnosis. To stop the restored instance:
  docker compose -p $RESTORE_PROJECT down
EOF
