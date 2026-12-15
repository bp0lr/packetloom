#!/bin/sh
# Consistent backup of the durable Packetloom volume.
#
# Discovers the /data volume of the requested Compose project container (it does
# not assume global names), stops the services in an orderly manner, copies the
# ENTIRE volume (DB + WAL if present + blobs + CA) and brings it back up.
#
# Does not copy config or secrets: they are backed up separately (or the same
# credentials are restored), because the corpus and CA do not contain them.
#
# Usage: [PACKETLOOM_PROJECT=name] deploy/backup.sh [DEST_DIR]
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT_DIR=${1:-"$ROOT_DIR/backups"}
COMPOSE_FILE="$ROOT_DIR/compose.yaml"
PROJECT=${PACKETLOOM_PROJECT:-packetloom}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
NAME="packetloom-data-$STAMP.tgz"

# Git Bash: docker.exe expects native host paths and must not rewrite container
# paths (/data, /backup). cygpath -m returns a native path with forward slashes.
native_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m -- "$1"
  else
    printf '%s\n' "$1"
  fi
}
COMPOSE_FILE_NATIVE=$(native_path "$COMPOSE_FILE")
OUT_DIR_NATIVE=$(native_path "$OUT_DIR")

compose() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE_NATIVE" "$@"
}

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

CID=$(compose ps -aq packetloom)
if [ -z "$CID" ]; then
  echo "backup: service packetloom does not exist in project $PROJECT" >&2
  exit 2
fi
VOLUME=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$CID")
if [ -z "$VOLUME" ]; then
  echo "backup: could not discover the /data volume for project $PROJECT" >&2
  exit 1
fi

restart() {
  compose start packetloom >/dev/null 2>&1 || true
}
trap restart EXIT INT TERM

echo "backup: stopping services for project $PROJECT" >&2
compose stop packetloom >/dev/null

echo "backup: copying volume $VOLUME" >&2
MSYS_NO_PATHCONV=1 docker run --rm \
  --user 0:0 \
  -v "$VOLUME":/data:ro \
  -v "$OUT_DIR_NATIVE":/backup \
  alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc \
  sh -c 'set -eu; tar -C /data -czf "/backup/$1" .; sync' sh "$NAME"

echo "backup: calculando checksum" >&2
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && sha256sum "$NAME" >"$NAME.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && shasum -a 256 "$NAME" >"$NAME.sha256")
else
  echo "backup: no sha256sum/shasum; checksum skipped" >&2
fi

echo "backup: reminder: back up config and deploy/secrets separately" >&2
echo "backup: done $OUT_DIR/$NAME (project $PROJECT, volume $VOLUME)" >&2
echo "backup: private CA is inside the archive; protect it as a secret" >&2
