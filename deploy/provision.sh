#!/bin/sh
# Packetloom provisioning for auth-enabled deployments: generates an owner key,
# one agent token and a config with explicit enabled features.
#
# Usage:
#   ./deploy/provision.sh --project lab
#   ./deploy/provision.sh --project lab --universal-agent
#   ./deploy/provision.sh --project lab --host fixture.test:443 [--cidr 10.10.0.0/24]
#
# Rules:
#   - Never overwrites existing credentials unless --force-rotate (explicit).
#   - The default agent token has least-privilege capture+read permissions.
#   - --universal-agent gives that single token capture+read+raw+active instead.
#   - --host and --cidr are explicit opt-in restrictions; if both are passed,
#     they are intersected (AND). Without lists the project allows all scopes.
#   - Secrets live in deploy/secrets/ (git-ignored) with mode 0600.
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SECRETS_DIR="$ROOT_DIR/deploy/secrets"
CONFIG_OUT="$ROOT_DIR/deploy/config/packetloom.docker.json"

PROJECT="lab"
FORCE_ROTATE=0
ALLOW_PRIVATE=false
UNIVERSAL_AGENT=0
HOSTS=""
CIDRS=""

usage() {
  cat <<'EOF'
Usage: deploy/provision.sh [--project ID] [--host HOST:PORT]... [--cidr CIDR]...
                           [--secrets-dir DIR] [--config-out PATH]
                           [--force-rotate] [--allow-private] [--universal-agent]

  --project ID        Project for the agent credential (default: lab).
  --host HOST:PORT    Explicit exact host restriction (repeatable). Without this
                      option, allowed_hosts stays empty and does not filter by host.
  --cidr CIDR         Explicit IP/range restriction (repeatable). Without this
                      option, allowed_cidrs stays empty and does not filter by IP.
  --secrets-dir DIR   Secrets directory (default: deploy/secrets).
  --config-out PATH   Generated config (default: deploy/config/packetloom.docker.json).
  --allow-private     Allows loopback/private destinations (local labs,
                      host.docker.internal).
  --force-rotate      Regenerates owner.key and agent.token.
  --universal-agent   Gives agent.token capture+read+raw+active permissions.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --project) PROJECT=$2; shift 2 ;;
    --host) HOSTS="$HOSTS $2"; shift 2 ;;
    --cidr) CIDRS="$CIDRS $2"; shift 2 ;;
    --secrets-dir) SECRETS_DIR=$2; shift 2 ;;
    --config-out) CONFIG_OUT=$2; shift 2 ;;
    --force-rotate) FORCE_ROTATE=1; shift ;;
    --allow-private) ALLOW_PRIVATE=true; shift ;;
    --universal-agent) UNIVERSAL_AGENT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "provision: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$PROJECT" in
  ""|*[!A-Za-z0-9._:-]*) echo "provision: invalid project_id: $PROJECT" >&2; exit 2 ;;
esac

umask 077
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

random_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
  fi
}

write_secret() {
  name=$1
  label=$2
  path="$SECRETS_DIR/$name"
  if [ -s "$path" ] && [ "$FORCE_ROTATE" -ne 1 ]; then
    echo "provision: keeping existing $name" >&2
  else
    random_token >"$path"
    echo "provision: generated $name ($label)" >&2
  fi
  chmod 600 "$path"
}

owner_key_path="$SECRETS_DIR/owner.key"
agent_token_path="$SECRETS_DIR/agent.token"
write_secret owner.key owner
write_secret agent.token agent

if cmp -s "$owner_key_path" "$agent_token_path"; then
  echo "provision: owner.key and agent.token collided; rotate with --force-rotate" >&2
  exit 1
fi

# Builds the JSON arrays of explicit restrictions, without wildcards.
hosts_json=""
for h in $HOSTS; do
  case "$h" in
    \[*\]:*) host_part=${h%]:*}; host_part=${host_part#[}; port_part=${h##*:} ;;
    *:*)     host_part=${h%:*}; port_part=${h##*:} ;;
    *) echo "provision: --host requires HOST:PORT: $h" >&2; exit 2 ;;
  esac
  case "$host_part" in
    *\"*|*\\*|*[[:space:]]*) echo "provision: invalid host in $h" >&2; exit 2 ;;
  esac
  case "$port_part" in
    ''|*[!0-9]*) echo "provision: invalid port in $h" >&2; exit 2 ;;
  esac
  if [ "$port_part" -lt 1 ] || [ "$port_part" -gt 65535 ]; then
    echo "provision: port out of range in $h" >&2
    exit 2
  fi
  lc_host=$(printf '%s' "$host_part" | tr '[:upper:]' '[:lower:]')
  entry="{\"host\": \"$lc_host\", \"port\": $port_part}"
  if [ -n "$hosts_json" ]; then hosts_json="$hosts_json,
        $entry"; else hosts_json="        $entry"; fi
done

cidrs_json=""
for c in $CIDRS; do
  case "$c" in
    *[!0-9A-Fa-f:./]*) echo "provision: invalid CIDR: $c" >&2; exit 2 ;;
  esac
  entry="\"$c\""
  if [ -n "$cidrs_json" ]; then cidrs_json="$cidrs_json, $entry"; else cidrs_json="$entry"; fi
done

if [ -n "$hosts_json" ]; then
  hosts_block="
$hosts_json
      "
else
  hosts_block=""
fi

if [ "$UNIVERSAL_AGENT" -eq 1 ]; then
  agent_permissions='["capture", "read", "raw", "active"]'
  features_json='"core", "search", "auth", "scope", "redaction", "limits", "network_guard", "active"'
else
  agent_permissions='["capture", "read"]'
  features_json='"core", "search", "auth", "scope", "redaction", "limits", "network_guard"'
fi

mkdir -p "$(dirname -- "$CONFIG_OUT")" "$ROOT_DIR/deploy/runtime"
chmod 700 "$ROOT_DIR/deploy/runtime"

cat >"$CONFIG_OUT" <<EOF
{
  "features": [$features_json],
  "data_dir": "/data",
  "proxy_addr": "0.0.0.0:18080",
  "api_addr": "0.0.0.0:18081",
  "api_allowed_hosts": [
    "127.0.0.1:18081",
    "localhost:18081",
    "packetloom:18081",
    "127.0.0.1",
    "localhost"
  ],
  "redaction": "on",
  "identities": [
    {
      "agent_id": "agent",
      "project_id": "$PROJECT",
      "token_file": "/run/secrets/agent.token",
      "permissions": $agent_permissions
    }
  ],
  "projects": [
    {
      "id": "$PROJECT",
      "allowed_hosts": [$hosts_block],
      "allowed_cidrs": [$cidrs_json],
      "allow_private": $ALLOW_PRIVATE
    }
  ],
  "durability": "fast",
  "limits": {
    "max_concurrent_captures": 512,
    "admission_queue": 1024,
    "api_readers": 32,
    "max_body_bytes": 16777216,
    "max_ws_message_bytes": 1048576,
    "quota_bytes": 10737418240,
    "context_max_bytes": 65536,
    "retention": "168h"
  },
  "shutdown_timeout": "30s"
}
EOF
chmod 600 "$CONFIG_OUT"

echo "provision: secret and config generated" >&2
echo "  secrets: $SECRETS_DIR" >&2
echo "  config:   $CONFIG_OUT" >&2

if [ -z "$hosts_json" ] && [ -z "$cidrs_json" ]; then
  echo "provision: no destination restrictions (ALLOW ALL)." >&2
  echo "  You can restrict with --host HOST:PORT and/or --cidr CIDR." >&2
fi
