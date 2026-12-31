#!/usr/bin/env bash
# First-time setup and launch without storing or printing the Operator password.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

config=${BEACON_INSTALL_ENV_FILE:-${BEACON_RUNTIME_INSTALL_ENV_FILE:-.env}}
engine=${BEACON_CONTAINER_ENGINE:-${BEACON_RUNTIME_CONTAINER_ENGINE:-docker}}
address=
port=
configure_only=false

usage() {
  printf '%s\n' 'Usage: ./deploy/start.sh [--lan PRIVATE_IPV4] [--port PORT]'
}

while (($#)); do
  case "$1" in
    --lan|--port)
      (($# >= 2)) && [[ -n "$2" ]] || { usage >&2; exit 2; }
      if [[ "$1" == --lan ]]; then address=$2; else port=$2; fi
      shift 2 ;;
    --configure-only) configure_only=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

if [[ -n "$address" ]]; then
  octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
  if ! [[ "$address" =~ ^(10\.$octet\.$octet\.$octet|172\.(1[6-9]|2[0-9]|3[01])\.$octet\.$octet|192\.168\.$octet\.$octet)$ ]]; then
    printf '%s\n' 'Use a private LAN IPv4 address assigned to this server.' >&2; exit 2
  fi
fi
if [[ -n "$port" && "$port" != 443 ]] && { ! [[ "$port" =~ ^[1-9][0-9]{3,4}$ ]] || ((port < 1024 || port > 65535)); }; then
  printf '%s\n' 'Use host port 443 or a port between 1024 and 65535.' >&2; exit 2
fi
if [[ "$engine" != docker && "$engine" != podman ]]; then
  printf '%s\n' 'Use Docker Engine with Docker Compose v2.' >&2; exit 2
fi
if ! "$engine" compose version >/dev/null 2>&1; then
  printf '%s\n' 'Compose is not available. Enable Docker and install a Compose provider before starting.' >&2; exit 1
fi

if [[ -L "$config" || ( -e "$config" && ! -f "$config" ) ]]; then
  printf '%s\n' 'The deployment environment file must be a regular file.' >&2; exit 1
fi
if [[ -f "$config" ]]; then
  if grep -Eq '^BEACON_RUNTIME_(OWNER_DB_PASSWORD|IMAGE)=' "$config" &&
     [[ -z "${COMPOSE_PROJECT_NAME:-}" ]] && ! grep -Eq '^COMPOSE_PROJECT_NAME=.+' "$config"; then
    echo 'Set COMPOSE_PROJECT_NAME to the existing project before upgrading. See docs/RELEASING.md.' >&2
    exit 1
  fi
  if $configure_only || [[ -n "$address" || -n "$port" ]]; then
    printf '%s\n' 'An installation already exists. Run without options to reuse it; no credentials or TLS were changed.' >&2
    exit 1
  fi
else
  address=${address:-127.0.0.1}
  port=${port:-8443}
  image=${BEACON_IMAGE:-${BEACON_RUNTIME_IMAGE:-beacon:local}}
  if [[ "$engine" == podman && "$image" != */* ]]; then image="localhost/$image"; fi
  read -r -s -p 'New Operator password (16+ characters): ' password
  printf '\n'
  read -r -s -p 'Confirm Operator password: ' confirmation
  printf '\n'
  if [[ "$password" != "$confirmation" || "${#password}" -lt 16 || "${#password}" -gt 1024 ]]; then
    printf '%s\n' 'Passwords must match and be 16 to 1024 characters.' >&2; exit 1
  fi
  export BEACON_IMAGE="$image"
  "$engine" build --tag "$image" .
  temporary=$(mktemp "${config}.XXXXXX")
  trap 'rm -f -- "$temporary"' EXIT
  printf '%s\n' "$password" | "$engine" run --rm -i --network none "$image" \
    python -m tools.compose_service configure | sed 's/^BEACON_RUNTIME_/BEACON_/' > "$temporary"
  unset password confirmation
  printf '%s\n' "BEACON_IMAGE=$image" 'BEACON_OPERATOR_NAME=operator' \
    "BEACON_BIND_ADDRESS=$address" "BEACON_HTTPS_PORT=$port" >> "$temporary"
  ln -- "$temporary" "$config"
fi

if $configure_only; then
  printf '%s\n' 'Configuration created. Start with: docker compose up -d'
  exit 0
fi
"$engine" compose --env-file "$config" up -d --no-build
address=$(sed -En 's/^BEACON_BIND_ADDRESS=//p' "$config")
port=$(sed -En 's/^BEACON_HTTPS_PORT=//p' "$config")
printf 'Beacon: https://%s:%s (username: operator)\n' "${address:-127.0.0.1}" "${port:-8443}"
