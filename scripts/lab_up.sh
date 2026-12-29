#!/usr/bin/env bash
# Start the isolated local lab: egress proxy, owned fixture target, Juice Shop,
# loopback UI forwarder, and (with --with-crapi) the pinned OWASP crAPI stack.
#
# Usage: scripts/lab_up.sh [--with-crapi]
set -euo pipefail

cd "$(dirname "$0")/.."

COMPOSE_FILE="lab/docker-compose.lab.yml"
PROFILE_ARGS=()
if [[ "${1:-}" == "--with-crapi" ]]; then
  PROFILE_ARGS=(--profile crapi)
  shift
fi
if [[ $# -gt 0 ]]; then
  echo "usage: $0 [--with-crapi]" >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "NOT_ASSESSED: docker CLI is not installed; lab was not started" >&2
  exit 1
fi
if ! command -v docker-compose >/dev/null 2>&1; then
  echo "NOT_ASSESSED: docker-compose is not installed; lab was not started" >&2
  exit 1
fi

# macOS ships bash 3.2, where expanding an empty array under `set -u` fails.
compose() {
  if [[ ${#PROFILE_ARGS[@]} -gt 0 ]]; then
    docker-compose -f "$COMPOSE_FILE" "${PROFILE_ARGS[@]}" "$@"
  else
    docker-compose -f "$COMPOSE_FILE" "$@"
  fi
}

# The proxy writes its audit log to this bind mount. Create it as the host
# user and run the proxy container as that same uid/gid so a fresh checkout on
# Linux is writable without chown/sudo. On Docker Desktop the ownership is
# mapped by the VM but the same credentials are still valid.
mkdir -p data/proxy-audit
chmod 0750 data/proxy-audit
export APPSEC_LAB_UID="$(id -u)"
export APPSEC_LAB_GID="$(id -g)"
compose up -d --build

# Wait for the two services that gate the lab tests. Anything not healthy is
# reported as NOT_ASSESSED, never as a pass.
for container in appsec-egress-proxy appsec-scope-fixture; do
  status="starting"
  for _ in $(seq 1 60); do
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container" 2>/dev/null || echo missing)"
    if [[ "$status" == "healthy" ]]; then
      break
    fi
    if [[ "$status" == "unhealthy" || "$status" == "exited" || "$status" == "missing" ]]; then
      break
    fi
    sleep 1
  done
  if [[ "$status" != "healthy" ]]; then
    echo "NOT_ASSESSED: $container is '$status' (see: docker logs $container)" >&2
    exit 1
  fi
done

echo "lab is up:"
compose ps
