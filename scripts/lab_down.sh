#!/usr/bin/env bash
# Stop the local lab. Pass --volumes to also remove lab data volumes (crAPI).
#
# Usage: scripts/lab_down.sh [--volumes]
set -euo pipefail

cd "$(dirname "$0")/.."

COMPOSE_FILE="lab/docker-compose.lab.yml"
VOLUME_ARGS=()
if [[ "${1:-}" == "--volumes" ]]; then
  VOLUME_ARGS=(-v)
  shift
fi
if [[ $# -gt 0 ]]; then
  echo "usage: $0 [--volumes]" >&2
  exit 2
fi

if ! command -v docker-compose >/dev/null 2>&1; then
  echo "NOT_ASSESSED: docker-compose is not installed; nothing was stopped" >&2
  exit 1
fi

# macOS ships bash 3.2, where expanding an empty array under `set -u` fails.
if [[ ${#VOLUME_ARGS[@]} -gt 0 ]]; then
  docker-compose -f "$COMPOSE_FILE" --profile crapi down --remove-orphans "${VOLUME_ARGS[@]}"
else
  docker-compose -f "$COMPOSE_FILE" --profile crapi down --remove-orphans
fi
