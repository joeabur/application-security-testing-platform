#!/usr/bin/env bash
# Refresh the offline Trivy vulnerability database into data/trivy-cache/db/.
#
# Read-only by default: checks whether a usable database is already present and
# prints what --apply would do. Nothing is downloaded or overwritten without
# --apply.
#
# Usage:
#   scripts/fetch_trivy_db.sh            # status only
#   scripts/fetch_trivy_db.sh --apply    # download the DB bundle into the cache
#
# The download is performed by the digest-pinned Trivy image from
# config/scanners.yaml. The DB bundle is a rolling repository by design (Trivy
# publishes new databases frequently); override the source with
# TRIVY_DB_REPOSITORY if needed.
set -euo pipefail

cd "$(dirname "$0")/.."

DEST="data/trivy-cache"
REPOSITORY="${TRIVY_DB_REPOSITORY:-public.ecr.aws/aquasecurity/trivy-db:2}"
APPLY=0
if [[ "${1:-}" == "--apply" ]]; then
  APPLY=1
  shift
fi
if [[ $# -gt 0 ]]; then
  echo "usage: $0 [--apply]" >&2
  exit 2
fi

if [[ -f "$DEST/db/trivy.db" && -f "$DEST/db/metadata.json" ]]; then
  echo "Trivy DB present: $DEST/db"
  echo "metadata: $(tr -d '\n' < "$DEST/db/metadata.json")"
else
  echo "Trivy DB MISSING at $DEST/db (jobs that need Trivy will be NOT_ASSESSED: trivy_db_missing)"
fi

if [[ "$APPLY" -ne 1 ]]; then
  echo "read-only check only; re-run with --apply to download $REPOSITORY into $DEST"
  [[ -f "$DEST/db/trivy.db" && -f "$DEST/db/metadata.json" ]]
  exit $?
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "NOT_ASSESSED: docker CLI is not installed; Trivy DB was not fetched" >&2
  exit 1
fi

TRIVY_IMAGE="$(awk '/^  trivy:/{found=1} found && /^    image:/{print $2; exit}' config/scanners.yaml)"
if [[ -z "$TRIVY_IMAGE" || "$TRIVY_IMAGE" != *@sha256:* ]]; then
  echo "error: could not read a digest-pinned trivy image from config/scanners.yaml" >&2
  exit 1
fi

mkdir -p "$DEST"
echo "downloading $REPOSITORY with $TRIVY_IMAGE"
LOG="$(mktemp "${TMPDIR:-/tmp}/appsec-trivy-db.XXXXXX")"
trap 'rm -f "$LOG"' EXIT
if ! docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -v "$PWD/$DEST:/cache" \
  "$TRIVY_IMAGE" image \
  --download-db-only \
  --db-repository "$REPOSITORY" \
  --cache-dir /cache >"$LOG" 2>&1; then
  tr '\r' '\n' <"$LOG" | tail -20 >&2
  echo "error: Trivy DB download failed; existing cache was left in place" >&2
  exit 1
fi
# Show the meaningful log lines without carriage-return progress noise.
# Progress-only output is fine (grep finds nothing); do not fail the script.
tr '\r' '\n' <"$LOG" | grep -v '%' | tail -5 || true

# Scanner containers run as the host uid; make sure the cache is readable.
chmod a+rX data "$DEST" "$DEST/db"
chmod a+r "$DEST/db/trivy.db" "$DEST/db/metadata.json"

echo "Trivy DB updated in $DEST/db"
echo "metadata: $(tr -d '\n' < "$DEST/db/metadata.json")"
