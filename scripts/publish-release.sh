#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'Usage: %s <release-tag>\n' "$0" >&2
    exit 2
fi

ROOT_DIR="$(cd -- "$(dirname -- "$0")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist}"
TAG="$1"

if ! command -v gh >/dev/null 2>&1; then
    printf 'GitHub CLI (gh) is required to publish the release\n' >&2
    exit 1
fi

gh auth status --hostname github.com
"${ROOT_DIR}/scripts/build-windows.sh"

gh release create "${TAG}" \
    "${DIST_DIR}/s53-windows-x86_64.zip" \
    "${DIST_DIR}/s53_sender-windows-x86_64.exe" \
    "${DIST_DIR}/s53_detector-windows-x86_64.exe" \
    "${DIST_DIR}/SHA256SUMS" \
    "${DIST_DIR}/BUILD-INFO.txt" \
    --repo spbstu-lnm/S53 \
    --target main \
    --title "S53 ${TAG}" \
    --generate-notes
