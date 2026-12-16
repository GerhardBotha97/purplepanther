#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

notices="THIRD_PARTY_NOTICES.md"
dockerfile="Dockerfile"
fail=0

fail() {
  echo "supply-chain check failed: $*" >&2
  fail=1
}

require_in_notices() {
  if ! grep -Fq -- "$1" "$notices"; then
    fail "THIRD_PARTY_NOTICES.md is missing $2: $1"
  fi
}

betterleaks_version="$(sed -n 's/^ARG BETTERLEAKS_VERSION=//p' "$dockerfile" | head -1)"
syft_image="$(sed -n 's/^ARG SYFT_IMAGE=//p' "$dockerfile" | head -1)"
osv_image="$(sed -n 's/^ARG OSV_IMAGE=//p' "$dockerfile" | head -1)"

if [ -z "$betterleaks_version" ]; then
  fail "Dockerfile is missing ARG BETTERLEAKS_VERSION"
else
  require_in_notices "$betterleaks_version" "Betterleaks version"
fi
if [ -z "$syft_image" ]; then
  fail "Dockerfile is missing ARG SYFT_IMAGE"
else
  require_in_notices "$syft_image" "Syft image reference"
fi
if [ -z "$osv_image" ]; then
  fail "Dockerfile is missing ARG OSV_IMAGE"
else
  require_in_notices "$osv_image" "OSV-Scanner image reference"
fi

# Base/build images referenced directly in FROM must be digest-pinned, and the
# configurable Syft image must carry a sha256 digest as well.
while IFS= read -r line; do
  case "$line" in
    FROM\ \${SYFT_IMAGE}*|FROM\ \${OSV_IMAGE}*) ;;
    FROM\ *)
      if ! printf '%s\n' "$line" | grep -Eq '@sha256:[0-9a-f]{64}'; then
        # Locally named stages (for example FROM worker AS worker-dev) are fine.
        stage_ref="$(printf '%s\n' "$line" | awk '{print $2}')"
        if printf '%s\n' "$stage_ref" | grep -Eq '[:/@]'; then
          fail "unpinned Dockerfile base image: $line"
        fi
      fi
      ;;
  esac
done < "$dockerfile"

if [ -n "$syft_image" ] && ! printf '%s\n' "$syft_image" | grep -Eq '@sha256:[0-9a-f]{64}'; then
  fail "SYFT_IMAGE must be pinned by sha256 digest: $syft_image"
fi
if [ -n "$osv_image" ] && ! printf '%s\n' "$osv_image" | grep -Eq '@sha256:[0-9a-f]{64}'; then
  fail "OSV_IMAGE must be pinned by sha256 digest: $osv_image"
fi

# GitHub Actions must be pinned by full commit SHA, not movable tags/branches.
while IFS= read -r line; do
  ref="$(printf '%s\n' "$line" | sed -n 's/.*@\([^[:space:]]*\).*/\1/p')"
  if ! printf '%s\n' "$ref" | grep -Eq '^[0-9a-f]{40}$'; then
    fail "workflow action is not pinned by commit SHA: $line"
  fi
done < <(grep -hE 'uses:[[:space:]]+' .github/workflows/*.yml)

# Production Compose override must enforce digest pinning and required images.
grep -Fq 'PURPLEPANTHER_RUNNER_REQUIRE_DIGEST: "true"' compose.prod.yaml || fail "compose.prod.yaml does not enforce digest requirement"
grep -Fq 'PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS: ${PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS:?' compose.prod.yaml || fail "compose.prod.yaml does not require digest-pinned Betterleaks image"
grep -Fq 'PURPLEPANTHER_RUNNER_IMAGE_SYFT: ${PURPLEPANTHER_RUNNER_IMAGE_SYFT:?' compose.prod.yaml || fail "compose.prod.yaml does not require digest-pinned Syft image"
grep -Fq 'PURPLEPANTHER_RUNNER_IMAGE_OSV: ${PURPLEPANTHER_RUNNER_IMAGE_OSV:?' compose.prod.yaml || fail "compose.prod.yaml does not require digest-pinned OSV-Scanner image"

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "supply-chain checks passed: notices match Dockerfile pins; actions/base images pinned."
