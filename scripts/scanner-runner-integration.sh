#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required for the scanner-runner integration test" >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required for the scanner-runner integration test" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required for the scanner-runner integration test" >&2
  exit 1
fi

port="${PURPLEPANTHER_SCANNER_TEST_PORT:-18090}"
token="${PURPLEPANTHER_SCANNER_TEST_TOKEN:-scanner-integration-token}"
betterleaks_image="${PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS:-purplepanther-scanner-betterleaks:local}"
syft_image="${PURPLEPANTHER_RUNNER_IMAGE_SYFT:-purplepanther-scanner-syft:local}"

export PURPLEPANTHER_SCANNER_TEST_PORT="$port"
export PURPLEPANTHER_RUNNER_TOKEN="$token"
export PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS="$betterleaks_image"
export PURPLEPANTHER_RUNNER_IMAGE_SYFT="$syft_image"

work="$(mktemp -d "${TMPDIR:-/tmp}/purplepanther-scan-it.XXXXXX")"
cleanup() {
  docker compose -f compose.yaml -f scripts/compose.scan-test.yaml down --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

echo "Building scanner images..."
docker build --target scanner-betterleaks -t "$betterleaks_image" .
docker build --target scanner-syft -t "$syft_image" .

echo "Starting scanner-runner through Docker Compose..."
docker compose -f compose.yaml -f scripts/compose.scan-test.yaml up -d --build scanner-runner

healthy=0
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 1
done
if [ "$healthy" -ne 1 ]; then
  echo "scanner-runner did not become healthy" >&2
  docker compose -f compose.yaml -f scripts/compose.scan-test.yaml logs scanner-runner >&2 || true
  exit 1
fi

unauthorized="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${port}/v1/scan")"
if [ "$unauthorized" != "401" ]; then
  echo "expected unauthenticated scan to return 401, got ${unauthorized}" >&2
  exit 1
fi

# Build a bounded workspace archive with the demo fixture (synthetic secret
# canary plus npm/Python/Go/Cargo manifests).
cp -R demo/repo "$work/workspace"
tar -C "$work" -czf "$work/workspace.tar.gz" workspace

echo "Running Betterleaks through scanner-runner..."
curl -fsS \
  -H "Authorization: Bearer ${token}" \
  -F 'spec={"scanner":"betterleaks","mode":"filesystem"}' \
  -F "workspace=@${work}/workspace.tar.gz;filename=workspace.tar.gz" \
  "http://127.0.0.1:${port}/v1/scan/secrets" > "${work}/secrets.json"

echo "Running Syft through scanner-runner..."
curl -fsS \
  -H "Authorization: Bearer ${token}" \
  -F 'spec={"scanner":"syft"}' \
  -F "workspace=@${work}/workspace.tar.gz;filename=workspace.tar.gz" \
  "http://127.0.0.1:${port}/v1/scan" > "${work}/sbom.json"

python3 - "$work/secrets.json" "$work/sbom.json" <<'PY'
import json
import sys

with open(sys.argv[1], "rb") as f:
    secrets_raw = f.read()
secrets = json.loads(secrets_raw)
if secrets.get("scanner") != "betterleaks":
    raise SystemExit(f"unexpected secrets scanner: {secrets.get('scanner')}")
if secrets.get("outcome") != "complete":
    raise SystemExit(f"unexpected secrets outcome: {secrets}")
if len(secrets.get("findings") or []) < 1:
    raise SystemExit(f"expected at least one secret finding: {secrets}")
if not secrets.get("scanner_version"):
    raise SystemExit("missing betterleaks scanner version")
if b"ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5" in secrets_raw:
    raise SystemExit("raw secret canary was returned by the runner")

with open(sys.argv[2]) as f:
    sbom = json.load(f)
if sbom.get("scanner") != "syft":
    raise SystemExit(f"unexpected sbom scanner: {sbom.get('scanner')}")
if sbom.get("outcome") != "complete":
    raise SystemExit(f"unexpected sbom outcome: {sbom}")
if len(sbom.get("packages") or []) < 1:
    raise SystemExit(f"expected at least one detected package: {sbom}")
if not sbom.get("scanner_version"):
    raise SystemExit("missing syft scanner version")

print("scanner-runner integration test passed:")
print(f"  betterleaks findings={len(secrets.get('findings') or [])} version={secrets.get('scanner_version')}")
print(f"  syft packages={len(sbom.get('packages') or [])} version={sbom.get('scanner_version')}")
PY
