#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

for cmd in docker curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "$cmd is required for the full-stack integration test" >&2
    exit 1
  fi
done

port="${PURPLEPANTHER_STACK_TEST_PORT:-18080}"
token="${PURPLEPANTHER_STACK_TEST_TOKEN:-stack-integration-token}"
betterleaks_image="${PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS:-purplepanther-scanner-betterleaks:local}"
syft_image="${PURPLEPANTHER_RUNNER_IMAGE_SYFT:-purplepanther-scanner-syft:local}"
osv_image="${PURPLEPANTHER_RUNNER_IMAGE_OSV:-purplepanther-scanner-osv:v2.7.1-local}"
osv_volume="${PURPLEPANTHER_OSV_DB_VOLUME:-pp-stack-it-osvdb-$$}"
project="purplepanther-stack-it-$$"

export PURPLEPANTHER_HTTP_PORT="$port"
export PURPLEPANTHER_DEV_MODE="true"
export PURPLEPANTHER_DEV_AUTH="true"
export PURPLEPANTHER_DEV_ROLE="admin"
export PURPLEPANTHER_ALLOWED_IP="127.0.0.1"
export PURPLEPANTHER_RUNNER_TOKEN="$token"
export PURPLEPANTHER_SECRETS_MODE="runner"
export PURPLEPANTHER_SYFT_MODE="runner"
export PURPLEPANTHER_OSV_SCANNER_MODE="runner"
export PURPLEPANTHER_RUNNER_URL="http://runner:8090"
export PURPLEPANTHER_SCANNER_RUNNER_URL="http://scanner-runner:8090"
export PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS="$betterleaks_image"
export PURPLEPANTHER_RUNNER_IMAGE_SYFT="$syft_image"
export PURPLEPANTHER_RUNNER_IMAGE_OSV="$osv_image"
export PURPLEPANTHER_OSV_DB_VOLUME="$osv_volume"

work="$(mktemp -d "${TMPDIR:-/tmp}/purplepanther-stack-it.XXXXXX")"
: > "$work/empty.env"
compose() {
  docker compose --env-file "$work/empty.env" -p "$project" -f compose.yaml "$@"
}
psql_query() {
  compose exec -T postgres psql -U purplepanther -d purplepanther -tAc "$1"
}
cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  docker volume rm -f "$osv_volume" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

echo "Building scanner images..."
docker build --target scanner-betterleaks -t "$betterleaks_image" .
docker build --target scanner-syft -t "$syft_image" .
docker build --target scanner-osv -t "$osv_image" .

echo "Preparing offline OSV database fixture..."
mkdir -p "$work/osvdb/osv-scalibr/npm"
python3 - "$work/osvdb/osv-scalibr/npm/all.zip" <<'PY'
import json
import os
import sys
import zipfile

advisory = {
    "schema_version": "1.6.0",
    "id": "GHSA-demo-lodash",
    "modified": "2026-01-01T00:00:00Z",
    "published": "2026-01-01T00:00:00Z",
    "summary": "Prototype pollution in lodash",
    "details": "Crafted paths can mutate Object.prototype.",
    "aliases": ["CVE-2021-23337"],
    "affected": [{
        "package": {"ecosystem": "npm", "name": "lodash", "purl": "pkg:npm/lodash"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
    }],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "references": [{"type": "ADVISORY", "url": "https://example.invalid/GHSA-demo-lodash"}],
}
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("GHSA-demo-lodash.json", json.dumps(advisory))
base = os.path.dirname(os.path.dirname(sys.argv[1]))
for ecosystem in ("PyPI", "Go", "crates.io", "Maven", "NuGet", "RubyGems", "Packagist", "Pub", "SwiftURL", "Hex"):
    directory = os.path.join(base, ecosystem)
    os.makedirs(directory, exist_ok=True)
    with zipfile.ZipFile(os.path.join(directory, "all.zip"), "w"):
        pass
PY
echo "Starting full Compose stack..."
compose up -d --build
docker volume inspect "$osv_volume" >/dev/null
docker create --name "pp-stack-osv-seed-$$" --mount "type=volume,source=${osv_volume},target=/db" --entrypoint /bin/true "$osv_image" >/dev/null
docker cp "$work/osvdb/." "pp-stack-osv-seed-$$:/db"
docker rm -f "pp-stack-osv-seed-$$" >/dev/null

ready=0
for _ in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:${port}/readyz" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "API did not become ready" >&2
  compose logs server worker migrate proxy >&2 || true
  exit 1
fi

enqueue_demo() {
  local response job_id
  response="$(curl -fsS -X POST "http://127.0.0.1:${port}/api/v1/dev/demo-scan")"
  job_id="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])' <<<"$response")"
  if [ -z "$job_id" ]; then
    echo "demo scan did not return a job id: $response" >&2
    exit 1
  fi
  printf '%s' "$job_id"
}

wait_job() {
  local job_id="$1" status=""
  for _ in $(seq 1 180); do
    status="$(psql_query "SELECT status FROM jobs WHERE id='${job_id}'")"
    case "$status" in
      succeeded)
        return 0
        ;;
      failed|dead)
        echo "job ${job_id} failed with status ${status}" >&2
        compose logs worker server scanner-runner runner >&2 || true
        exit 1
        ;;
    esac
    sleep 1
  done
  echo "job ${job_id} timed out with status ${status}" >&2
  compose logs worker server scanner-runner runner >&2 || true
  exit 1
}

echo "Triggering demo scan through worker -> scanner-runner..."
job1="$(enqueue_demo)"
wait_job "$job1"

scan_row="$(psql_query "SELECT status || '|' || COALESCE(outcome,'') || '|' || COALESCE(coverage::text,'{}') FROM scan_runs WHERE kind='demo' ORDER BY created_at DESC LIMIT 1;")"
findings_count="$(psql_query "SELECT count(*) FROM findings WHERE engine='betterleaks';")"
sboms_count="$(psql_query "SELECT count(*) FROM sbom_artifacts;")"
packages_count="$(psql_query "SELECT count(*) FROM packages;")"

python3 - "$scan_row" "$findings_count" "$sboms_count" "$packages_count" <<'PY'
import json
import sys

row, findings, sboms, packages = sys.argv[1:5]
status, outcome, coverage_raw = row.split("|", 2)
if status != "succeeded":
    raise SystemExit(f"unexpected scan run status: {status}")
if outcome in ("", "error"):
    raise SystemExit(f"unexpected scan outcome: {outcome}")
coverage = json.loads(coverage_raw or "{}")
scanners = coverage.get("scanners") or {}
secrets = scanners.get("secrets") or {}
if secrets.get("mode") != "runner":
    raise SystemExit(f"secrets scan did not run through runner mode: {secrets}")
if secrets.get("outcome") != "success":
    raise SystemExit(f"unexpected secrets outcome in coverage: {secrets}")
if not secrets.get("scanner_version"):
    raise SystemExit(f"missing secrets scanner version: {secrets}")
syft = scanners.get("syft") or {}
if syft.get("mode") != "runner":
    raise SystemExit(f"syft did not run through runner mode: {syft}")
if syft.get("outcome") != "complete":
    raise SystemExit(f"unexpected syft outcome in coverage: {syft}")
if not syft.get("scanner_version"):
    raise SystemExit(f"missing syft scanner version: {syft}")
osv = scanners.get("osv") or {}
if osv.get("mode") != "runner":
    raise SystemExit(f"OSV-Scanner did not run through runner mode: {osv}")
if osv.get("outcome") != "complete":
    raise SystemExit(f"unexpected OSV-Scanner outcome in coverage: {osv}")
if "2.7.1" not in str(osv.get("scanner_version", "")):
    raise SystemExit(f"missing OSV-Scanner version: {osv}")
attribution = coverage.get("attribution") or {}
if attribution.get("scope") != "full" or int(attribution.get("new", -1)) < 1:
    raise SystemExit(f"unexpected scan attribution metadata: {attribution}")
if int(findings) < 1:
    raise SystemExit(f"expected at least one betterleaks finding, got {findings}")
if int(sboms) < 2:
    raise SystemExit(f"expected CycloneDX and SPDX SBOMs, got {sboms}")
if int(packages) < 6:
    raise SystemExit(f"expected demo packages, got {packages}")
print("demo scan passed:",
      f"secrets={secrets.get('scanner_version')}",
      f"syft={syft.get('scanner_version')}",
      f"osv={osv.get('scanner_version')}",
      f"findings={findings} sboms={sboms} packages={packages}")
PY

echo "Checking repository verification runs API..."
demo_repo_id="$(psql_query "SELECT id FROM repositories WHERE full_name='demo/purplepanther' LIMIT 1;")"
curl -fsS "http://127.0.0.1:${port}/api/v1/repositories/${demo_repo_id}/verification/runs" | python3 -c '
import json, sys
data = json.load(sys.stdin)
runs = data.get("verification_runs")
if not isinstance(runs, list):
    raise SystemExit(f"expected verification_runs list: {data}")
print(f"verification runs API passed: count={len(runs)}")
'

echo "Testing worker retry after scanner-runner outage..."
compose stop scanner-runner >/dev/null
job2="$(enqueue_demo)"
first_failure_seen=0
for _ in $(seq 1 60); do
  job_row="$(psql_query "SELECT status || '|' || attempts FROM jobs WHERE id='${job2}'")"
  job_status="${job_row%%|*}"
  job_attempts="${job_row##*|}"
  if [ "$job_status" = "queued" ] && [ "$job_attempts" -ge 1 ]; then
    first_failure_seen=1
    break
  fi
  if [ "$job_status" = "dead" ]; then
    echo "job died before retry could be tested" >&2
    exit 1
  fi
  sleep 1
done
if [ "$first_failure_seen" -ne 1 ]; then
  echo "worker did not record a retryable failure while scanner-runner was stopped" >&2
  compose logs worker >&2 || true
  exit 1
fi
compose start scanner-runner >/dev/null
wait_job "$job2"
attempts="$(psql_query "SELECT attempts FROM jobs WHERE id='${job2}'")"
if [ "$attempts" -lt 2 ]; then
  echo "expected job retry attempts >= 2, got ${attempts}" >&2
  exit 1
fi
echo "worker retry after outage passed: attempts=${attempts}"
echo "full Compose stack integration test passed."
