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
osv_image="${PURPLEPANTHER_RUNNER_IMAGE_OSV:-purplepanther-scanner-osv:v2.7.1-local}"
osv_volume="${PURPLEPANTHER_OSV_DB_VOLUME:-pp-scan-it-osvdb-$$}"
alpine_image="alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
raw_canary="ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"

export PURPLEPANTHER_SCANNER_TEST_PORT="$port"
export PURPLEPANTHER_RUNNER_TOKEN="$token"
export PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS="$betterleaks_image"
export PURPLEPANTHER_RUNNER_IMAGE_SYFT="$syft_image"
export PURPLEPANTHER_RUNNER_IMAGE_OSV="$osv_image"
export PURPLEPANTHER_OSV_DB_VOLUME="$osv_volume"

work="$(mktemp -d "${TMPDIR:-/tmp}/purplepanther-scan-it.XXXXXX")"
cleanup() {
  docker compose -f compose.yaml -f scripts/compose.scan-test.yaml down --remove-orphans >/dev/null 2>&1 || true
  docker volume rm -f pp-scan-it-hardening "$osv_volume" >/dev/null 2>&1 || true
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
# Other ecosystems present in the demo fixture get valid empty offline DB zips.
import os
base = os.path.dirname(os.path.dirname(sys.argv[1]))
for ecosystem in ("PyPI", "Go", "crates.io", "Maven", "NuGet", "RubyGems", "Packagist", "Pub", "SwiftURL", "Hex"):
    directory = os.path.join(base, ecosystem)
    os.makedirs(directory, exist_ok=True)
    with zipfile.ZipFile(os.path.join(directory, "all.zip"), "w"):
        pass
PY
echo "Starting scanner-runner through Docker Compose..."
docker compose -f compose.yaml -f scripts/compose.scan-test.yaml up -d --build scanner-runner
docker volume create "$osv_volume" >/dev/null
docker create --name "pp-osv-seed-$$" --mount "type=volume,source=${osv_volume},target=/db" --entrypoint /bin/true "$osv_image" >/dev/null
docker cp "$work/osvdb/." "pp-osv-seed-$$:/db"
docker rm -f "pp-osv-seed-$$" >/dev/null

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

curl -fsS "http://127.0.0.1:${port}/readyz" >/dev/null
curl -fsS "http://127.0.0.1:${port}/metrics" >/dev/null

unauthorized="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${port}/v1/scan")"
if [ "$unauthorized" != "401" ]; then
  echo "expected unauthenticated scan to return 401, got ${unauthorized}" >&2
  exit 1
fi

# Build a bounded workspace archive with the demo fixture (synthetic secret
# canary plus npm/Python/Go/Cargo manifests).
cp -R demo/repo "$work/workspace"
tar -C "$work" -czf "$work/workspace.tar.gz" workspace

scan() {
  local endpoint="$1" spec_file="$2" output_file="$3"
  curl -fsS \
    -H "Authorization: Bearer ${token}" \
    -F "spec=<${spec_file}" \
    -F "workspace=@${work}/workspace.tar.gz;filename=workspace.tar.gz" \
    "http://127.0.0.1:${port}${endpoint}" > "$output_file"
}

echo "Running Betterleaks filesystem scan through scanner-runner..."
printf '%s' '{"scanner":"betterleaks","mode":"filesystem"}' > "$work/secrets-spec.json"
scan "/v1/scan/secrets" "$work/secrets-spec.json" "$work/secrets.json"

echo "Running Syft scan through scanner-runner..."
printf '%s' '{"scanner":"syft"}' > "$work/sbom-spec.json"
scan "/v1/scan" "$work/sbom-spec.json" "$work/sbom.json"

echo "Running Betterleaks diff-mode scan through scanner-runner..."
cat > "$work/patch.diff" <<'PATCH'
diff --git a/config.txt b/config.txt
new file mode 100644
index 0000000..1111111
--- /dev/null
+++ b/config.txt
@@ -0,0 +1,2 @@
+hello
+token = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
PATCH
python3 - "$work/patch.diff" "$work/diff-spec.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as f:
    diff = f.read()
with open(sys.argv[2], "w") as f:
    json.dump({"scanner": "betterleaks", "mode": "diff", "diff": diff}, f)
PY
scan "/v1/scan/secrets" "$work/diff-spec.json" "$work/diff.json"

echo "Running Betterleaks with injected scanner config..."
docker run --rm --entrypoint /usr/local/bin/betterleaks "$betterleaks_image" config show toml > "$work/betterleaks.toml"
python3 - "$work/betterleaks.toml" "$work/config-spec.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as f:
    config = f.read()
assert config.strip(), "embedded betterleaks config was empty"
assert len(config.encode()) < (1 << 20), "embedded betterleaks config exceeds runner spec limit"
with open(sys.argv[2], "w") as f:
    json.dump({
        "scanner": "betterleaks",
        "mode": "filesystem",
        "config": config,
        "config_name": "betterleaks.toml",
    }, f)
PY
scan "/v1/scan/secrets" "$work/config-spec.json" "$work/config.json"

echo "Running Betterleaks git-history scan through scanner-runner..."
mkdir -p "$work/history-src"
git -C "$work/history-src" init -q
git -C "$work/history-src" config user.email "history@example.invalid"
git -C "$work/history-src" config user.name "History Fixture"
printf 'token = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"\n' > "$work/history-src/removed.txt"
git -C "$work/history-src" add removed.txt
git -C "$work/history-src" commit -qm "add historical secret"
printf 'clean\n' > "$work/history-src/removed.txt"
git -C "$work/history-src" add removed.txt
git -C "$work/history-src" commit -qm "remove historical secret"
tar -C "$work" -czf "$work/history.tar.gz" history-src
printf '%s' '{"scanner":"betterleaks","mode":"git","history":true,"max_commits":5}' > "$work/history-spec.json"
curl -fsS \
  -H "Authorization: Bearer ${token}" \
  -F "spec=<${work}/history-spec.json" \
  -F "workspace=@${work}/history.tar.gz;filename=workspace.tar.gz" \
  "http://127.0.0.1:${port}/v1/scan/secrets" > "$work/history.json"

echo "Running OSV-Scanner offline scan through scanner-runner..."
printf '%s' '{"scanner":"osv-scanner"}' > "$work/osv-spec.json"
scan "/v1/scan" "$work/osv-spec.json" "$work/osv.json"

echo "Running concurrent scan requests..."
scan "/v1/scan/secrets" "$work/secrets-spec.json" "$work/concurrent-a.json" &
pid_a=$!
scan "/v1/scan" "$work/sbom-spec.json" "$work/concurrent-b.json" &
pid_b=$!
wait "$pid_a"
wait "$pid_b"

echo "Verifying workspace read-only and network-none isolation..."
docker volume create pp-scan-it-hardening >/dev/null
if ! docker run --rm --network none --read-only --user 65534:65534 \
  --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev,exec,size=16m,mode=1777 \
  --mount type=volume,source=pp-scan-it-hardening,target=/workspace,readonly \
  --entrypoint /bin/sh "$alpine_image" -c '
    set -e
    grep -Eq " /workspace [^ ]* ro," /proc/mounts
    if touch /workspace/should-fail 2>/dev/null; then exit 1; fi
    touch /tmp/ok
    if [ "$(awk "NR>1" /proc/net/route | wc -l)" -ne 0 ]; then exit 1; fi
  '; then
  echo "hardening assertion failed" >&2
  exit 1
fi

python3 - "$work" "$raw_canary" <<'PY'
import json
import os
import sys

work, canary = sys.argv[1], sys.argv[2]
canary_bytes = canary.encode()

def load(name):
    path = os.path.join(work, name)
    with open(path, "rb") as f:
        raw = f.read()
    if canary_bytes in raw:
        raise SystemExit(f"raw secret canary was returned in {name}")
    return json.loads(raw)

secrets = load("secrets.json")
if secrets.get("scanner") != "betterleaks":
    raise SystemExit(f"unexpected secrets scanner: {secrets.get('scanner')}")
if secrets.get("outcome") != "complete":
    raise SystemExit(f"unexpected secrets outcome: {secrets}")
if len(secrets.get("findings") or []) < 1:
    raise SystemExit(f"expected at least one secret finding: {secrets}")
if not secrets.get("scanner_version"):
    raise SystemExit("missing betterleaks scanner version")

sbom = load("sbom.json")
if sbom.get("scanner") != "syft":
    raise SystemExit(f"unexpected sbom scanner: {sbom.get('scanner')}")
if sbom.get("outcome") != "complete":
    raise SystemExit(f"unexpected sbom outcome: {sbom}")
if len(sbom.get("packages") or []) < 1:
    raise SystemExit(f"expected at least one detected package: {sbom}")
if not sbom.get("scanner_version"):
    raise SystemExit("missing syft scanner version")

diff = load("diff.json")
if diff.get("outcome") != "complete" or len(diff.get("findings") or []) < 1:
    raise SystemExit(f"expected diff-mode finding: {diff}")

history = load("history.json")
if history.get("outcome") != "complete":
    raise SystemExit(f"unexpected git-history outcome: {history}")
history_findings = history.get("findings") or []
if not any(
    str(f.get("path", "")).endswith("removed.txt")
    and (f.get("evidence") or {}).get("historical") is True
    and (f.get("evidence") or {}).get("commit_sha")
    for f in history_findings
):
    raise SystemExit(f"expected historical finding with commit evidence: {history_findings}")

configured = load("config.json")
if configured.get("outcome") != "complete" or len(configured.get("findings") or []) < 1:
    raise SystemExit(f"expected configured scan finding: {configured}")

osv = load("osv.json")
if osv.get("scanner") != "osv-scanner" or osv.get("outcome") != "complete":
    raise SystemExit(f"unexpected OSV-Scanner result: {osv}")
if "2.7.1" not in str(osv.get("scanner_version", "")):
    raise SystemExit(f"missing OSV-Scanner version: {osv}")
osv_findings = osv.get("findings") or []
if not any(f.get("rule_id") == "GHSA-demo-lodash" and f.get("severity") == "critical" for f in osv_findings):
    raise SystemExit(f"expected normalized OSV-Scanner finding: {osv_findings}")

for name in ("concurrent-a.json", "concurrent-b.json"):
    result = load(name)
    if result.get("outcome") != "complete":
        raise SystemExit(f"concurrent request failed: {name}: {result}")

print("scanner-runner integration test passed:")
print(f"  betterleaks findings={len(secrets.get('findings') or [])} version={secrets.get('scanner_version')}")
print(f"  betterleaks diff findings={len(diff.get('findings') or [])}")
print(f"  betterleaks history findings={len(history.get('findings') or [])}")
print(f"  betterleaks config-injected findings={len(configured.get('findings') or [])}")
print(f"  syft packages={len(sbom.get('packages') or [])} version={sbom.get('scanner_version')}")
print(f"  osv-scanner findings={len(osv_findings)} version={osv.get('scanner_version')}")
PY

metrics="$(curl -fsS "http://127.0.0.1:${port}/metrics")"
printf '%s\n' "$metrics" | grep -Fq 'purplepanther_runner_scan_requests_total{scanner="betterleaks",outcome="complete"}'
printf '%s\n' "$metrics" | grep -Fq 'purplepanther_runner_scan_requests_total{scanner="syft",outcome="complete"}'
printf '%s\n' "$metrics" | grep -Fq 'purplepanther_runner_scan_requests_total{scanner="osv-scanner",outcome="complete"}'
echo "scanner-runner metrics and readiness checks passed."
