# Scanner container isolation

PurplePanther executes deterministic scanners in ephemeral, hardened containers
on the self-hosted `runner` service. The worker never mounts the Docker socket
and never needs scanner binaries in production.

## Architecture

```text
worker (no Docker socket, no scanner binaries)
  -> tars bounded workspace
  -> POST /v1/scan  (multipart spec + workspace.tar.gz, bearer token)
scanner-runner (`purplepanther runner`, PURPLEPANTHER_RUNNER_ROLE=scan)
  -> validates auth and bounded archive / spec
  -> launches ephemeral scanner container with no network and read-only workspace
  -> returns normalized findings/packages, outcome, limitations, duration, version
  -> removes the container and extracted workspace
```

The verification runner (`PURPLEPANTHER_RUNNER_ROLE=verify`) runs separately
with its own concurrency pool, Docker daemon, and service host. For local
development a single `PURPLEPANTHER_RUNNER_ROLE=all` process can serve both
APIs; verification and scanner concurrency are always separate semaphores.

## Runner roles

`PURPLEPANTHER_RUNNER_ROLE` accepts:

| Role | Endpoints |
| --- | --- |
| `verify` | `POST /v1/verify` |
| `scan` | `POST /v1/scan`, `POST /v1/scan/secrets`, `POST /v1/scan/sbom` |
| `all` (default) | both |

`GET /healthz` is always available and reports the active role. `GET /readyz`
checks the Docker daemon and required image presence/digest validity for the
active role. `GET /metrics` exposes Prometheus-format counters/gauges (scan and
verify totals, duration sums/counts, active pool occupancy, orphan removals).
Disabled endpoints return `404`; enabled endpoints require
`Authorization: Bearer <PURPLEPANTHER_RUNNER_TOKEN>`.

The runner supports optional TLS and mTLS on the listener:

- `PURPLEPANTHER_RUNNER_TLS_CERT_FILE` / `PURPLEPANTHER_RUNNER_TLS_KEY_FILE`
  enable HTTPS with TLS 1.2+.
- `PURPLEPANTHER_RUNNER_TLS_CLIENT_CA_FILE` additionally requires and
  verifies client certificates.
- Worker/client side uses `PURPLEPANTHER_RUNNER_CLIENT_CA_FILE`,
  `PURPLEPANTHER_RUNNER_CLIENT_CERT_FILE`, and
  `PURPLEPANTHER_RUNNER_CLIENT_KEY_FILE`.
- Tokens can be supplied inline or from files via
  `PURPLEPANTHER_RUNNER_TOKEN_FILE` and
  `PURPLEPANTHER_SCANNER_RUNNER_TOKEN_FILE` (for Docker/systemd secrets).

## Internal scan API

All scan endpoints accept multipart form data with:

- `spec`: JSON scan specification, including HMAC key/fingerprint config when
  configured. The spec is never logged by the runner or worker.
- `workspace`: bounded `workspace.tar.gz` (the `workspace.tar.gz` field name is
  also accepted). Extraction uses the shared safe tar extractor: absolute
  paths, traversal, links, special files, oversized archives, and excess file
  counts are rejected.

`POST /v1/scan` takes the scanner id from the spec (`betterleaks`, `syft`,
`osv-scanner`); the convenience endpoints set/verify the expected scanner id.

Response fields:

- `scanner`, `outcome` (`complete`, `incomplete`, `timeout`, `error`)
- `findings` (`scanner.Finding`) and/or `packages` (`sca.Package`)
- `coverage`, `limitations`, `diagnostics`
- `duration_ms`, `scanner_version`

Betterleaks runs detection-only with `--redact`, validation/analysis disabled,
and fingerprint HMAC support. Raw secret values are never returned or logged.
Scanner output and stderr are bounded byte caps; output overflow is reported as
an error outcome rather than truncated JSON.

Adding a new scanner only requires registering a scanner executor on the runner
with its container arguments and parser. The wire protocol and worker client
do not change.

### OSV-Scanner executor and offline OSV database

`osv-scanner` is registered as a first-class scanner executor (`v2.7.1` pinned
by digest in `scanner-osv`):

- The runner validates that a configured Docker volume exists, mounts it
  read-only at `/osv-db`, and sets
  `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db`.
- The scanner container runs `osv-scanner scan source --offline --recursive
  --format json --allow-no-lockfiles /workspace` with the standard no-network,
  read-only rootfs, non-root, cap-drop, PID/memory/CPU hardening.
- Output is normalized into `scanner.Finding` values (`engine: osv-scanner`)
  with advisory ID, aliases, CVSS/database severity, affected package context,
  fixed version from OSV ranges, and workspace-relative source paths. Missing
  databases or extraction errors become explicit coverage limitations
  (`incomplete`) instead of silent clean results.
- The worker maps normalized OSV-Scanner findings into the existing SCA advisory
  match/finding path, deduplicates against the synced/fixture matcher, enriches
  fixed versions, and records `scan_runs.coverage.scanners.osv` metadata.
- `PURPLEPANTHER_OSV_SCANNER_MODE=local|runner|disabled` selects local binary
  execution (development), runner execution (production), or disabled (default).

The offline database is populated by the worker's scheduled `osv.sync` job
(network egress stays in the control plane/worker):

- Per-ecosystem archives are fetched from
  `PURPLEPANTHER_OSV_DB_URL/<Ecosystem>/all.zip` into the configured
  `PURPLEPANTHER_OSV_DB_DIR` using the OSV-Scanner layout
  `osv-scalibr/<Ecosystem>/all.zip`.
- Downloads use conditional `ETag`/`Last-Modified` revalidation, bounded size,
  temp-file writes, and atomic rename, so failed/truncated downloads never
  corrupt an existing database.
- `PURPLEPANTHER_OSV_DB_ECOSYSTEMS` can list ecosystems explicitly; otherwise
  the sync derives ecosystems from the package inventory. Sync stats
  (`downloaded`, `not_modified`, errors) are stored on `advisory_sync_runs`.
- Compose mounts the shared `osvdb` volume into the worker and passes its
  Docker volume name to `scanner-runner`; the volume is mounted read-only into
  each OSV-Scanner container. `GET /readyz` validates the configured OSV volume
  exists when set.
- Broader worker inventory parsers cover `pom.xml` (Maven),
  `gradle.lockfile`, `Package.resolved` (SwiftURL), `pubspec.lock` (Pub), and
  `mix.lock` (Hex/Elixir) in addition to npm, PyPI, Go, Cargo, Pipenv, Poetry,
  Yarn, NuGet, Bundler, and Composer.

## Scanner container hardening

Every scanner container is launched with:

- `--network none` (OSV feed downloads remain a control-plane sync job)
- read-only root filesystem and tmpfs `/tmp`
- non-root UID/GID `65534:65534`
- `--cap-drop ALL` and `no-new-privileges`
- PID, memory, and CPU limits
- workspace and optional config delivered through Docker-managed volumes
  mounted **read-only**; volumes are populated before start via a short-lived
  helper container and removed after cleanup (no host bind paths, which also
  works when the runner itself runs in Compose)
- optional OSV offline database mounted **read-only** at `/osv-db`
- no Docker socket, no credentials, and no host paths
- digest validation when `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`
- per-scanner timeout and output byte cap
- mandatory `docker rm -f` cleanup, including on timeout/error

## Lifecycle, reliability, and observability

- **Retryable infrastructure failures**: image pull/ensure, volume create,
  helper copy, container create, and container start errors return HTTP `503`
  with `scanapi.Result{outcome:"error", retryable:true}`. The worker treats the
  failure as a job error so the durable queue retries with backoff. Scanner
  tool crashes/output caps remain normalized `error`/`timeout` outcomes so
  coverage is recorded as incomplete where appropriate.
- **Orphan reaper**: the runner reaps stale containers/volumes labeled
  `purplepanther.scan=1` or `purplepanther.verify=1` at startup and periodically
  (`PURPLEPANTHER_RUNNER_REAP_INTERVAL`, default `10m`), skipping resources
  active in the current process. Legacy unlabeled `pp-scan-*` volumes are also
  reaped.
- **Graceful shutdown**: `SIGINT`/`SIGTERM` drains active handlers up to
  `PURPLEPANTHER_RUNNER_SHUTDOWN_TIMEOUT` (default `5m`). If drain times out,
  tracked active containers/volumes are force-removed before exiting.
- **Readiness**: `GET /readyz` returns `200` only when the Docker daemon is
  reachable, each configured image for the role is digest-valid, and each image
  is present locally (pre-pull or first scan ensures presence).
- **Metrics**: `GET /metrics` emits:
  - `purplepanther_runner_up{role="..."}`
  - `purplepanther_runner_active_scans` / `_active_verifications`
  - `purplepanther_runner_scan_requests_total{scanner,outcome}`
  - `purplepanther_runner_scan_duration_seconds_sum/count{scanner}`
  - `purplepanther_runner_verify_requests_total{status}`
  - `purplepanther_runner_orphans_removed_total`
- **Scan metadata persistence**: the worker persists each scanner's mode
  (`local`/`runner`/`disabled`), outcome, `scanner_version`, coverage status,
  duration (Syft), and limitations into `scan_runs.coverage.scanners.{secrets,syft}`.
  `GET /api/v1/scan-runs` returns this `coverage` JSON so operators can see
  which scanner version/mode produced a result and whether coverage was
  incomplete.

Recommended production alerts: runner `/readyz` failing, Docker daemon
unreachable, scan timeout/error rate rising, repeated job retries/dead-lettered
scans, Syft incomplete coverage rate rising, orphan removals increasing, and
`scan_runs.outcome='incomplete'` spikes.

## Images and Compose

Dockerfile targets:

- `scanner-betterleaks`: Betterleaks `v2.0.2` with version stamped at build,
  on a digest-pinned distroless runtime
- `scanner-syft`: digest-pinned Syft `v1.57.2` official image (override with
  `SYFT_IMAGE`, preferably `tag@sha256:...`)
- `scanner-osv`: digest-pinned OSV-Scanner `v2.7.1` official image (override
  with `OSV_IMAGE`, preferably `tag@sha256:...`)
- `worker`: production worker without Docker CLI or scanner binaries
- `worker-dev`: local fallback with Betterleaks, Syft, and OSV-Scanner binaries
- All Dockerfile base images and GitHub Actions in workflows are pinned by
  digest/commit SHA. `scripts/check-third-party-notices.sh` verifies pins and
  `THIRD_PARTY_NOTICES.md` coverage.

Compose runs:

- `runner`: `PURPLEPANTHER_RUNNER_ROLE=verify`, verification concurrency and
  toolchain images.
- `scanner-runner`: `PURPLEPANTHER_RUNNER_ROLE=scan`, Docker socket, scanner
  concurrency, scanner image envs, timeout/output caps.
- `worker`: defaults to `PURPLEPANTHER_SECRETS_MODE=runner` and
  `PURPLEPANTHER_SYFT_MODE=runner` in Compose, pointing at `runner` and
  `scanner-runner`; mounts the shared `osvdb` volume at
  `/var/lib/purplepanther/osv-db` and defaults `PURPLEPANTHER_OSV_SCANNER_MODE`
  to `disabled` until explicitly rolled out.

`make up` builds the local `scanner-betterleaks`, `scanner-syft`, and
`scanner-osv` images before Compose starts. To enable OSV-Scanner in Compose:

```sh
PURPLEPANTHER_OSV_SCANNER_MODE=runner \
PURPLEPANTHER_OSV_DB_ECOSYSTEMS=PyPI,Go,crates.io,Maven,NuGet,RubyGems,Packagist,npm \
make up
# Trigger/wait for an osv.sync job (runs at worker start and every 6h), or seed
# the osvdb volume manually for air-gapped deployments.
```

For local development without runner services, build the `worker-dev` target or
run the worker binary with local binaries and `PURPLEPANTHER_SECRETS_MODE=local`,
`PURPLEPANTHER_SYFT_MODE=local`,
`PURPLEPANTHER_OSV_SCANNER_MODE=local`, and a populated
`PURPLEPANTHER_OSV_DB_DIR`.

`compose.prod.yaml` is the production override. It requires explicit
digest-pinned verification/scanner images and tokens, enforces
`PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`, adds CPU/memory/PID limits and
rotating JSON logs, mounts `./secrets` into runners for TLS/token files, and
keeps separate verification/scanner tokens. Example:

```sh
PURPLEPANTHER_RUNNER_TOKEN=... \
PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS=registry/purplepanther-scanner-betterleaks@sha256:... \
PURPLEPANTHER_RUNNER_IMAGE_SYFT=registry/purplepanther-scanner-syft@sha256:... \
PURPLEPANTHER_RUNNER_IMAGE_PYTHON=registry/python@sha256:... \
PURPLEPANTHER_RUNNER_IMAGE_NODE=registry/node@sha256:... \
PURPLEPANTHER_RUNNER_IMAGE_GO=registry/go@sha256:... \
PURPLEPANTHER_RUNNER_IMAGE_RUST=registry/rust@sha256:... \
docker compose -f compose.yaml -f compose.prod.yaml up -d
```

Release workflow `release-images` builds `server`, `worker`, `runner`,
`scanner-betterleaks`, `scanner-syft`, and `scanner-osv`, requires SBOM
generation for pushed releases, validates and publishes per-image digests plus
a checksummed `image-digests.txt` release manifest, supports cosign
signing/verification of image digests and the manifest, and uploads local
image/digest artifacts.

## Worker configuration

| Variable | Values | Notes |
| --- | --- | --- |
| `PURPLEPANTHER_SECRETS_MODE` | `local`, `runner` | Defaults to `runner` when a runner URL is configured, otherwise `local` |
| `PURPLEPANTHER_SYFT_MODE` | `local`, `runner`, `disabled` | Same runner-URL default; `disabled` skips SBOM enrichment |
| `PURPLEPANTHER_RUNNER_URL` | URL | Verification runner URL |
| `PURPLEPANTHER_SCANNER_RUNNER_URL` | URL | Scanner runner URL; falls back to `RUNNER_URL` |
| `PURPLEPANTHER_RUNNER_TOKEN` / `_TOKEN_FILE` | token | Bearer token; scanner fallback uses the same token |
| `PURPLEPANTHER_SCANNER_RUNNER_TOKEN` / `_TOKEN_FILE` | token | Optional separate scanner token |
| `PURPLEPANTHER_RUNNER_SHUTDOWN_TIMEOUT` | duration | Graceful drain timeout (default 5m) |
| `PURPLEPANTHER_RUNNER_REAP_INTERVAL` | duration | Orphan reaper interval (default 10m) |
| `PURPLEPANTHER_RUNNER_TLS_*` / `PURPLEPANTHER_RUNNER_CLIENT_*` | PEM paths | Optional TLS/mTLS listener and client config |
| `PURPLEPANTHER_RUNNER_ROLE` | `verify`, `scan`, `all` | Runner role (default `all`) |
| `PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS` | image ref | Scanner container image |
| `PURPLEPANTHER_RUNNER_IMAGE_SYFT` | image ref | Scanner container image |
| `PURPLEPANTHER_RUNNER_SCAN_CONCURRENCY` | int | Separate scanner semaphore (default 1) |
| `PURPLEPANTHER_RUNNER_SCAN_TIMEOUT` | duration | Default per-scanner timeout (default 2m) |
| `PURPLEPANTHER_RUNNER_BETTERLEAKS_TIMEOUT` / `_SYFT_TIMEOUT` | duration | Per-scanner overrides |
| `PURPLEPANTHER_RUNNER_SCAN_MAX_OUTPUT_BYTES` | int | Scanner stdout cap (default 32 MiB) |
| `PURPLEPANTHER_OSV_SCANNER_MODE` | `disabled`, `local`, `runner` | OSV-Scanner execution mode (default `disabled`) |
| `PURPLEPANTHER_OSV_SCANNER_BINARY` | path | Local OSV-Scanner binary (default `osv-scanner`) |
| `PURPLEPANTHER_OSV_SCANNER_TIMEOUT` | duration | Local OSV-Scanner timeout (default 2m) |
| `PURPLEPANTHER_OSV_DB_DIR` | path | Worker directory for `osv-scalibr/<Ecosystem>/all.zip` |
| `PURPLEPANTHER_OSV_DB_URL` | URL | OSV archive base URL (default Google OSV GCS) |
| `PURPLEPANTHER_OSV_DB_ECOSYSTEMS` | CSV | Explicit ecosystems to sync (otherwise derived from inventory) |
| `PURPLEPANTHER_OSV_DB_TIMEOUT` | duration | Offline DB sync HTTP timeout (default 10m) |
| `PURPLEPANTHER_RUNNER_IMAGE_OSV` | image ref | OSV-Scanner container image |
| `PURPLEPANTHER_RUNNER_OSV_DB_VOLUME` | Docker volume | Read-only offline DB volume name mounted into OSV scanner containers |
| `PURPLEPANTHER_RUNNER_OSV_TIMEOUT` | duration | Per-scan OSV-Scanner runner timeout (default 2m) |

In runner mode the worker tars the workspace, sends it to the scanner runner,
and maps the response into the existing `scanner.Result` / Syft merge path.
Runner outages fail the job so the durable job queue retries with backoff;
Syft runner timeout/error/incomplete outcomes add a coverage limitation so the
scan is reported as incomplete instead of silently clean.

## Testing

- `go test ./internal/runner` covers scan endpoints, auth/roles, hardening
  arguments, archive traversal/size limits, timeout, output caps, digest pinning,
  cleanup, scanner concurrency, and separate verification/scan pools using a
  fake Docker command.
- `go test ./internal/scanner/remote` compares local Betterleaks normalization
  with runner normalization on the same fixture and verifies authenticated
  spec/config/HMAC forwarding and outage errors.
- `go test ./internal/worker` covers local vs runner Syft merge parity,
  disabled mode, outage, timeout/incomplete coverage reporting, OSV-Scanner
  local/runner execution, advisory-match merge/fixed-version enrichment, and
  offline DB sync stats.
- `go test ./internal/sca` covers OSV range/fixed-version normalization,
  OSV-Scanner JSON parsing/severity/source-path normalization, OSV archive sync
  with conditional requests/atomic updates/size caps, and the broadened Maven,
  Gradle, Swift, Dart Pub, and Elixir Hex parsers.
- `./scripts/scanner-runner-integration.sh` starts `scanner-runner` through
  Docker Compose with the real scanner images and runs Betterleaks (filesystem,
  diff, injected-config), Syft, OSV-Scanner offline (seeded OSV database
  volume), and concurrent scans against the demo fixture, checking
  auth/readiness/metrics, redaction, normalization, scanner versions, and
  read-only/network-none workspace isolation.
- `./scripts/compose-stack-integration.sh` starts the full Compose stack
  (PostgreSQL, migrations, server, worker, verification runner, scanner-runner,
  proxy), triggers a demo scan through worker → scanner-runner, verifies
  persisted scanner metadata/findings/SBOMs, then stops scanner-runner to prove
  worker job failure/retry and recovery after the runner returns.
