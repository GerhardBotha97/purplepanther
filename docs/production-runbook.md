# Production runbook

## Backup and restore

- Take logical backups with `scripts/backup.sh [dir]`. Output is a custom-format
  `pg_dump` plus a SHA-256 checksum. Set `PURPLEPANTHER_BACKUP_ENCRYPTION_KEY`
  to encrypt backups at rest with OpenSSL AES-256-CBC/PBKDF2.
- Restore with `docker compose stop server worker`, then
  `scripts/restore.sh <backup-file>`, then `docker compose up -d server worker`.
- Rehearse restore into a disposable project at least quarterly; record achieved
  RPO/RTO. Keep `PURPLEPANTHER_ENCRYPTION_KEY`/`master.key` and the GitHub App
  private key in a separate secret store from database backups.

## Secret rotation

- **Runner tokens**: rotate verification/scanner tokens independently by
  updating env/file secrets or `./secrets/runner_token` files and restarting the
  corresponding runner and worker; use the file-based envs with Docker/systemd
  secrets rather than command-line arguments. For TLS/mTLS, rotate certificates
  by replacing mounted PEM files and restarting the runner/worker clients.
- **Model provider API keys**: replace in Settings; encrypted values are
  re-encrypted with the active encryption key on write.
- **Database/session credentials**: rotate the Postgres password, restart
  server/worker, and revoke user sessions (they are stored hashed).
- **GitHub App key / webhook secret**: update the App settings, then update
  `PURPLEPANTHER_GITHUB_*` and restart server/worker. Verify webhook deliveries.
- **Encryption key rotation**: set the new key in
  `PURPLEPANTHER_ENCRYPTION_KEY`/`PURPLEPANTHER_ENCRYPTION_KEY_FILE`, set the
  previous key in `PURPLEPANTHER_OLD_ENCRYPTION_KEY`, and run
  `purplepanther rotate-keys` (from the server container or binary with the same
  database URL). It re-encrypts stored model provider keys in place; remove the
  old-key env variable afterwards.

## Selectable deployment options

- **Release images**: run the `release-images` GitHub workflow and choose
  registry namespace, version, push on/off, cosign signing on/off, and SBOM
  generation. Local runs export compressed image tarballs as workflow artifacts.
- **Secret/provider configuration**: operator environment variables remain the
  default (direct env or `PURPLEPANTHER_ENCRYPTION_KEY_FILE` / Docker secrets);
  external secret-manager injection can populate the same variables without
  code changes.
- **Verification runner**: choose the local Compose `runner` profile (default) or
  point the worker at an external runner with `PURPLEPANTHER_RUNNER_URL` and
  `PURPLEPANTHER_RUNNER_TOKEN`; set `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`
  for production.
- **Scanner runner**: Compose runs `scanner-runner` (`RUNNER_ROLE=scan`) with
  `PURPLEPANTHER_SCANNER_RUNNER_URL=http://scanner-runner:8090`; production can
  point the worker at a dedicated scanner host with
  `PURPLEPANTHER_SCANNER_RUNNER_URL` / `PURPLEPANTHER_SCANNER_RUNNER_TOKEN`.
  Worker defaults to `PURPLEPANTHER_SECRETS_MODE=runner` and
  `PURPLEPANTHER_SYFT_MODE=runner` in Compose; local development falls back to
  `local` when no runner URL is configured.
- **Production Compose override**: use `compose.prod.yaml` together with
  `compose.yaml`. It requires explicit digest-pinned verification/scanner images
  and runner tokens, enforces `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`, adds
  resource limits and rotating logs, mounts `./secrets` into the runners for
  TLS/token files, and keeps separate verification/scanner tokens.
  ```sh
  PURPLEPANTHER_RUNNER_TOKEN=... \
  PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS=registry/purplepanther-scanner-betterleaks@sha256:... \
  PURPLEPANTHER_RUNNER_IMAGE_SYFT=registry/purplepanther-scanner-syft@sha256:... \
  PURPLEPANTHER_RUNNER_IMAGE_OSV=registry/purplepanther-scanner-osv@sha256:... \
  PURPLEPANTHER_RUNNER_IMAGE_PYTHON=registry/python@sha256:... \
  PURPLEPANTHER_RUNNER_IMAGE_NODE=registry/node@sha256:... \
  PURPLEPANTHER_RUNNER_IMAGE_GO=registry/go@sha256:... \
  PURPLEPANTHER_RUNNER_IMAGE_RUST=registry/rust@sha256:... \
  docker compose -f compose.yaml -f compose.prod.yaml up -d --build
  ```
- **Secret files**: `PURPLEPANTHER_RUNNER_TOKEN_FILE` and
  `PURPLEPANTHER_SCANNER_RUNNER_TOKEN_FILE` load trimmed bearer tokens from
  mounted files when inline token envs are empty.

## Verification and scanner runners

- Run each runner role on a dedicated host or with a restricted/rootless Docker
  daemon; it mounts the Docker socket and must not share a host with the public
  control plane proxy. The production worker image contains no Docker CLI and
  no scanner binaries and must never receive the Docker socket. Scanner and
  verification runners should not share a Docker daemon in production.
- Set `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true` in production and configure
  all `PURPLEPANTHER_RUNNER_IMAGE_*` and scanner image envs as
  `image@sha256:<digest>` references. Pre-pull images on each runner host;
  `GET /readyz` fails until the daemon is reachable and required images are
  present/digest-valid. `GET /metrics` exposes runner counters/durations/pool
  occupancy/orphan-removal totals.
- Verification containers run read-only, non-root, cap-drop ALL,
  no-new-privileges, and network-disabled unless a project explicitly opts in.
- Scanner containers always run `--network none`, read-only rootfs, non-root,
  cap-drop ALL, no-new-privileges, with the workspace delivered through a
  read-only Docker volume (no host bind paths), tmpfs `/tmp`, PID/memory/CPU
  limits, per-scanner timeout, and output byte caps. A copy helper populates
  the volumes before start and all containers/volumes are removed on exit.
- Runner orphan reaping runs at startup and every
  `PURPLEPANTHER_RUNNER_REAP_INTERVAL` (default 10m), removing stale labeled
  containers/volumes while skipping active in-process resources. Graceful
  shutdown drains handlers for `PURPLEPANTHER_RUNNER_SHUTDOWN_TIMEOUT` (default
  5m) then force-removes tracked active containers/volumes.
- Retryable runner infrastructure failures (image pull/volume/copy/create/start)
  return HTTP 503 and fail the worker job so the durable queue retries with
  backoff. Scanner tool timeouts/errors remain normalized outcomes; secrets
  incomplete outcomes and Syft timeout/error/incomplete outcomes mark coverage
  incomplete. `scan_runs.coverage.scanners` records mode/outcome/version/
  duration/limitations and is exposed by `GET /api/v1/scan-runs`.
- **OSV-Scanner rollout**: set `PURPLEPANTHER_OSV_SCANNER_MODE=runner` (production
  Compose defaults this on in `compose.prod.yaml`; set `disabled` to opt out)
  and provide the digest-pinned `PURPLEPANTHER_RUNNER_IMAGE_OSV`. The worker
  mounts the shared `osvdb` volume at `/var/lib/purplepanther/osv-db`;
  `scanner-runner` mounts that volume read-only at `/osv-db` inside hardened
  OSV-Scanner containers. Network-free scanning requires the local OSV database:
  populate it via the scheduled `osv.sync` job or seed it for air-gapped
  deployments.
  - Set `PURPLEPANTHER_OSV_DB_ECOSYSTEMS` (for example
    `PyPI,Go,crates.io,Maven,NuGet,RubyGems,Packagist,npm`) to download
    per-ecosystem `all.zip` archives from `PURPLEPANTHER_OSV_DB_URL` into
    `osv-scalibr/<Ecosystem>/all.zip`. When empty, the sync derives ecosystems
    from existing inventory packages on the next `osv.sync` run (startup/every
    6h). Note the npm archive is large (~220 MB); sync is conditional via
    ETag/Last-Modified and atomic.
  - Archive downloads are validated as zip archives with safe entry paths
    before atomic replacement; corrupted downloads never overwrite an existing
    database. Missing ecosystems discovered by scans enqueue a deduplicated
    `osv.sync` bootstrap job automatically.
  - Verify `GET /readyz` on `scanner-runner` succeeds (it also checks the
    configured OSV DB volume exists when set) and check
    `GET /api/v1/advisory-sync` (maintainer/admin) for `osv_db` download and
    error stats. A missing database produces an explicit incomplete-coverage
    limitation (`scanners.osv`) rather than a clean result.
  - `GET /api/v1/scan-runs` exposes `coverage.scanners.osv` alongside
    `secrets`, `secrets_history` (when history depth is enabled), and `syft`
    metadata, plus `coverage.attribution` (`new`/`existing`/`resolved`, scope
    `full` or `pull_request`) and `coverage.verification` for PR verification
    checks. The console **Scans & jobs** view shows advisory sync runs and
    `osv_db` download/error stats from `GET /api/v1/advisory-sync`.
- **Scheduled scans**: set `PURPLEPANTHER_SCHEDULED_SCAN_INTERVAL` (for example
  `6h`; disabled by default when unset or `0`) to enqueue standard scans for
  active repositories, least-recently-scanned first. Limit per cycle with
  `PURPLEPANTHER_SCHEDULED_SCAN_LIMIT` (default 100, max 1000). Jobs deduplicate
  while queued/running.
- **Bounded Git history secret scanning**: set
  `PURPLEPANTHER_HISTORY_SCAN_DEPTH` (default `0`/off, max `5000`) to have
  repository scans create a bounded shallow clone and run Betterleaks git mode
  through the scanner runner. Per-request override is
  `POST /api/v1/repositories/{id}/scan` with `{"history_depth":N}`, or the
  **History depth** field in the repository detail console view (leave empty or
  `0` to use the server default shown in Settings). Findings include commit
  evidence and coverage is recorded under `coverage.scanners.secrets_history`
  (depth, outcome, duration, limitations). Historical findings are not
  auto-remediated by current-tree reconciliation. The worker image includes
  `git` for shallow clones; scanner containers remain network-disabled with a
  read-only workspace.
- **Standalone PR verification**: configure verification projects per
  repository (`PUT /api/v1/repositories/{id}/verification`). PR scans run
  baseline/candidate verification on the verification runner, publish the
  `PurplePanther Verification` check (configurable with
  `PURPLEPANTHER_GITHUB_VERIFICATION_CHECK_NAME`), include status in the PR
  comment, and persist runs listed at
  `GET /api/v1/repositories/{id}/verification/runs` (filter with
  `scan_run_id`) and in the repository detail console view. Baseline failures
  are reported as `neutral`; candidate test failures and runner errors publish
  `failure`.
- **Fork pull requests**: PR scans resolve fork head metadata from webhook
  payloads/PR API, try the fork repository tarball, then the base repository
  head SHA and `refs/pull/<number>/head`. Unreachable fork commits surface a
  clear scan error. Fix now remediation for forks builds a patch from the
  verified fork-head fixes and opens a fix PR against the current base branch
  commit (it does not push to the fork branch); if the patch conflicts with the
  base branch, remediation fails and Copy fix remains available.
- **AI SAST live evaluation**: run `scripts/eval-ai-sast-live.sh` with
  `PURPLEPANTHER_AI_BASE_URL`, `PURPLEPANTHER_AI_MODEL`, and provider
  credentials configured. The script enforces `--require-live`,
  `--require-prompt-injection`, recall/precision thresholds, zero invalid
  anchors, and zero duplicates, and writes a report under
  `eval/ai-sast/results/` (not committed). Mock regression runs via
  `make eval-mock`.
- **Load smoke test**: run `python3 scripts/load-test.py --url
  http://localhost:8080 --duration 30 --concurrency 16` against a staging
  stack; it exercises `/readyz` and `/api/v1/version` and exits non-zero on
  errors.
- **TLS/mTLS**: the runner supports TLS 1.2+ with optional client certificate
  verification. Configure server files via
  `PURPLEPANTHER_RUNNER_TLS_CERT_FILE`, `PURPLEPANTHER_RUNNER_TLS_KEY_FILE`,
  and `PURPLEPANTHER_RUNNER_TLS_CLIENT_CA_FILE`; configure worker/client trust
  and client certificates via `PURPLEPANTHER_RUNNER_CLIENT_CA_FILE`,
  `PURPLEPANTHER_RUNNER_CLIENT_CERT_FILE`, and
  `PURPLEPANTHER_RUNNER_CLIENT_KEY_FILE`. Prefer TLS/mTLS or a trusted private
  network for cross-host runner traffic.
- **Alerts**: page on `/readyz` failure, Docker daemon unreachable, repeated
  dead-lettered scan jobs, rising scan timeout/error rate, increasing
  incomplete coverage, and orphan-removal spikes. Full-stack integration also
  proves worker retry across a scanner-runner outage.

## Incident response

1. Contain: revoke impacted API tokens, disable affected GitHub integration or
   rotate the webhook secret, rotate model keys, and pause the worker if needed.
2. Preserve: export audit events (`/api/v1/audit-events/export`), retain
   database backups and runner logs; do not delete active findings.
3. Recover: restore from the last verified backup if data integrity is in doubt,
   then redeploy signed images and verify `/healthz`, `/readyz`, and a demo scan.
4. Notify: post an incident notice to `#purplepanther-incidents` using the
   configured Slack webhook (`PURPLEPANTHER_NOTIFY_SLACK_WEBHOOK_URL`), and
   document affected repositories, time window, and actions in the incident
   record. Update the incident channel and status page per the disclosure
   process.
5. Escalation contacts (replace placeholders before production):
   - Security incident commander: `<security-oncall@example.invalid>`
   - Platform/operations owner: `<ops-oncall@example.invalid>`
   - Slack incident channel: `#purplepanther-incidents`
   - Legal/disclosure contact: `<security-disclosure@example.invalid>`

Slack notifications use the generic incoming-webhook `{"text": "..."}` payload
already supported by `PURPLEPANTHER_NOTIFY_SLACK_WEBHOOK_URL`. Configure the
webhook for the incident channel (and any scan-event channels) before go-live.

## Release checklist

- `go test ./...`, `go vet ./...`, `npm ci && npm run build`, Compose config
  validation (including `compose.prod.yaml`), and both integration scripts
  (`scripts/scanner-runner-integration.sh` and
  `scripts/compose-stack-integration.sh`).
- `./scripts/check-third-party-notices.sh` verifies Dockerfile base/scanner
  pins match `THIRD_PARTY_NOTICES.md`, workflow actions are pinned by commit
  SHA, and `compose.prod.yaml` enforces digest requirements.
- Build images from the signed/tagged commit through the release workflow:
  SBOM generation is required when pushing, every image digest (including
  scanner-osv) is validated and uploaded, the release manifest
  (`image-digests.txt` + sha256sum) is published, and cosign signing/verification
  can cover both image digests and the manifest.
- Confirm no development auth or example passwords are enabled, TLS terminates
  at the proxy (and preferably mTLS/private networking on runner links), only
  the proxy port is published, runners use dedicated/rootless Docker daemons,
  and `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`.
- Select and ship the application license/NOTICE and full upstream license
  texts before distributing binaries.
