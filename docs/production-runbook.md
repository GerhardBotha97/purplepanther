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

## Verification and scanner runners

- Run each runner role on a dedicated host or with a restricted/rootless Docker
  daemon; it mounts the Docker socket and must not share a host with the public
  control plane proxy. The production worker image contains no Docker CLI and
  no scanner binaries and must never receive the Docker socket.
- Set `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true` in production and configure
  `PURPLEPANTHER_RUNNER_IMAGE_*` and `PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS` /
  `PURPLEPANTHER_RUNNER_IMAGE_SYFT` as `image@sha256:<digest>` references.
  Scanner image digests are built and signed by the release workflow matrix.
- Verification containers run read-only, non-root, cap-drop ALL,
  no-new-privileges, and network-disabled unless a project explicitly opts in.
- Scanner containers always run `--network none`, read-only rootfs, non-root,
  cap-drop ALL, no-new-privileges, with the workspace delivered through a
  read-only Docker volume (no host bind paths), tmpfs `/tmp`, PID/memory/CPU
  limits, per-scanner timeout, and output byte caps. A copy helper populates
  the volumes before start and all containers/volumes are removed on exit.
- Worker runner outages fail scans for durable job-queue retry; Syft
  timeout/error results mark supply-chain coverage incomplete.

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

- `go test ./...`, `go vet ./...`, `npm ci && npm run build` (and e2e checks).
- Build images from the signed/tagged commit, generate image SBOMs, publish
  checksums, and sign images with cosign or equivalent.
- Confirm no development auth or example passwords are enabled, TLS terminates
  at the proxy, and only the proxy port is published.
- Select and ship the application license/NOTICE before distributing binaries.
