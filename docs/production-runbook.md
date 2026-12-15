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
- **Encryption key rotation**: export the old key, decrypt/re-encrypt stored
  provider keys with the new key before switching `PURPLEPANTHER_ENCRYPTION_KEY`.

## Verification runner

- Run the runner on a dedicated host or with a restricted/rootless Docker
  daemon; it mounts the Docker socket and must not share a host with the public
  control plane proxy.
- Set `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true` in production and configure
  `PURPLEPANTHER_RUNNER_IMAGE_*` as `image@sha256:<digest>` references.
- Verification containers run read-only, non-root, cap-drop ALL,
  no-new-privileges, and network-disabled unless a project explicitly opts in.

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
