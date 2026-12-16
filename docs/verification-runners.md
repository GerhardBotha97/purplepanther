# Verification runners

PurplePanther's Fix now flow can require baseline and candidate test commands to
pass before it opens a fix pull request. Verification runs on PurplePanther's
self-hosted `runner` service, not on GitHub Actions or GitLab CI.

The same `runner` binary also serves isolated scanner endpoints
(`PURPLEPANTHER_RUNNER_ROLE=scan`); production Compose runs a separate
`runner` (`verify`) and `scanner-runner` (`scan`) with independent Docker
daemons and concurrency pools. Runner lifecycle controls (`/readyz`,
`/metrics`, orphan reaping, graceful drain, optional TLS/mTLS, retryable
infrastructure errors) apply to both roles. See
[scanner-isolation.md](./scanner-isolation.md),
[architecture-diagrams.md](./architecture-diagrams.md), and
[production-runbook.md](./production-runbook.md).

## Architecture

```text
worker (no Docker socket)
  -> applies candidate fixes to a workspace
  -> POSTs baseline + candidate archives to runner:8090 (/v1/verify)
runner (owns Docker socket, RUNNER_ROLE=verify or all)
  -> launches an ephemeral container per project/phase
  -> runs operator-configured commands
  -> removes the container and returns structured results
  -> worker records the verification run and only opens a fix PR if passed

worker -> POSTs workspace archive + spec to scanner-runner:8090 (/v1/scan)
scanner-runner (RUNNER_ROLE=scan, owns Docker socket)
  -> launches an ephemeral hardened scanner container (no network, read-only workspace)
  -> returns normalized findings/packages/outcome/version
```

Configuration is stored per repository through:

- Console: **Repository → Verification runner**
- API: `GET/PUT /api/v1/repositories/{id}/verification`

```json
{
  "enabled": true,
  "projects": [
    {
      "path": ".",
      "runner": "python",
      "commands": [
        "python -m unittest discover -s tests -q"
      ],
      "network": false
    }
  ]
}
```

Supported runner keys are `python`, `node`, `go`, and `rust`; images are
configured with `PURPLEPANTHER_RUNNER_IMAGE_PYTHON`,
`PURPLEPANTHER_RUNNER_IMAGE_NODE`, `PURPLEPANTHER_RUNNER_IMAGE_GO`, and
`PURPLEPANTHER_RUNNER_IMAGE_RUST`. Pin production images by digest.

## Result states

- `passed` — baseline and candidate commands passed; fix PR can be opened.
- `baseline_failed` — original revision tests failed; fix PR is not opened.
- `failed` — candidate commands failed after applying fixes; fix PR is not opened.
- `error` — runner or infrastructure error; fix PR is not opened.
- `not_configured` — repository has no enabled verification projects; fix PR is
  opened with an explicit unverified note.

## Container hardening

Each temporary container is launched with:

- a per-run random name and `purplepanther.verify=1` label
- no host bind mounts
- read-only root filesystem with tmpfs `/workspace` and `/tmp`
- non-root UID/GID `65534:65534`
- `--cap-drop ALL`, `no-new-privileges`, PID/memory/CPU limits
- network `none` unless an operator explicitly enables `network` for a project
- workspace archive bounds (files and bytes) and per-command timeouts
- bounded log capture and mandatory `docker rm -f` cleanup

## Current limitations

- The runner service mounts the Docker socket directly. Run it on a dedicated
  host or use a restricted socket proxy/rootless daemon in production; never
  mount the Docker socket into the worker or execution container.
- Standalone verification checks run on pull request scans when a repository
  has enabled verification projects and always publish a
  `PurplePanther Verification` check with persisted results. Remediation still
  requires verification to pass before opening a fix pull request.
- Verification outcomes can be listed with
  `GET /api/v1/repositories/{id}/verification/runs` (optional `scan_run_id`
  filter) and are shown in repository detail as recent verification runs.
  Projects that need dependency installation require either pre-populated
  caches or the explicit per-project `network` opt-in.
- Default image tags are convenient for local development; production should
  pin images by digest and provide dependency caches or controlled network
  access where tests require package installation.
