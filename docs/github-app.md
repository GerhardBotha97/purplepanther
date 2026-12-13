# GitHub App setup

PurplePanther uses an operator-owned GitHub App. The App is installed on the
repositories the deployment is allowed to scan; the installation token is
repository-scoped and short-lived.

## Permissions

Repository permissions:

- **Contents:** read
- **Metadata:** read
- **Pull requests:** write (review comments and PR context)
- **Checks:** write

Subscribe to events:

- **Pull request**
- **Installation**
- **Installation repositories**

## Webhook

- Webhook URL: `https://<purplepanther-host>/api/v1/webhooks/github`
- Content type: `application/json`
- Secret: a generated random value, set as
  `PURPLEPANTHER_GITHUB_WEBHOOK_SECRET`

PurplePanther validates `X-Hub-Signature-256` over the raw body, records the
delivery, and deduplicates `X-GitHub-Delivery`. It acknowledges only after the
delivery and logical job are durable.

## Configuration

```sh
PURPLEPANTHER_GITHUB_APP_ID=123456
PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE=/run/secrets/github-app.pem
PURPLEPANTHER_GITHUB_WEBHOOK_SECRET=...
PURPLEPANTHER_GITHUB_API_URL=https://api.github.com
PURPLEPANTHER_PUBLIC_URL=https://purplepanther.example.com
PURPLEPANTHER_GITHUB_CHECK_NAME=PurplePanther Security
PURPLEPANTHER_GITHUB_AI_CHECK_NAME=PurplePanther AI SAST
```

For local development, put the PEM at `./secrets/github-app.pem` and set
`PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE=/run/secrets/github-app.pem`; Compose
mounts `./secrets` read-only at `/run/secrets`.

## Current PR flow

1. A signed `pull_request` webhook starts a `scan.pull_request` job for
   `opened`, `reopened`, `synchronize`, and `ready_for_review`.
2. The worker gets an installation token, downloads the PR diff, and extracts the
   head revision tarball into a per-job workspace.
3. Betterleaks scans the diff in detection-only mode.
4. When configured, AI SAST analyzes the diff plus the head checkout.
5. Findings are normalized and persisted with revision-scoped occurrences.
6. A `PurplePanther Security` check is published in advisory mode. A separate
   `PurplePanther AI SAST` check is published when a model is configured.
7. The worker cleans the workspace. The check is idempotent by external ID, so
   retries update the same check instead of creating duplicates.

## Limitations in the current milestone

- Baseline comparison and resolved-finding attribution are not implemented yet.
- Fork PRs use the base repository's pull request diff and head SHA. A fork
  commit that is not reachable through the base repository's pull-request refs
  will fail the fetch and surface as a failed scan run.
- The worker runs Betterleaks as a local process in the worker image; the
  ephemeral scanner container runtime is the next isolation step.
- AI SAST is advisory and has no live-model evaluation committed yet.
