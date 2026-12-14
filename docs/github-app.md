# GitHub App setup

PurplePanther uses an operator-owned GitHub App. The App is installed on the
repositories the deployment is allowed to scan; the installation token is
repository-scoped and short-lived.

## Permissions

Repository permissions:

- **Contents:** read
- **Metadata:** read
- **Pull requests:** read
- **Checks:** write

Subscribe to events:

- **Pull request**
- **Push**

Installation lifecycle events are delivered automatically to GitHub Apps; they
are not selectable in the App manifest.

## Headless-friendly manifest setup

GitHub requires an account owner to approve App creation and installation in a
browser. Everything else can be automated with the manifest helper:

```sh
node scripts/setup-github-app.mjs
```

Open the printed `http://localhost:8765` URL, continue to GitHub, and approve
the App. The helper exchanges the manifest code for the App ID, private key, and
webhook secret, then writes:

- `secrets/github-app.pem`
- `PURPLEPANTHER_GITHUB_APP_ID` in `.env`
- `PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE=/run/secrets/github-app.pem`
- `PURPLEPANTHER_GITHUB_WEBHOOK_SECRET` in `.env`

For an organization-owned App:

```sh
node scripts/setup-github-app.mjs --owner my-org --public-url https://purplepanther.example.com
```

After creating the App, install it from the link shown by the helper, restart
the stack, and run **Sync GitHub** on the Repositories page. Use a public tunnel
or production URL for automatic webhooks; localhost cannot receive GitHub
webhooks.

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
