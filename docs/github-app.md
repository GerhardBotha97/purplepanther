# GitHub App setup

PurplePanther uses an operator-owned GitHub App. The App is installed on the
repositories the deployment is allowed to scan; the installation token is
repository-scoped and short-lived.

## Permissions

Repository permissions:

- **Contents:** read and write — create remediation branches and commits.
- **Issues:** read and write — publish the consolidated pull request findings
  comment.
- **Metadata:** read
- **Pull requests:** read and write — read PR branch metadata and open fix pull
  requests.
- **Checks:** write

An existing installation created before remediation support must be granted the
new Contents, Issues, and Pull requests write permissions in the GitHub App
settings, then the installation may need to accept the permission request.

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
7. PurplePanther posts or updates one managed pull request comment listing every
   finding on the revision. If there are only low, informational, or unknown
   findings (or no findings), the comment has no remediation actions and no
   remediation offer is recorded.
8. If the revision has at least one medium, high, or critical finding, the
   comment includes a signed one-click **Fix now** link and a **Copy fix** link,
   and the offer is recorded in the console's Remediations view. **Copy fix**
   opens a ready-to-paste remediation prompt an engineer can feed into their
   coding agent; it never creates a branch or pull request.
9. Only clicking **Fix now** (or requesting it from the console) queues a
   `remediate.pull_request` job. The worker applies deterministic fixes to a
   fresh checkout (fixed dependency versions in npm lockfiles and exact pins,
   pinned `requirements.txt`, `go.mod`/`go.sum`, and `Cargo.lock`; removal of
   detected secret lines) and, when a model is configured, asks the model for a
   minimal line-edit patch for each AI SAST finding. Model patches must target
   the finding's file, stay within bounded line ranges, avoid secret-like
   content, and select a real change. The worker then creates a
   `purplepanther/fix-*` branch and fix pull request targeting the PR head
   branch, updates the original comment, and records every automated or manual
   outcome in the console.
10. The worker cleans the workspace. The check is idempotent by external ID, so
    retries update the same check instead of creating duplicates.

## Limitations in the current milestone

- Fork PRs fetch the head revision from the fork repository when the payload or
  pull request metadata identifies a fork, falling back to the base repository's
  head SHA and `refs/pull/<number>/head`. Unreachable fork commits fail with a
  clear fetch error instead of a generic tarball failure.
- Automated remediation for same-repository pull requests opens a fix pull
  request against the PR head branch. For fork pull requests, PurplePanther
  builds a patch from the verified remediation diff and opens a fix pull
  request against the base branch from the current base commit; direct pushes
  to fork branches are not attempted. If the patch does not apply cleanly to
  the base branch, remediation fails with the patch error and the Copy fix
  prompt remains available.
- Standalone PR verification checks run automatically on PR scans when a
  repository has enabled verification projects; verification also still gates
  Fix now remediation candidates.
- Bounded Git history secret scanning is opt-in via
  `PURPLEPANTHER_HISTORY_SCAN_DEPTH` or the repository scan API's
  `history_depth` value.
- Automated remediation covers fixed-version dependency updates for npm,
  requirements.txt, Go Modules, Cargo, Maven (`pom.xml`/`gradle.lockfile`),
  NuGet, Bundler, Composer, Swift, Pub, and Hex lockfiles, removal of detected
  secret lines, and model-generated line edits for AI SAST findings when a
  model is configured.
- AI SAST is advisory and has no live-model evaluation recorded yet; the
  expanded evaluation corpus, prompt-injection regression, gating flags, and
  live script are implemented.
