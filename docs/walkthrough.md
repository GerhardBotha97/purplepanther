# Local walkthrough

This walks through the deterministic and AI-assisted paths without a GitHub App
or model credentials. For installation, secrets, and production deployment, see
the [setup guide](./setup.md).

## Start

```sh
make up
```

`make up` builds the scanner images then starts Compose. Open
<http://localhost:8080>. The stack runs Caddy, the API and console, PostgreSQL,
the worker, the verification runner, and the scanner runner. Only the proxy
publishes a port; scanner containers run no-network with read-only workspaces.

## Seed the demo

On a fresh stack, click **Run demo scan** in the console. Alternatively, with
`PURPLEPANTHER_DEV_MODE=true` and a bootstrap or scoped maintainer/admin API
token:

```sh
curl -fsS -X POST http://localhost:8080/api/v1/dev/demo-scan \
  -H "Authorization: Bearer $PURPLEPANTHER_BOOTSTRAP_TOKEN"
```

The worker uploads `demo/repo` to `scanner-runner`, which runs Betterleaks and
Syft in ephemeral hardened containers, and stores:

- 1 Betterleaks secret finding (synthetic canary, redacted)
- 1 mock AI SAST SQL injection finding
- 5 SCA advisory matches across npm, PyPI, Go, and Cargo inventory
- 3 license observations: two missing licenses and one denied AGPL package
- 6 dependency rows
- CycloneDX 1.6 and SPDX 2.3 SBOM artifacts

The demo AI finding is explicitly marked as a mock. Configure
`PURPLEPANTHER_AI_*` for a real model evaluation.

## Tour

- **Overview** — repository, finding, and queue counts.
- **Repositories** — the demo repository created by the walkthrough.
- **Findings** — all findings across engines.
- **AI SAST** — the marked mock finding, confidence, and anchor location.
- **SCA** — advisory matches with fixed-version evidence.
- **Secrets** — the Betterleaks canary finding. The raw value is never stored.
- **Supply Chain** — dependency inventory, SBOM downloads, and license policy.
- **Operations** — scan runs and durable jobs.
- **Audit log** — immutable triage and access decisions (admin only).
- **API tokens** — create scoped viewer/maintainer/admin tokens and revoke them
  (admin only).
- **Settings** — authentication, enforcement, and the organization-managed AI
  model provider (admin only for edits).

Select a finding title to open the evidence drawer. A maintainer can set a status,
record a reason, and set an expiry for risk acceptance or suppression. A viewer
sees the evidence but no triage controls. Maintainers can also select multiple
findings and apply a bulk status change.

The drawer also has an **Adjust severity** control for critical, high, medium,
low, informational, and unknown. Adjustments require a reason, keep the
detector's original severity, survive later scans, and are recorded in the audit
log. Use **Use detected severity** to remove an override.

Open a repository card to edit its enforcement, severity threshold, and denied
license policy (admin only) and to see its findings and scan history. Admins can
use **Sync GitHub** on the Repositories page to synchronize App installations and
repositories. Maintainers can use **Scan** or **Scan repository** to queue a full
repository scan of the default branch. Default-branch pushes also queue full
repository scans when the GitHub webhook is configured.

Administrators can configure a model endpoint in **Settings → AI model
provider**. Choose a preset (OpenAI, Anthropic, OpenRouter, Ollama, OpenCode
Zen, Google Gemini, and more), load the provider's model catalog, and select a
model. The API key is encrypted at rest and is never returned to the browser.
Environment variables remain a fallback when organization-managed AI is
disabled.

Open **Review guidance** to save organization and repository instructions. Use
it to tell the model what matters, what to ignore, and which paths are excluded.
Organization defaults are layered with repository overrides. See
[review-guidance.md](./review-guidance.md).

Open **Account** to change your password, review the current session, sign out
other active sessions, or expand session history. Admins can add and remove users
under **Administration → Users**. List tables throughout the console include
search and status/category filters.

Download an SBOM from **Supply Chain → Download JSON** to inspect the generated
CycloneDX or SPDX document.

## Authorization

Compose creates the bootstrap administrator from `.env`:

| Username | Password | Role |
| --- | --- | --- |
| `PURPLEPANTHER_BOOTSTRAP_ADMIN_USERNAME` (default `admin`) | `PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD` | Admin |

`.env.example` uses local demo values (`admin` / `purplepanther`); change them
before exposing the deployment. Fresh installs create only this administrator.
An administrator can use **Administration → Users** to add viewers,
maintainers, and other admins, reset passwords, and remove users. API tokens
remain available for machine access in **Administration → API tokens**. See
[authorization.md](./authorization.md).

## Enforcement

The demo runs in advisory mode. To exercise the enforcing check path:

```sh
PURPLEPANTHER_ENFORCE=true docker compose up -d worker
```

The worker will conclude the `PurplePanther Security` check with `failure` when
deterministic findings or incomplete coverage are present. AI SAST remains a
separate advisory status.

## Real GitHub App

Follow [github-app.md](./github-app.md). A pull request event will fetch the PR
diff and head tarball, run Betterleaks and optional AI SAST, persist findings,
and publish the two checks. The current baseline logic is full-scan-only; PR
scans report the current revision and do not yet compute new versus resolved
findings.

## Tests

```sh
go test ./...
go vet ./...
cd web && npm run build
go run ./cmd/purplepanther eval-ai-sast \
  --provider mock \
  --mock-response-file eval/ai-sast/mock-response.json \
  --corpus eval/ai-sast/corpus.json
```
