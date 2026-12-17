# PurplePanther

PurplePanther is an open-source, self-hosted code review and application security
platform. It combines AI-based static application security testing (SAST), AI
code review, software composition analysis (SCA), secrets detection, SBOM
generation, and license policy in one review and findings workflow.

**New installation? Start with the [comprehensive setup guide](./docs/setup.md).**
It covers local Compose, production Compose, secrets, runners, GitHub App and AI
configuration, backups, upgrades, and troubleshooting.

> **Project status: public beta — not production-ready.**
> PurplePanther is ready for local evaluation, demos, and self-hosted pilots.
> Review [Status](#status) and [docs/status.md](./docs/status.md) for known
> limitations and remaining production release gates.

## v1 architecture

- **Deterministic analysis:** Betterleaks for secrets, multi-ecosystem
  inventory parsers with synced OSV advisories, optional offline OSV-Scanner
  execution, internally generated CycloneDX/SPDX SBOMs, and PurplePanther
  license policy. These features work without LLM credentials.
- **AI SAST:** an operator-authorized model analyzes the pull request diff and
  repository context through read-only tools. Findings are evidence-backed,
  confidence-scored, verified, and advisory by default. OpenAI-compatible
  providers (OpenAI, OpenRouter, Ollama, OpenCode Zen, Google, and others) and
  native Anthropic Messages are supported. The endpoint, provider, and
  encrypted API key are managed in **Settings**.
- **Enforcement:** deterministic security checks can become required checks.
  AI SAST blocking is opt-in only after an organization accepts the evaluation
  results.
- **Remediation and verification:** each pull request scan posts one
  consolidated findings comment. Low/informational-only scans stay comment-only;
  medium-or-higher scans attach a signed **Fix now** link and a **Copy fix**
  prompt for a coding agent. Fix now — and only Fix now — runs baseline and
  candidate verification in isolated containers and opens a fix pull request
  for deterministic dependency/secret findings, plus validated model-generated
  code fixes for AI SAST findings when a model is configured. Standalone PR
  verification checks and remediation outcomes are recorded in the console.
- **Security console and operations:** self-hosted local accounts with browser
  sessions, scoped API tokens and RBAC, audit log with CSV export, searchable
  findings/remediation/operations views, functionality and vulnerability graph,
  notifications, retention jobs, and a React console served by the API.

The authoritative product plan is [plan.md](./plan.md). The end-to-end
installation guide is [docs/setup.md](./docs/setup.md); production operations are
in [docs/production-runbook.md](./docs/production-runbook.md). Architecture and
trust boundaries are in [docs/architecture.md](./docs/architecture.md),
architecture diagrams and process flows are in
[docs/architecture-diagrams.md](./docs/architecture-diagrams.md), the AI SAST
harness is documented in [docs/ai-sast.md](./docs/ai-sast.md), GitHub App
setup is in [docs/github-app.md](./docs/github-app.md), scanner container
isolation is in [docs/scanner-isolation.md](./docs/scanner-isolation.md),
verification runners are in [docs/verification-runners.md](./docs/verification-runners.md),
authentication and RBAC are in [docs/authorization.md](./docs/authorization.md), notifications are in
[docs/notifications.md](./docs/notifications.md), review guidance is in
[docs/review-guidance.md](./docs/review-guidance.md), accessibility and browser
support are in [docs/accessibility.md](./docs/accessibility.md), the
functionality and vulnerability graph is in
[docs/functionality-graph.md](./docs/functionality-graph.md), the
ecosystem architecture is in [docs/ecosystems.md](./docs/ecosystems.md), the
local walkthrough is in [docs/walkthrough.md](./docs/walkthrough.md), and the
current build status is in [docs/status.md](./docs/status.md).

## Repository layout

```text
cmd/purplepanther/          server, worker, migrations, and CLI
internal/api/        HTTP API and console hosting
internal/aisast/     AI SAST provider, context, validation, and evaluation
internal/scanner/    deterministic scanner contracts and adapters
internal/store/      PostgreSQL access and migration runner
internal/worker/     PostgreSQL-backed job worker
migrations/          embedded SQL migrations
web/                 React and TypeScript console
deploy/compose/      Docker Compose deployment assets
eval/ai-sast/        versioned AI SAST evaluation corpus
```

## API

The versioned HTTP API is documented in
[`internal/api/openapi.yaml`](./internal/api/openapi.yaml). Mutating
requests accept an `Idempotency-Key` header. List endpoints support `limit` and
`offset`; authenticated requests are rate-limited per principal.
`scripts/check-openapi-routes.py` verifies that every HTTP route is covered by
the OpenAPI document.

## Local development

Requirements: Go 1.27, Node 24, Docker with Compose v2, and PostgreSQL 17
(or the Compose stack).

```sh
cp .env.example .env
# Configure the required secrets in .env; see docs/setup.md for the full list.
# At minimum set:
#   PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD (min 10 characters)
#   PURPLEPANTHER_RUNNER_TOKEN=$(openssl rand -hex 32)
#   PURPLEPANTHER_ENCRYPTION_KEY=$(openssl rand -base64 32)
#   PURPLEPANTHER_SECRET_HMAC_KEY=$(openssl rand -base64 32)
# Optional auto-scan via API (token must start with pp_):
#   PURPLEPANTHER_BOOTSTRAP_TOKEN=pp_$(openssl rand -hex 32)
make scanner-images
docker pull python:3-alpine
docker pull node:24-bookworm-slim
docker pull golang:1.27-alpine
docker pull rust:1-alpine
docker compose up -d --build
```

`make scanner-images` builds the local `scanner-betterleaks`, `scanner-syft`,
and `scanner-osv` images before Compose starts. The four `docker pull` commands
pre-pull the default verification toolchain images so `runner /readyz` passes.
Compose runs separate verification (`runner`) and scanner (`scanner-runner`)
services and the worker defaults to runner modes. Use `make up` instead if you
prefer foreground logs. For backend-only local development, build the
`worker-dev` image or use the local binaries with
`PURPLEPANTHER_SECRETS_MODE=local` and `PURPLEPANTHER_SYFT_MODE=local`.

The console is served at <http://localhost:8080>. Only the reverse proxy is
published; PostgreSQL, the worker, and runners stay on the internal network.

For backend-only development:

```sh
go mod download
go test ./...
go run ./cmd/purplepanther migrate
go run ./cmd/purplepanther serve
```

For the console:

```sh
cd web
npm install
npm run dev
```

Run the scanner-runner Compose integration test (real Betterleaks and Syft
containers) and the full-stack worker/runner/outage-retry integration test:

```sh
./scripts/scanner-runner-integration.sh
./scripts/compose-stack-integration.sh
```

For production, use the hardening override which enforces digest-pinned images,
separate runner tokens, resource limits, and rotating logs:

```sh
docker compose -f compose.yaml -f compose.prod.yaml config --quiet
# provide required image/token env vars; see docs/production-runbook.md
```

Run the AI SAST harness without a model:

```sh
go run ./cmd/purplepanther eval-ai-sast \
  --provider mock \
  --mock-response-file eval/ai-sast/mock-response.json \
  --corpus eval/ai-sast/corpus.json
```

## Walkthrough

The repository ships a synthetic demo fixture with a SQL injection, a secret
canary, vulnerable dependencies, an AGPL package, and multiple ecosystems.

```sh
make scanner-images
docker pull python:3-alpine
docker pull node:24-bookworm-slim
docker pull golang:1.27-alpine
docker pull rust:1-alpine
docker compose up -d --build
# On a fresh stack, click Run demo scan in the console, or use a pp_ bootstrap token:
curl -fsS -X POST http://localhost:8080/api/v1/dev/demo-scan \
  -H "Authorization: Bearer $PURPLEPANTHER_BOOTSTRAP_TOKEN"
```

Sign in with the bootstrap administrator configured in `.env`:

| Username | Password | Role |
| --- | --- | --- |
| `PURPLEPANTHER_BOOTSTRAP_ADMIN_USERNAME` (default `admin`) | `PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD` | Admin |

`.env.example` uses `admin` / `purplepanther` as local demo values — change
them before exposing the deployment. Fresh installs create only this
administrator; add maintainer/viewer users from **Administration → Users**.
The demo AI finding is clearly marked as a mock; configure a model for a real
evaluation. See [demo/README.md](./demo/README.md) and
[docs/setup.md](./docs/setup.md).

## Testing and CI

CI runs the Go test suite and `go vet`, OpenAPI route coverage, the console
production build, PostgreSQL-backed store integration tests, Compose and
production-override config validation, third-party notice checks, real
scanner-container integration (`scripts/scanner-runner-integration.sh`), and
full-stack Compose/outage-retry integration
(`scripts/compose-stack-integration.sh`).

Useful local checks:

```sh
go test ./...
go vet ./...
python3 scripts/check-openapi-routes.py
./scripts/check-third-party-notices.sh
make eval-mock
cd web && npm run build
```

## Status

PurplePanther has a working end-to-end self-hosted implementation covering
GitHub App PR intake, deterministic and AI-assisted security checks, finding
triage, advisory synchronization, dependency inventory, SBOM and license
policy, remediation/fix pull requests, verification runners, the functionality
and vulnerability graph, self-service accounts and sessions, scoped API-token
RBAC, notifications, audit export, retention, and a hardened Compose deployment
topology.

It is suitable for local evaluation and self-hosted pilots. It is **not yet a
production-readiness claim**; see [docs/status.md](./docs/status.md) for the
exact implemented scope and known limitations. Remaining public/production
release gates include:

- OIDC/SSO sign-in, group mapping, and per-repository browser-user grants.
- A recorded live-model AI SAST evaluation against a pinned provider/model and
  a model-provider data-handling review.
- Per-finding baseline diffing across arbitrary pull request base trees.
- Production host/rootless-runner validation, load and security testing, and
  restore/key-rotation drills.
- Final full upstream license text and third-party notice review, plus a pushed
  signed release dry run.
- Broader newer-ecosystem license metadata/parser edge-case coverage; the
  offline OSV-Scanner remains disabled until explicitly configured.

PurplePanther is released under the MIT License (see [LICENSE](./LICENSE)).
