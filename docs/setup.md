# PurplePanther setup guide

This guide covers a complete PurplePanther installation: local evaluation,
production-style Compose, manual/container-platform deployment, secrets,
runners, GitHub App setup, AI model configuration, backups, upgrades, and
troubleshooting.

For release-specific operations, incident response, and hardening checklists,
see [production-runbook.md](./production-runbook.md). For the current feature
inventory and known limitations, see [status.md](./status.md).

> **Release scope: public beta — not production-ready.** Follow the local
> evaluation path for demos/pilots and complete the production hardening and
> release gates before using PurplePanther on sensitive production code.

## Contents

1. [Choose a deployment path](#1-choose-a-deployment-path)
2. [Prerequisites](#2-prerequisites)
3. [Local Compose quick start](#3-local-compose-quick-start)
4. [First login and demo scan](#4-first-login-and-demo-scan)
5. [Configuration reference](#5-configuration-reference)
6. [GitHub App setup](#6-github-app-setup)
7. [AI model configuration](#7-ai-model-configuration)
8. [Runners, scanners, and OSV](#8-runners-scanners-and-osv)
9. [Notifications](#9-notifications)
10. [Production Compose deployment](#10-production-compose-deployment)
11. [Manual or container-platform deployment](#11-manual-or-container-platform-deployment)
12. [Upgrades, backups, and key rotation](#12-upgrades-backups-and-key-rotation)
13. [Troubleshooting](#13-troubleshooting)
14. [Post-install verification checklist](#14-post-install-verification-checklist)

## 1. Choose a deployment path

| Path | Use when | Start with |
| --- | --- | --- |
| **Local Compose** | Evaluating PurplePanther, developing, or running the demo | [Section 3](#3-local-compose-quick-start) |
| **Production-style Compose** | Self-hosting on a single hardened host with pinned images and separate runner containers | [Section 10](#10-production-compose-deployment) |
| **Manual / platform deployment** | Kubernetes, Nomad, systemd, or separate runner hosts | [Section 11](#11-manual-or-container-platform-deployment) |

The Compose stack includes PostgreSQL, a one-shot migration service, the API and
console (`server`), the job `worker`, the verification `runner`, the hardened
`scanner-runner`, and the Caddy reverse proxy. Only the proxy publishes a host
port.

For production, prefer running the verification and scanner runners on dedicated
hosts (or dedicated rootless Docker daemons) instead of sharing the public
control-plane host. The runners mount the Docker socket; the server and worker
never do.

## 2. Prerequisites

### Required for local Compose

- Docker Engine with Compose v2 (`docker compose version`).
- `make` and `bash`.
- Access to `/var/run/docker.sock` from Docker containers (the runners need it
  to launch ephemeral verification and scanner containers).
- Outbound network access for the first image pulls and dependency downloads.
- Port `8080` available for the console proxy (or set a different
  `PURPLEPANTHER_HTTP_PORT`).
- `openssl` to generate encryption, HMAC, and runner secrets.

### Additional for manual development

- Go `1.27` (see `go.mod`).
- Node.js `24` with npm (see `web/package.json`).
- PostgreSQL `17` if not using Compose.
- Docker CLI and a reachable Docker daemon if running scanner/verification
  runners in `runner` mode.
- Local `betterleaks`, `syft`, and optionally `osv-scanner` binaries only if
  using `local` scanner modes.

### Additional for production

- A public HTTPS hostname/reverse proxy or tunnel for GitHub webhooks.
- A secret manager or operator-managed secret files.
- Digest-pinned container images for the service, scanner, and runner toolchain
  images.
- A backup destination separate from the database host and a separate secret
  store for encryption keys and the GitHub App private key.
- For OSV-Scanner: disk space for the offline OSV database (the npm archive
  alone is roughly 220 MB).

## 3. Local Compose quick start

### 3.1 Clone and create `.env`

```sh
git clone https://github.com/GerhardBotha97/purplepanther.git
cd purplepanther
cp .env.example .env
chmod 600 .env
```

`.env` and `secrets/` are ignored by git and excluded from Docker build
contexts. Never commit them.

Set at least these values in `.env`:

```sh
# Strong login for the first administrator (minimum 10 characters).
PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD=<strong-password>

# Required to start the runner service and for the worker to call it.
PURPLEPANTHER_RUNNER_TOKEN=<output of: openssl rand -hex 32>

# Optional but recommended for separate scanner-runner authentication.
# If omitted, Compose falls back to PURPLEPANTHER_RUNNER_TOKEN.
PURPLEPANTHER_SCANNER_RUNNER_TOKEN=<output of: openssl rand -hex 32>

# Required for encrypted model API keys; back this key up separately.
# Generate with: openssl rand -base64 32
PURPLEPANTHER_ENCRYPTION_KEY=<base64-32-byte-key>

# Used to sign one-click Fix now links; falls back to the GitHub webhook secret.
# Generate with: openssl rand -base64 32
PURPLEPANTHER_SECRET_HMAC_KEY=<base64-key>

# Optional: enables CLI/API automation with an admin bootstrap API token.
# The token must start with pp_; generate one with:
#   echo "pp_$(openssl rand -hex 32)"
PURPLEPANTHER_BOOTSTRAP_TOKEN=pp_<hex-token>
```

Notes:

- `PURPLEPANTHER_ENCRYPTION_KEY` must be set in Compose when you configure AI
  model keys. Without it, the server and worker may each generate a separate
  local `master.key`, which is not persisted or shared between containers.
- The bootstrap administrator is created on first start or promoted if it
  already exists, but an existing password is never overwritten.
- Keep `PURPLEPANTHER_DEV_MODE=true` and `PURPLEPANTHER_DEV_AUTH=false` for
  local evaluation. `DEV_MODE=true` enables the demo-scan endpoint; it does not
  bypass login. Never set `PURPLEPANTHER_DEV_AUTH=true` on an exposed host.
- For local-only host access, leave `PURPLEPANTHER_ALLOWED_IP` and
  `PURPLEPANTHER_PUBLIC_URL` at their defaults. For tunnel or public access,
  see [Section 10](#10-production-compose-deployment).

### 3.2 Build scanner images and start the stack

The `scanner-runner` expects local scanner images built by the Makefile. The
verification `runner` also checks that its default toolchain images are present
before reporting ready:

```sh
make scanner-images
docker pull python:3-alpine
docker pull node:24-bookworm-slim
docker pull golang:1.27-alpine
docker pull rust:1-alpine
docker compose up -d --build
```

Use digest-pinned toolchain image references in production instead of these
local defaults. Alternatively, `make up` builds scanner images and starts the
stack in the foreground (pre-pull the four verification images first if you
need the runner to pass `/readyz`).

Check container health:

```sh
docker compose ps
```

The `migrate` service should exit successfully after applying migrations;
`postgres`, `server`, `worker`, `runner`, `scanner-runner`, and `proxy` should
remain running.

### 3.3 Verify endpoints

```sh
curl -fsS http://localhost:8080/healthz
curl -fsS http://localhost:8080/readyz
curl -fsS http://localhost:8080/api/v1/version

# Internal runner endpoints are not published on the host:
docker compose exec runner wget -qO- http://127.0.0.1:8090/readyz
docker compose exec scanner-runner wget -qO- http://127.0.0.1:8090/readyz
```

Expected results:

- `/healthz` returns `{"status":"ok"}`.
- `/readyz` returns `{"status":"ready"}` once PostgreSQL is reachable.
- `/api/v1/version` reports the build version/commit.
- Runner `/readyz` returns success once the Docker daemon, required images, and
  configured OSV volume are available.

View logs when needed:

```sh
docker compose logs -f server worker runner scanner-runner proxy migrate
```

### 3.4 Stop or reset

```sh
# Stop containers, keep PostgreSQL/OSV/Caddy volumes and workspaces:
docker compose down

# DANGER: also remove database and offline OSV data volumes:
docker compose down -v
```

Only use `-v` when you intentionally want a clean slate. The default
`.purplepanther/workspaces` host directory is used for worker checkouts.

## 4. First login and demo scan

Open <http://localhost:8080> and sign in with:

- Username: `PURPLEPANTHER_BOOTSTRAP_ADMIN_USERNAME` (default `admin`)
- Password: the value of `PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD`

Change the password immediately under **Account → Change password**. Additional
users can be created under **Administration → Users**.

The repository ships a synthetic demo fixture. To seed it:

- On a fresh database, use **Run demo scan** from the Overview empty state, or
- Call the API with the bootstrap token (requires `PURPLEPANTHER_DEV_MODE=true`):

```sh
curl -fsS -X POST http://localhost:8080/api/v1/dev/demo-scan \
  -H "Authorization: Bearer $PURPLEPANTHER_BOOTSTRAP_TOKEN"
```

If you created the admin without a bootstrap token, create a scoped API token
in **Administration → API tokens** and use that bearer token instead.

The demo scan should produce findings across secrets, SCA, licenses, mock AI
SAST, dependencies, and SBOMs. See [walkthrough.md](./walkthrough.md) for a
guided tour.

The demo credentials shown in older examples (`admin` / `purplepanther`,
`maintainer`, `viewer`) are development convenience defaults only. Never keep
example passwords on a reachable deployment.

## 5. Configuration reference

`.env.example` is the authoritative template for Compose variables. The
bundled Compose files only forward the variables declared in their
`environment:` blocks; to set an advanced process-only variable with Compose,
add it through a local Compose override file.

### Core Compose and database

| Variable | Default / Compose behavior | Notes |
| --- | --- | --- |
| `PURPLEPANTHER_HTTP_PORT` | `8080` | Host port published by the proxy |
| `POSTGRES_DB` | `purplepanther` | Database name |
| `POSTGRES_USER` | `purplepanther` | Database user |
| `POSTGRES_PASSWORD` | `purplepanther` | Change before exposing; existing volumes keep their initialized password |
| `PURPLEPANTHER_PUBLIC_URL` | `http://localhost:8080` | Public console URL; use `https://...` in production so cookies are `Secure` and links are correct |
| `PURPLEPANTHER_DEV_MODE` | Compose `true`; binary default `false` | Enables `/api/v1/dev/demo-scan` and `/api/v1/dev/jobs/noop`; set `false` in production |
| `PURPLEPANTHER_DEV_AUTH` | `false` | Local UI bypass; never enable on exposed deployments |
| `PURPLEPANTHER_DEV_ROLE` | `admin` | Role used only when `DEV_AUTH=true` |
| `PURPLEPANTHER_ENFORCE` | `false` | Deployment-level default enforcement setting |
| `PURPLEPANTHER_AUTO_MIGRATE` | `false` (binary) | Compose uses the one-shot `migrate` service instead |
| `PURPLEPANTHER_RETENTION_DAYS` | `90` | Scan/job/finding retention period |
| `PURPLEPANTHER_AUDIT_RETENTION_DAYS` | `365` | Audit event retention period |

### Bootstrap and secrets

| Variable | Purpose |
| --- | --- |
| `PURPLEPANTHER_BOOTSTRAP_ADMIN_USERNAME` | First admin username (default `admin`) |
| `PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD` | First admin password; min 10 characters; does not overwrite an existing user's password |
| `PURPLEPANTHER_BOOTSTRAP_ADMIN_NAME` | Display name |
| `PURPLEPANTHER_BOOTSTRAP_TOKEN` | Optional admin API token created on startup for automation |
| `PURPLEPANTHER_ENCRYPTION_KEY` | Base64-encoded 32-byte key encrypting stored model provider API keys; prefer a secret file in production |
| `PURPLEPANTHER_ENCRYPTION_KEY_FILE` | Path to encryption key file (Compose mounts `./secrets` at `/run/secrets`, e.g. `/run/secrets/encryption.key`) |
| `PURPLEPANTHER_SECRET_HMAC_KEY` | HMAC key for signed Fix now/Copy fix links; falls back to GitHub webhook secret when empty |
| `PURPLEPANTHER_OLD_ENCRYPTION_KEY` | Only for `purplepanther rotate-keys`; previous key during rotation |

### Access and proxy

| Variable | Purpose |
| --- | --- |
| `PURPLEPANTHER_ALLOWED_IP` | When traffic arrives through a proxy/tunnel, allow requests whose final `X-Forwarded-For` entry matches this IP. Local requests without a forwarded header remain allowed. |
| `PURPLEPANTHER_DEV_CORS_ORIGIN` | Local Vite dev origin (for example `http://localhost:5173`) when running the console separately |

The proxy Caddyfile only publishes HTTP on the container port; terminate TLS in
a reverse proxy, load balancer, or tunnel in front of it in production. The
GitHub webhook path `/api/v1/webhooks/github` is intentionally exempt from the
source-IP allowlist because GitHub delivers from changing IP ranges; it is
authenticated with HMAC.

### GitHub App

| Variable | Purpose |
| --- | --- |
| `PURPLEPANTHER_GITHUB_APP_ID` | Numeric GitHub App ID |
| `PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE` | Path to PEM private key (`/run/secrets/github-app.pem` in Compose) |
| `PURPLEPANTHER_GITHUB_PRIVATE_KEY` | Inline PEM alternative (leave empty when using the file) |
| `PURPLEPANTHER_GITHUB_WEBHOOK_SECRET` | Webhook HMAC secret |
| `PURPLEPANTHER_GITHUB_API_URL` | GitHub API base (default `https://api.github.com`) |
| `PURPLEPANTHER_GITHUB_CHECK_NAME` | Deterministic check name (default `PurplePanther Security`) |
| `PURPLEPANTHER_GITHUB_AI_CHECK_NAME` | AI check name (default `PurplePanther AI SAST`) |
| `PURPLEPANTHER_GITHUB_VERIFICATION_CHECK_NAME` | Verification check name (default `PurplePanther Verification`) |

### AI SAST and models

The preferred path is **Settings → AI model provider** (admin). The endpoint,
provider, model, and API key are stored in the database; API keys are encrypted
at rest and only the last four characters are shown. Organization-managed
settings take precedence; the environment variables below act as a fallback
when organization-managed AI is disabled.

| Variable | Purpose |
| --- | --- |
| `PURPLEPANTHER_AI_PROVIDER` | Provider preset name (default `openai`; also `anthropic`, `openrouter`, `ollama`, etc.) |
| `PURPLEPANTHER_AI_BASE_URL` | Provider API base URL |
| `PURPLEPANTHER_AI_API_KEY` | Provider API key (prefer Settings for encrypted storage) |
| `PURPLEPANTHER_AI_MODEL` | Model identifier |
| `PURPLEPANTHER_AI_TIMEOUT` | Per-request timeout (default `2m`; process-level variable) |
| `PURPLEPANTHER_AI_COST_INPUT_PER_1M` | Optional input token price in USD per 1M tokens (default `0`) |
| `PURPLEPANTHER_AI_COST_OUTPUT_PER_1M` | Optional output token price in USD per 1M tokens (default `0`) |

For Ollama, LM Studio, or vLLM running on the Docker host, use
`http://host.docker.internal:<port>/...` inside containers, make the runtime
listen on `0.0.0.0`, and on Linux uncomment the `extra_hosts` entry in
`compose.yaml` and `compose.prod.yaml` (`host.docker.internal:host-gateway`).
`localhost` inside the worker refers to the worker container itself.

### Runners and scanners

| Variable | Purpose |
| --- | --- |
| `PURPLEPANTHER_RUNNER_TOKEN` | Required bearer token for the verification runner and worker; also used by Compose for `scanner-runner` if no separate scanner token is set |
| `PURPLEPANTHER_SCANNER_RUNNER_TOKEN` | Separate scanner-runner token (recommended; production Compose supports split tokens) |
| `PURPLEPANTHER_RUNNER_URL` | Worker → verification runner URL (`http://runner:8090` in Compose) |
| `PURPLEPANTHER_SCANNER_RUNNER_URL` | Worker → scanner runner URL (`http://scanner-runner:8090` in Compose) |
| `PURPLEPANTHER_RUNNER_ROLE` | `verify`, `scan`, or `all` (Compose sets `verify` and `scan` per service; default `all`) |
| `PURPLEPANTHER_RUNNER_IMAGE_PYTHON` / `_NODE` / `_GO` / `_RUST` | Verification toolchain images; pin by digest in production |
| `PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS` / `_SYFT` / `_OSV` | Scanner container images; local Compose uses local tags, production requires digest pins |
| `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST` | When `true`, rejects unpinned runner/scanner images; production override sets `true` |
| `PURPLEPANTHER_RUNNER_CONCURRENCY` | Verification concurrency per runner (default `1`) |
| `PURPLEPANTHER_RUNNER_SCAN_CONCURRENCY` | Scanner concurrency per scanner-runner (default `1`) |
| `PURPLEPANTHER_RUNNER_SCAN_TIMEOUT` | Default scanner timeout (default `2m`) |
| `PURPLEPANTHER_RUNNER_BETTERLEAKS_TIMEOUT` / `_SYFT_TIMEOUT` / `_OSV_TIMEOUT` | Per-scanner timeouts |
| `PURPLEPANTHER_RUNNER_COMMAND_TIMEOUT` | Verification command timeout (default `2m`) |
| `PURPLEPANTHER_RUNNER_SCAN_MAX_OUTPUT_BYTES` | Scanner output cap (default `33554432`) |
| `PURPLEPANTHER_RUNNER_SHUTDOWN_TIMEOUT` | Graceful drain timeout (default `5m`) |
| `PURPLEPANTHER_RUNNER_REAP_INTERVAL` | Orphan cleanup interval (default `10m`) |
| `PURPLEPANTHER_RUNNER_OSV_DB_VOLUME` | Docker volume name holding the offline OSV DB (default `purplepanther-osvdb`) |
| `PURPLEPANTHER_SECRETS_MODE` | `local` or `runner`; Compose defaults to `runner` |
| `PURPLEPANTHER_SYFT_MODE` | `local`, `runner`, or `disabled`; Compose defaults to `runner` |
| `PURPLEPANTHER_OSV_SCANNER_MODE` | `local`, `runner`, or `disabled`; Compose defaults to `disabled`, production override defaults to `runner` |

For cross-host runners with TLS/mTLS, see
[production-runbook.md](./production-runbook.md) and
[scanner-isolation.md](./scanner-isolation.md). The TLS variables are:

- Runner listener: `PURPLEPANTHER_RUNNER_TLS_CERT_FILE`,
  `PURPLEPANTHER_RUNNER_TLS_KEY_FILE`,
  `PURPLEPANTHER_RUNNER_TLS_CLIENT_CA_FILE`.
- Worker/client: `PURPLEPANTHER_RUNNER_CLIENT_CA_FILE`,
  `PURPLEPANTHER_RUNNER_CLIENT_CERT_FILE`,
  `PURPLEPANTHER_RUNNER_CLIENT_KEY_FILE`.

The bundled production Compose file forwards the listener TLS variables to the
runners but not the client variables to the worker. Add a local Compose override
for the worker when you enable TLS/mTLS across hosts, and mount certificate
files under `./secrets` (available at `/run/secrets` in containers).

### OSV, scheduled scans, and history scanning

| Variable | Purpose |
| --- | --- |
| `PURPLEPANTHER_OSV_DB_DIR` | Worker path for the offline OSV database (`/var/lib/purplepanther/osv-db` in Compose) |
| `PURPLEPANTHER_OSV_DB_URL` | Base URL for per-ecosystem `all.zip` archives (default `https://osv-vulnerabilities.storage.googleapis.com`) |
| `PURPLEPANTHER_OSV_DB_ECOSYSTEMS` | Comma-separated ecosystems to sync, e.g. `PyPI,Go,crates.io,Maven,NuGet,RubyGems,Packagist,npm`; when empty, derived from package inventory |
| `PURPLEPANTHER_OSV_DB_TIMEOUT` | Database download timeout (default `10m`) |
| `PURPLEPANTHER_OSV_SCANNER_TIMEOUT` | OSV-Scanner execution timeout (default `2m`) |
| `PURPLEPANTHER_OSV_BASE_URL` | OSV API base URL (default `https://api.osv.dev`; process-level) |
| `PURPLEPANTHER_SCHEDULED_SCAN_INTERVAL` | Enables scheduled repository scans, e.g. `6h` (default `0`/off) |
| `PURPLEPANTHER_SCHEDULED_SCAN_LIMIT` | Maximum repositories per scheduled cycle (default `100`, max `1000`) |
| `PURPLEPANTHER_HISTORY_SCAN_DEPTH` | Default bounded Git history secret-scan depth (default `0`/off, max `5000`) |

### Notifications and backups

| Variable | Purpose |
| --- | --- |
| `PURPLEPANTHER_NOTIFY_WEBHOOK_URL` | Generic JSON webhook after scans |
| `PURPLEPANTHER_NOTIFY_SLACK_WEBHOOK_URL` | Slack incoming webhook (`{"text": "..."}`) |
| `PURPLEPANTHER_SMTP_HOST` / `_PORT` | SMTP host and port (`587` STARTTLS supported; implicit 465 is not) |
| `PURPLEPANTHER_SMTP_USERNAME` / `_PASSWORD` | SMTP credentials |
| `PURPLEPANTHER_SMTP_FROM` / `_TO` | Sender and comma-separated recipients |
| `PURPLEPANTHER_BACKUP_ENCRYPTION_KEY` | Shell environment variable read by `scripts/backup.sh` and `scripts/restore.sh` to encrypt/decrypt backups at rest |

See [notifications.md](./notifications.md) for payload details and current
delivery limitations.

### Advanced process-level variables

These are useful when running the binary directly or with a custom Compose
override; they are not all forwarded by the default Compose files:

| Variable | Default |
| --- | --- |
| `PURPLEPANTHER_DATABASE_URL` | `postgres://purplepanther:purplepanther@localhost:5432/purplepanther?sslmode=disable` |
| `PURPLEPANTHER_ADDR` | `:8080` |
| `PURPLEPANTHER_WEB_DIR` | `web/dist` |
| `PURPLEPANTHER_DATA_DIR` | `./.purplepanther` (location of `master.key` when no encryption env/file is set) |
| `PURPLEPANTHER_WORKSPACE_DIR` | `./.purplepanther/workspaces` |
| `PURPLEPANTHER_DEMO_ROOT` | `./demo` |
| `PURPLEPANTHER_RUNNER_ADDR` | `:8090` |
| `PURPLEPANTHER_WORKER_POLL_INTERVAL` | `1s` |
| `PURPLEPANTHER_WORKER_LEASE` | `5m` |
| `PURPLEPANTHER_WORKER_ID` | generated / host default |
| `PURPLEPANTHER_BETTERLEAKS_BINARY` | `betterleaks` |
| `PURPLEPANTHER_SYFT_BINARY` | `syft` |
| `PURPLEPANTHER_OSV_SCANNER_BINARY` | `osv-scanner` |
| `PURPLEPANTHER_RUNNER_TOKEN_FILE` | file path alternative to inline runner token |
| `PURPLEPANTHER_SCANNER_RUNNER_TOKEN_FILE` | file path alternative to inline scanner token |

The bundled Compose files pass inline runner tokens; to use `*_TOKEN_FILE` with
Compose, mount the secret under `./secrets` and add the `*_FILE` variables to a
Compose override.

## 6. GitHub App setup

PurplePanther uses an operator-owned GitHub App. Manual repository sync and
scans work without webhooks; automatic PR/push behavior requires a public
webhook URL.

### Automated manifest helper

```sh
node scripts/setup-github-app.mjs
```

Open the printed `http://localhost:8765` URL, review the permissions, and
approve the App in GitHub. For an organization-owned App or public URL:

```sh
node scripts/setup-github-app.mjs \
  --owner my-org \
  --public-url https://purplepanther.example.com
```

The helper writes credentials to `./secrets/github-app.pem` and updates `.env`:

- `PURPLEPANTHER_GITHUB_APP_ID`
- `PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE=/run/secrets/github-app.pem`
- `PURPLEPANTHER_GITHUB_WEBHOOK_SECRET`
- `PURPLEPANTHER_PUBLIC_URL`

Restart the stack after it finishes:

```sh
docker compose up -d --force-recreate server worker
```

Install the App from the link shown by the helper, sign in as an administrator,
and click **Sync GitHub** on the Repositories page.

### Manual GitHub App creation

Create a GitHub App with:

- **Repository permissions:** Contents read/write, Issues read/write, Metadata
  read, Pull requests read/write, Checks write.
- **Subscribe to events:** Pull request and Push.
- **Webhook URL:** `https://<your-host>/api/v1/webhooks/github`
- **Webhook content type:** `application/json`
- **Webhook secret:** a long random value, also set as
  `PURPLEPANTHER_GITHUB_WEBHOOK_SECRET`.

Generate and download a private key, place it at `./secrets/github-app.pem`
(mode `0600`), and configure:

```sh
PURPLEPANTHER_GITHUB_APP_ID=123456
PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE=/run/secrets/github-app.pem
PURPLEPANTHER_GITHUB_WEBHOOK_SECRET=...
PURPLEPANTHER_PUBLIC_URL=https://purplepanther.example.com
```

Restart `server` and `worker` after changing these values.

### Local webhook testing

GitHub cannot deliver webhooks to `http://localhost:8080`. For local webhook
testing, expose the proxy through a public HTTPS tunnel and set
`PURPLEPANTHER_PUBLIC_URL` to that URL. If the tunnel requires source-IP
filtering, set `PURPLEPANTHER_ALLOWED_IP` to the final forwarded client IP.
Without a tunnel, use manual **Sync GitHub** and scan triggers from the console.

See [github-app.md](./github-app.md) for the full PR flow, permissions, fork
behavior, and limits.

## 7. AI model configuration

### Recommended: Settings UI

1. Sign in as an administrator.
2. Open **Settings → AI model provider**.
3. Choose a provider preset and enable organization-managed AI SAST.
4. Enter the base URL and API key, then load and select a model.
5. Save, then open **Review guidance** to tune focus and exclusions if desired.

API keys are encrypted using the deployment's encryption key. Switching
providers requires entering a new key so the old key is not sent to a different
provider. The console only shows the last four characters of a stored key.

### Environment fallback

Set `PURPLEPANTHER_AI_PROVIDER`, `PURPLEPANTHER_AI_BASE_URL`,
`PURPLEPANTHER_AI_API_KEY`, and `PURPLEPANTHER_AI_MODEL` when you prefer
file-based/secret-manager configuration. Organization-managed settings take
precedence when enabled; environment values are used when they are not.

### Validation

Run the offline regression gate:

```sh
make eval-mock
```

For a live provider, run the live evaluation script with the provider
credentials configured and record the result outside the repository:

```sh
./scripts/eval-ai-sast-live.sh
```

A live-model evaluation result is not committed in the repository; see
[ai-sast.md](./ai-sast.md) for provider details, the tool/verification loop,
and release-gate flags.

## 8. Runners, scanners, and OSV

### Verification runner

The `runner` service verifies baseline and candidate commands in ephemeral
containers before Fix now opens a pull request, and publishes standalone PR
verification checks when a repository has enabled verification projects.

Configure projects per repository in **Repository → Verification runner**:

- Project path
- Runner: `python`, `node`, `go`, or `rust`
- One command per line
- Whether network access is allowed for dependency installation/tests

Verification containers run non-root, read-only, cap-drop ALL,
no-new-privileges, with resource limits and no network unless explicitly
enabled for that project. The runner needs Docker socket access; the worker
does not. See [verification-runners.md](./verification-runners.md).

### Scanner runner

`scanner-runner` runs isolated, network-disabled scanner containers on the
worker's behalf:

- Betterleaks for secrets
- Syft for SBOMs and package discovery
- OSV-Scanner for offline vulnerability matches

In local Compose use `make scanner-images` so the local scanner image tags
exist. In production, every scanner and verification image must be pinned by
digest (`image@sha256:...`) with `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`.
See [scanner-isolation.md](./scanner-isolation.md).

### Offline OSV-Scanner

OSV-Scanner is disabled locally by default. To enable it:

1. Build/pin the `scanner-osv` image (production Compose requires its digest
   reference).
2. Set `PURPLEPANTHER_OSV_SCANNER_MODE=runner` (the production override
   defaults to `runner`; set `disabled` to opt out explicitly while keeping the
   required image variable).
3. Set `PURPLEPANTHER_OSV_DB_ECOSYSTEMS` for the ecosystems you want synced, or
   let the worker derive them from existing package inventory.
4. Start the stack and give the worker network access to
   `PURPLEPANTHER_OSV_DB_URL` for scheduled `osv.sync` downloads.

The worker stores archives at
`PURPLEPANTHER_OSV_DB_DIR/osv-scalibr/<Ecosystem>/all.zip`; the scanner runner
mounts the shared `osvdb` Docker volume read-only into OSV-Scanner containers.
For air-gapped installs, pre-seed that volume with the same
`osv-scalibr/<Ecosystem>/all.zip` layout. Check **Scans & jobs → Advisory sync**
or `GET /api/v1/advisory-sync` for download/error stats. Missing databases
produce explicit incomplete-coverage limitations rather than false clean
results.

### Scheduled and history scans

- Set `PURPLEPANTHER_SCHEDULED_SCAN_INTERVAL=6h` to periodically enqueue scans
  for active repositories, bounded by `PURPLEPANTHER_SCHEDULED_SCAN_LIMIT`.
- Set `PURPLEPANTHER_HISTORY_SCAN_DEPTH` (0–5000) to enable bounded Git history
  secret scanning, or override per scan from repository detail/API.

## 9. Notifications

Configure any combination of generic webhook, Slack incoming webhook, and SMTP
email in `.env`:

```sh
PURPLEPANTHER_NOTIFY_WEBHOOK_URL=https://hooks.example.com/purplepanther
PURPLEPANTHER_NOTIFY_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
PURPLEPANTHER_SMTP_HOST=smtp.example.com
PURPLEPANTHER_SMTP_PORT=587
PURPLEPANTHER_SMTP_USERNAME=...
PURPLEPANTHER_SMTP_PASSWORD=...
PURPLEPANTHER_SMTP_FROM=purplepanther@example.com
PURPLEPANTHER_SMTP_TO=security@example.com,oncall@example.com
```

Notifications are best-effort after scan completion and do not change scan
results. SMTP uses STARTTLS on port 587; implicit TLS on port 465 is not
supported. See [notifications.md](./notifications.md).

## 10. Production Compose deployment

Production-style Compose uses `compose.prod.yaml` on top of `compose.yaml` and
enforces digest-pinned scanner/toolchain images, split tokens, resource limits,
and log rotation.

### 10.1 Prepare production secrets

Create `.env` with production values:

```sh
PURPLEPANTHER_PUBLIC_URL=https://purplepanther.example.com
PURPLEPANTHER_HTTP_PORT=8080
PURPLEPANTHER_DEV_MODE=false
PURPLEPANTHER_DEV_AUTH=false
PURPLEPANTHER_DEV_CORS_ORIGIN=

PURPLEPANTHER_BOOTSTRAP_ADMIN_USERNAME=admin
PURPLEPANTHER_BOOTSTRAP_ADMIN_PASSWORD=<strong-password>
PURPLEPANTHER_ENCRYPTION_KEY=<base64-32-byte-key>
PURPLEPANTHER_SECRET_HMAC_KEY=<base64-key>

POSTGRES_PASSWORD=<strong-database-password>

PURPLEPANTHER_RUNNER_TOKEN=<random-runner-token>
PURPLEPANTHER_SCANNER_RUNNER_TOKEN=<different-random-scanner-token>
```

Set `PURPLEPANTHER_ALLOWED_IP` if traffic reaches the proxy through a tunnel.
Prefer mounting secrets from a secret manager into `./secrets` and using file
paths (`PURPLEPANTHER_ENCRYPTION_KEY_FILE=/run/secrets/encryption.key`,
`PURPLEPANTHER_GITHUB_PRIVATE_KEY_FILE=/run/secrets/github-app.pem`) where
supported; keep `./secrets` permissions restricted.

Back up `PURPLEPANTHER_ENCRYPTION_KEY`/its key file and the GitHub App private
key separately from database backups. Losing the encryption key makes stored
model API keys undecryptable.

### 10.2 Provide digest-pinned images

`compose.prod.yaml` requires all of:

```sh
PURPLEPANTHER_RUNNER_IMAGE_BETTERLEAKS=<registry>/...@sha256:...
PURPLEPANTHER_RUNNER_IMAGE_SYFT=<registry>/...@sha256:...
PURPLEPANTHER_RUNNER_IMAGE_OSV=<registry>/...@sha256:...
PURPLEPANTHER_RUNNER_IMAGE_PYTHON=<registry>/...@sha256:...
PURPLEPANTHER_RUNNER_IMAGE_NODE=<registry>/...@sha256:...
PURPLEPANTHER_RUNNER_IMAGE_GO=<registry>/...@sha256:...
PURPLEPANTHER_RUNNER_IMAGE_RUST=<registry>/...@sha256:...
```

You can build/push release images with the manual **release-images** GitHub
workflow (`registry`, `version`, `push`, `sign`, `sbom`, `syft_image`,
`osv_image`). It builds `server`, `worker`, `runner`, `scanner-betterleaks`,
`scanner-syft`, and `scanner-osv`, requiring SBOM generation for pushed images
and optionally signing images and the release manifest with cosign. Pin the
resulting digests in `.env` or a deployment-specific Compose override. The
same `runner` image serves both `runner` and `scanner-runner` roles.

### 10.3 Validate, pre-pull, and start

```sh
docker compose -f compose.yaml -f compose.prod.yaml config --quiet
docker compose -f compose.yaml -f compose.prod.yaml pull
docker compose -f compose.yaml -f compose.prod.yaml up -d --build
```

`pull` fetches the pinned external toolchain images; `--build` builds the
service images from the checked-out commit unless your deployment override
points `image:` at pinned release images. Pre-pull the pinned images on remote
runner hosts as well; runner `/readyz` fails until required images are present
and digest-valid.

The production override runs `migrate` before `server` and `worker`, sets
`PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`, adds rotating logs/resource limits,
and defaults `PURPLEPANTHER_OSV_SCANNER_MODE=runner`.

### 10.4 Terminate TLS and verify

Place an HTTPS reverse proxy/load balancer/tunnel in front of the host port
published by Caddy. Forward the original `Host` and client address, set
`PURPLEPANTHER_PUBLIC_URL` to the external HTTPS URL, and restart/recreate the
server if needed so session cookies are `Secure` and links use the public URL.

Verify from outside and inside:

```sh
curl -fsS https://purplepanther.example.com/healthz
curl -fsS https://purplepanther.example.com/readyz
curl -fsS https://purplepanther.example.com/api/v1/version

docker compose -f compose.yaml -f compose.prod.yaml exec runner \
  wget -qO- http://127.0.0.1:8090/readyz
docker compose -f compose.yaml -f compose.prod.yaml exec scanner-runner \
  wget -qO- http://127.0.0.1:8090/readyz
```

For multi-host production runners, use a trusted private network and/or TLS/mTLS
as described in [production-runbook.md](./production-runbook.md). Run
verification and scanner runners on dedicated hosts or restricted/rootless
Docker daemons; never mount the Docker socket into the server or worker.

### 10.5 Production hardening checklist

- Change all bootstrap/demo/database passwords; verify no example credentials
  remain.
- `PURPLEPANTHER_DEV_MODE=false`, `PURPLEPANTHER_DEV_AUTH=false`, no dev CORS.
- Set and back up the encryption key and HMAC key in a secret store.
- Only the proxy port is published; TLS terminates in front.
- Pin runner/scanner/toolchain images by digest and keep
  `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`.
- Use separate verification and scanner tokens.
- Restrict `./secrets` permissions and mount secrets read-only.
- Configure `PURPLEPANTHER_ALLOWED_IP` if using a tunnel allowlist.
- Configure notifications, backups, and alerting on `/readyz`, dead-lettered
  jobs, scan timeouts, and incomplete coverage.
- See [production-runbook.md](./production-runbook.md) for backup/restore,
  rotation, incident response, and release gates.

## 11. Manual or container-platform deployment

Use this path for systemd, Kubernetes, Nomad, or separate runner hosts.

### Build artifacts

```sh
# API/worker/runner binary
go build -o bin/purplepanther ./cmd/purplepanther

# Console static assets
cd web
npm ci
npm run build
cd ..
```

Run `purplepanther migrate`, `serve`, `worker`, `runner` (role `verify`),
`runner` (role `scan`), and PostgreSQL as separate processes/services. Mount
`web/dist` into `PURPLEPANTHER_WEB_DIR` for the server or place it beside the
server.

### Required process wiring

- **PostgreSQL 17** reachable at `PURPLEPANTHER_DATABASE_URL`.
- **server** (`purplepanther serve`): database URL, console assets, proxy
  settings, bootstrap admin/token, encryption key, GitHub App settings,
  `PURPLEPANTHER_PUBLIC_URL`, and outbound network to GitHub/model providers.
- **worker** (`purplepanther worker`): database URL, workspace/data directories,
  encryption key, GitHub App settings, runner URLs/tokens, scanner modes,
  AI settings, notification settings, and outbound network as required.
  It must **not** receive a Docker socket.
- **runner** (`purplepanther runner` with `RUNNER_ROLE=verify`): Docker socket
  access, runner token, verification images, timeouts, and a private/internal
  listener address. Add TLS/mTLS client/server settings for cross-host traffic.
- **scanner-runner** (`purplepanther runner` with `RUNNER_ROLE=scan`): Docker
  socket access, scanner token, scanner images, toolchain images if needed,
  shared offline OSV volume, and read-only OSV DB mount.
- Reverse proxy serving the console and forwarding `/api/` to `server`.
- `PURPLEPANTHER_WORKSPACE_DIR` on persistent storage sized for concurrent scan
  checkouts; `PURPLEPANTHER_DATA_DIR` on persistent storage if not supplying
  `PURPLEPANTHER_ENCRYPTION_KEY`.

For local non-Compose development, you can run the worker with
`PURPLEPANTHER_SECRETS_MODE=local` and `PURPLEPANTHER_SYFT_MODE=local` after
installing Betterleaks and Syft binaries. Production should keep
`SECRETS_MODE=runner`, `SYFT_MODE=runner`, and separate runner processes.

## 12. Upgrades, backups, and key rotation

### Standard upgrade flow

1. Back up PostgreSQL and record the current image digests.
2. Read release notes and check `docs/status.md` / migration changes.
3. Pull/check out the new version and build or pull pinned images.
4. Run migrations (Compose `migrate` runs automatically; manual deployments
   run `purplepanther migrate`).
5. Restart `server`, `worker`, and runners; verify `/healthz`, `/readyz`, and a
   demo/scan smoke test.

Compose example:

```sh
scripts/backup.sh
git pull --ff-only
make scanner-images          # local development images only
docker compose up -d --build # production: use -f compose.yaml -f compose.prod.yaml
docker compose ps
```

Take a backup before schema-changing upgrades and keep a rollback plan; database
migrations are forward-only.

### Backup and restore

```sh
# Creates backups/purplepanther-<timestamp>.dump (+ .sha256); if
# PURPLEPANTHER_BACKUP_ENCRYPTION_KEY is set, writes an encrypted .dump.enc.
scripts/backup.sh [output-directory]

# Restore: stop app services first, then restore, then start them again.
docker compose stop server worker
scripts/restore.sh backups/purplepanther-<timestamp>.dump
docker compose up -d server worker
```

Rehearse restore into a disposable environment at least quarterly and record
achieved RPO/RTO. Keep `PURPLEPANTHER_ENCRYPTION_KEY`/`master.key` and the
GitHub App private key in a separate secret store from database backups.

### Secret rotation

- **Runner tokens:** rotate `PURPLEPANTHER_RUNNER_TOKEN` and/or
  `PURPLEPANTHER_SCANNER_RUNNER_TOKEN` and recreate `server`/`worker`/runners.
  For file-based tokens, update mounted files and restart the corresponding
  services.
- **Model API keys:** replace in **Settings** (or rotate the env fallback).
- **GitHub App key/webhook secret:** update the App and `.env`/secret files, then
  restart `server` and `worker`; verify webhook deliveries.
- **Database/session credentials:** rotate the Postgres password, recreate
  services with the new connection URL, and revoke active sessions if needed.
- **Encryption key:** set the new key in `PURPLEPANTHER_ENCRYPTION_KEY` or the
  key file, set the previous key in `PURPLEPANTHER_OLD_ENCRYPTION_KEY`, and run
  `purplepanther rotate-keys` with the same database URL. Example with Compose:

```sh
docker compose run --rm \
  -e PURPLEPANTHER_OLD_ENCRYPTION_KEY="$OLD_KEY" \
  server rotate-keys
```

Remove `PURPLEPANTHER_OLD_ENCRYPTION_KEY` after successful rotation.

## 13. Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `runner` or `scanner-runner` restarts immediately | Empty runner token | Set `PURPLEPANTHER_RUNNER_TOKEN` (and optionally `PURPLEPANTHER_SCANNER_RUNNER_TOKEN`), then `docker compose up -d` |
| Console returns 403 through a tunnel/proxy | Client IP not allowlisted | Set `PURPLEPANTHER_ALLOWED_IP` to the final `X-Forwarded-For` address, or verify the proxy/tunnel passes the client IP correctly |
| Console returns 502/503 | Server still starting or migrations/database unavailable | `docker compose logs migrate server postgres`; check `PURPLEPANTHER_DATABASE_URL` and Postgres health |
| Scanner jobs fail with missing image | Local scanner images not built or wrong digest/tag | Local: `make scanner-images`; production: verify `PURPLEPANTHER_RUNNER_IMAGE_*` digest refs and pre-pull on runner hosts |
| Runner `/readyz` is not ready | Docker socket unavailable, required images missing, or OSV DB volume missing | Check runner logs, Docker daemon/socket mount, image pins, and `PURPLEPANTHER_RUNNER_OSV_DB_VOLUME` when OSV is enabled. For local defaults, pull the verification toolchain images (`python:3-alpine`, `node:24-bookworm-slim`, `golang:1.27-alpine`, `rust:1-alpine`) |
| Login fails after setting bootstrap password | Account already exists; bootstrap does not overwrite existing passwords | Use the existing password or reset it as an admin; `docker compose logs server` shows startup errors |
| Model API key error or “cannot be decrypted” | Encryption key changed/missing or containers have different keys | Set the same `PURPLEPANTHER_ENCRYPTION_KEY`/file for server and worker; restore the original key or run `rotate-keys` |
| AI provider unreachable from worker | `localhost` used inside container or runtime bound to loopback | Use `host.docker.internal` and bind the model runtime to `0.0.0.0`; add `host-gateway` on Linux |
| GitHub webhook deliveries fail/time out | Localhost/unreachable public URL, wrong secret, or missing permissions | Set a public HTTPS `PURPLEPANTHER_PUBLIC_URL`, verify webhook secret and App permissions; run **Sync GitHub** for manual sync |
| No findings after a PR event | App not installed on repo, webhook not configured/delivered, worker error, or no job queued | Check GitHub App installation, webhook deliveries, `docker compose logs worker`, and **Scans & jobs** |
| Database password changed but stack cannot connect | Existing `pgdata` volume kept old credentials | Update the password in PostgreSQL or restore/reinitialize the volume; restore backups if needed |
| `docker compose -f compose.yaml -f compose.prod.yaml config` fails | Missing required digest-pinned image refs or tokens | Set all `PURPLEPANTHER_RUNNER_IMAGE_*` digest refs and runner token variables from Section 10.2 |
| OSV-Scanner shows incomplete coverage | Offline OSV DB not synced or volume not mounted | Enable network sync, inspect **Scans & jobs → Advisory sync**, check `PURPLEPANTHER_OSV_DB_ECOSYSTEMS`, and verify the `osvdb` volume/readiness |
| Demo scan returns 401/403 | Missing/invalid `pp_` token or caller lacks maintainer/admin role | Use `PURPLEPANTHER_BOOTSTRAP_TOKEN` starting with `pp_` (requires `PURPLEPANTHER_DEV_MODE=true`) or an admin/maintainer API token, or click **Run demo scan** in the console |
| Browser session cookie missing/insecure | `PURPLEPANTHER_PUBLIC_URL` not set to HTTPS URL | Set the HTTPS public URL and recreate `server`; use HTTPS externally |

More operational diagnostics:

- `curl -fsS http://localhost:8080/healthz` checks API liveness.
- `curl -fsS http://localhost:8080/readyz` checks database readiness.
- Runner `/readyz` and `/metrics` are internal; check them with `docker compose
  exec` and scrape them only from your monitoring network.
- `docker compose logs <service>` for structured service logs.
- `scripts/load-test.py --url <url> --duration 30 --concurrency 16` is available
  for a staging smoke test.

## 14. Post-install verification checklist

- [ ] `.env` is mode `600`, untracked, and contains strong non-example secrets.
- [ ] `docker compose ps` shows PostgreSQL healthy, migrate exited 0, and
      server/worker/runners/proxy running.
- [ ] `/healthz`, `/readyz`, and `/api/v1/version` respond.
- [ ] Runner and scanner-runner `/readyz` respond from inside their containers.
- [ ] Admin login works; bootstrap password changed; unnecessary demo users are
      removed/changed.
- [ ] Demo scan completes and produces findings, inventory, licenses, and SBOMs.
- [ ] GitHub App is installed and **Sync GitHub** works; webhook delivery
      succeeds if auto-scanning is required.
- [ ] Model settings (if enabled) load models and save successfully; `make
      eval-mock` passes; live evaluation is recorded for release evidence.
- [ ] Verification projects (if enabled) run and persist results.
- [ ] OSV sync/readiness checked if OSV-Scanner is enabled.
- [ ] Notifications deliver to the configured endpoints.
- [ ] Backup and restore have been rehearsed; encryption and app keys are
      backed up separately.
- [ ] Production hardening checklist in [production-runbook.md](./production-runbook.md)
      is complete before exposing the service publicly.
