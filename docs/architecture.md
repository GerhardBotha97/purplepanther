# Architecture and trust boundaries

## Components

| Component | Responsibility |
| --- | --- |
| `proxy` | TLS termination and the only published port |
| `server` | HTTP API, console assets, webhook intake, policy and findings API |
| `worker` | PostgreSQL job leases, repository fetch orchestration, AI SAST analysis; no Docker socket or scanner binaries in production |
| `runner` (`verify`) | Owns Docker socket; runs baseline/candidate verification containers |
| `scanner-runner` (`scan`) | Owns Docker socket; runs Betterleaks/Syft in ephemeral, no-network containers (same binary, `RUNNER_ROLE=scan`) |
| `postgres` | application data, job queue, findings, advisory data, bounded SBOMs |
| deterministic scanners | Betterleaks, Syft, and offline OSV-Scanner containers; worker `osv.sync` maintains advisory generations and the read-only OSV database volume |
| AI SAST analyzer | read-only source context plus an operator-authorized model endpoint |

## Trust boundaries

1. **GitHub to PurplePanther.** Webhook signatures are verified before a delivery is
   recorded. Repository content is untrusted and is fetched with a short-lived,
   repository-scoped installation token. Production runner links support
   bearer-token auth and optional TLS/mTLS.
2. **Worker to runner.** The worker never mounts the Docker socket. It sends
   bounded workspace archives and scan specs over an authenticated internal
   link to the verification or scanner runner. Scanner containers never receive
   the socket, credentials, network access, or host paths; the extracted
   workspace/config is delivered through read-only Docker volumes.
3. **Repository to AI SAST.** Betterleaks scans and redacts secrets before any
   model input. The AI analysis process has no shell, no publishing access, and
   only a read-only tool registry plus the model endpoint.
4. **PurplePanther to model provider.** Operators explicitly configure the endpoint and
   source-sharing policy. Model calls are bounded by token and time budgets and
   recorded per run.
5. **PurplePanther to GitHub output.** The publisher uses a durable outbox and only
   writes against a current revision with validated anchors.

## Analysis order

```text
fetch revision
  -> Betterleaks (secrets, redaction)
  -> deterministic SCA/SBOM/license analyzers
  -> AI SAST (read-only context, model call, anchor validation)
  -> normalize and deduplicate
  -> policy evaluation
  -> publish checks and comments
```

AI SAST is advisory by default. The deterministic security check covers
secrets, SCA, and license policy and can be configured as a required check. AI
SAST blocking requires explicit policy opt-in after evaluation.

## Docker Compose topologies

- **All-in-one:** one host for evaluation and small deployments. The worker
  shares the control-plane Docker daemon, so isolation is weaker.
- **Split:** the control plane and worker run on separate Linux hosts. The
  worker authenticates to a dedicated control endpoint and never connects to
  PostgreSQL directly. This is the production default.

The PostgreSQL job queue is the scheduler. Compose runs long-lived services;
the scanner runner creates one ephemeral scanner container per scan request
with network disabled, a read-only volume workspace, and image digest
enforcement in production. Runner lifecycle controls include `/readyz`,
`/metrics`, orphan reaping, graceful drain/forced cleanup, optional TLS/mTLS,
and retryable infrastructure error classification. Full diagrams and process
flows are in [architecture-diagrams.md](./architecture-diagrams.md); scanner
details are in [scanner-isolation.md](./scanner-isolation.md). Production
Compose uses [compose.prod.yaml](../compose.prod.yaml) and the
[production runbook](./production-runbook.md).

## Deliberate limits

- The evaluator supports bounded read-only tools, a verification pass, and a
  versioned corpus with prompt-injection regression cases; a pinned live-model
  release evaluation still needs operator credentials and must be recorded
  before enabling AI SAST broadly.
- Fork remediation opens a patch PR against the base branch rather than pushing
  to fork branches. Standalone PR verification requires operator-configured
  projects and a reachable verification runner.
- The production scanner and verification runners still mount a Docker socket
  and should be isolated on dedicated hosts or restricted/rootless daemons.
- Bounded Git history scanning is opt-in; scheduled scans and PR/comment
  publication remain advisory unless repository blocking policy or GitHub
  branch protection/rulesets require the checks.
- The Betterleaks adapter targets the v2 report schema. The pinned release and
  report schema are configuration, not an implicit upgrade.
- The worker implements repository fetch, PR scan, deployment, AI SAST,
  supply-chain, history, and remediation jobs; the remaining release gates are
  live-model evaluation evidence, OIDC/SSO, production deployment drills, and
  release/legal review.
