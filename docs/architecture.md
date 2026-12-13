# Architecture and trust boundaries

## Components

| Component | Responsibility |
| --- | --- |
| `proxy` | TLS termination and the only published port |
| `server` | HTTP API, console assets, webhook intake, policy and findings API |
| `worker` | PostgreSQL job leases, repository fetch orchestration, deterministic scanner containers, AI SAST analysis |
| `postgres` | application data, job queue, findings, advisory data, bounded SBOMs |
| deterministic scanners | Betterleaks, OSV-Scanner, and Syft in ephemeral, no-network containers |
| AI SAST analyzer | read-only source context plus an operator-authorized model endpoint |

## Trust boundaries

1. **GitHub to PurplePanther.** Webhook signatures are verified before a delivery is
   recorded. Repository content is untrusted and is fetched with a short-lived,
   repository-scoped installation token.
2. **Worker to scanner.** The worker mounts the Docker socket. Scanner
   containers never receive the socket, credentials, or host paths other than
   the read-only job workspace.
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
the worker creates one ephemeral scanner container per adapter.

## Deliberate limits in the first implementation

- AI SAST is a single bounded context pass plus anchor validation. The read-only
  tool registry, verification pass, and code graph are milestone work.
- The Betterleaks adapter targets the v2 report schema. The pinned release and
  report schema are configuration, not an implicit upgrade.
- The worker does not yet implement repository fetch or scan jobs; the first
  slice proves the queue, API, console, AI evaluation harness, and secret
  adapter contract.
