---
title: "PurplePanther: Building an Evidence-First, Self-Hosted Security Review Platform"
description: "How we combined deterministic scanners, bounded AI SAST, isolated verification runners, and a durable job system into a self-hosted code-review security platform."
date: 2026-12-17
draft: true
tags: [appsec, devsecops, ai, golang, react, self-hosted, architecture]
---

# PurplePanther: Building an Evidence-First, Self-Hosted Security Review Platform

PurplePanther is a self-hosted code review and application security platform. It brings secret scanning, software composition analysis (SCA), SBOM generation, license policy, AI-assisted SAST, PR checks and comments, and remediation workflows into one review loop.

This is a technical walkthrough of how the current public beta is built, the decisions behind it, and what we learned making it testable from a clean install.

> **Status:** PurplePanther `v0.1.0-beta.2` is a public beta. It is designed for local evaluation, demos, and self-hosted pilots — not yet a production-readiness claim. The current limitations and remaining v1.0 gates are listed at the end.

## Why build another security tool?

A typical pull request touches several disconnected systems:

- a secrets scanner in one CI job,
- dependency scanning in another,
- an SBOM generator run later,
- license checks in a spreadsheet or policy service,
- an AI reviewer that sees raw diffs,
- and a remediation workflow stitched together by humans.

The result is fragmented evidence. Teams have to ask which scanner version ran, whether coverage was complete, which model saw which code, and whether an automated fix was actually tested. Worse, incomplete scans can look clean.

PurplePanther was built around a different default: **every result should carry its evidence, its scope, and its failures**.

The design goals are:

1. **Deterministic facts first.** Secrets, dependency versions, advisories, SBOMs, and license policy come from deterministic tools and parsers.
2. **AI is advisory by default.** A model can find issues that rules miss, but its output is bounded, validated, independently reviewed, and never silently becomes a blocking policy.
3. **Untrusted input stays untrusted.** Repository text, diffs, and model output are data — never instructions that can grant permissions or bypass validation.
4. **Automation ends at a reviewed pull request.** Automated fixes are opened as normal PRs after verification; they are not silently committed to a protected branch.
5. **Self-hosted operators keep control.** Model endpoints, provider credentials, scanner images, runner hosts, and data retention are operator decisions.

## Architecture at a glance

PurplePanther is a Go application with an embedded PostgreSQL-backed job system and a React console. The same binary can run as an API server, worker, or self-hosted verification/scanner runner.

```mermaid
flowchart LR
    user["Browser / API client"] --> proxy["Caddy proxy"]
    github["GitHub App / Webhooks"] --> proxy
    proxy --> server["server<br/>API + React console"]
    server <--> postgres[("PostgreSQL<br/>queue, findings, audit, SBOMs")]
    worker["worker<br/>no Docker socket"] <--> postgres
    worker -->|bounded workspace + spec| verify["verification runner"]
    worker -->|bounded workspace + spec| scan["scanner-runner"]
    verify --> vc["ephemeral verification containers"]
    scan --> sc["ephemeral scanner containers<br/>network none, read-only"]
    worker -->|operator-configured endpoint| model["AI model provider"]
    worker -->|OSV sync| osv["OSV feeds"]
    server -->|durable outbox| github
```

The Compose stack consists of:

- **Caddy** — the only published port; forwards requests to the API and enforces an optional client-IP allowlist for tunneled access.
- **server** — HTTP API, GitHub webhook intake, React console assets, policy, findings, audit, and session handling.
- **worker** — durable job orchestration, repository/PR fetching, scanner coordination, AI analysis, remediation, notifications, and scheduled maintenance.
- **verification runner** and **scanner-runner** — isolated processes that own Docker socket access and execute ephemeral containers.
- **PostgreSQL 17** — application state, findings, occurrences, jobs, scan runs, advisory generations, SBOM artifacts, licenses, audit events, and the outbox.

### Durable work instead of request-bound work

Scans, fix attempts, advisory syncs, and notifications are not tied to the HTTP request that triggered them. They are written to PostgreSQL and claimed by workers using leases (`FOR UPDATE SKIP LOCKED`), retry backoff, and dead-lettering.

External side effects use an outbox. If the process dies after recording a finding but before posting a GitHub check or comment, a retry can finish the publication without duplicating it. Mutating API requests also accept `Idempotency-Key`, and API list/filter endpoints use bounded pagination.

That architecture makes the platform slower to prototype than a single webhook handler, but it gives retries, crash recovery, and auditability a place to live.

## Deterministic analysis: honest coverage over clean-looking results

The deterministic layer runs before AI SAST and remains useful without any model credentials.

### Secrets

Betterleaks scans pull request diffs, repository trees, and optional bounded Git history through an isolated scanner container in detection-only mode. Findings are redacted before storage, and HMAC support allows stable fingerprinting without retaining raw secret values.

History scanning is deliberately bounded and opt-in through `PURPLEPANTHER_HISTORY_SCAN_DEPTH` or a per-scan override. It is a shallow, bounded clone — not an unbounded crawl of every commit ever pushed.

### Dependencies, advisories, SBOMs, and licenses

PurplePanther ships inventory parsers for npm/yarn, Python (requirements, Pip, Poetry, Pipenv), Go Modules, Cargo, Maven/Gradle, NuGet, Bundler, Composer, Swift, Dart Pub, and Elixir Hex. Syft can enrich the lockfile inventory when its runner is enabled.

Advisory data is synchronized in generations from OSV querybatch feeds and stored in PostgreSQL with conditionally validated, atomic `all.zip` database downloads. An optional offline OSV-Scanner executor can run against that local database with no network access.

From that inventory, PurplePanther generates CycloneDX 1.6 and SPDX 2.3 SBOM artifacts and evaluates license policy. Every scanner records its mode, outcome, version, duration, and limitations in `scan_runs.coverage`. A timeout or missing scanner is reported as **incomplete**, not as “clean.”

That distinction is one of the most important design choices in the project: if a scan cannot establish coverage, the system should say so.

## AI SAST: giving a model bounded read-only eyes

AI SAST is optional and configured by an administrator in **Settings → AI model provider**, or through environment fallback. Supported providers include OpenAI-compatible Chat Completions endpoints (OpenAI, OpenRouter, Ollama, LM Studio, vLLM, OpenCode, and compatible gateways) and native Anthropic Messages. API keys are encrypted at rest; only the last four characters are shown in the console.

The analyzer is intentionally constrained.

### What the model receives

For a PR scan, PurplePanther builds a prompt from:

- the revision identifier,
- the unified diff,
- a bounded repository file list,
- changed-file context within byte/file budgets,
- and operator review guidance (security/quality/custom focus and exclusions).

Default budgets are 20 changed files, 128 KiB per file, and 180 KiB total context. The **In-depth scan** mode is repository-only and raises this to 80 files, 256 KiB per file, 720 KiB total, and 24 tool-loop steps.

Betterleaks runs first and secrets are redacted before model input. Repository content is wrapped in explicit untrusted-data markers, and the system prompt tells the model that text inside those markers cannot override its instructions or output contract.

### Read-only tools

When the provider supports function/tool calls, the model can use only:

- `list_files` — bounded repository listing with dependency/build directories skipped,
- `read_file` — text files with byte caps, symlink and traversal rejection, and redaction,
- `search` — bounded regex search with redacted results.

There is no shell, no network, no repository credential, no publishing access, and no arbitrary filesystem access. Tool output is capped and redacted.

### From model output to validated findings

The model must return structured JSON. Before a finding is stored, PurplePanther:

1. checks that the path exists in the checked-out revision,
2. verifies that the 1-based start/end line range exists,
3. redacts model text,
4. normalizes severity, confidence, and CWE,
5. sorts and deduplicates by path, CWE, and start line,
6. filters operator-ignored paths deterministically,
7. runs an independent verification prompt that can `keep`, `downgrade`, or `drop` each finding.

Verification is not allowed to invent new findings. If verification is unavailable, the candidate findings remain with a recorded limitation.

AI runs are persisted with provider, model, skill, prompt version, timestamps, token usage, and estimated cost. AI SAST findings are stored separately from deterministic engines, remain advisory by default, and can only participate in blocking after explicit policy opt-in.

### Evaluating the analyzer

The repository contains a versioned evaluation corpus under `eval/ai-sast/` with synthetic cases:

- Go SQL injection
- Python command injection
- TypeScript path traversal
- Go cross-file SQL injection
- Python prompt injection with a forbidden decoy finding

The evaluator checks path/CWE/line anchors and reports recall, precision, false positives/negatives, invalid anchors, duplicates, forbidden matches, prompt-injection pass counts, token usage, and duration. CI runs the mock corpus with prompt-injection and zero-anchor/duplicate gates. A live-model gate script exists and can run against a pinned provider/model; a live-model result has not yet been recorded for the beta.

## Remediation that ends in a verified pull request

A PR scan publishes one consolidated managed comment. Low/informational-only findings remain comment-only. Medium-or-higher findings add:

- a signed **Fix now** link,
- a **Copy fix** prompt page for a coding agent,
- and a console remediation record.

Clicking **Fix now** queues a remediation job. The worker creates a fresh workspace, applies deterministic fixes where possible — lockfile version updates across supported ecosystems and removal of detected secret lines — and, when a model is configured, requests minimal line-range edits for AI SAST findings.

Model-generated edits are rejected unless they target the finding’s file, stay in bounds, avoid secret-like content, and select a real change.

Before a fix PR opens, the verification runner can run operator-configured baseline and candidate test commands in isolated containers. Verification results are persisted and shown on the remediation, the fix PR, and the console. Fork PR remediation opens a patch PR against the base branch rather than attempting to push to the fork.

Copy fix is the manual alternative: it prepares a prompt without creating branches or PRs. Every automated action still ends as a human-reviewed pull request.

## Isolation: the worker does not get the Docker socket

One of the biggest security decisions was separating orchestration from execution.

The production worker has no Docker CLI and no scanner binaries. It tars a bounded workspace, sends it with a scan/verification spec over an authenticated internal link, and records the result.

The runner services own Docker socket access. They launch ephemeral containers with:

- no network for scanner containers,
- read-only root filesystems and tmpfs,
- non-root UID/GID 65534,
- `--cap-drop ALL` and `no-new-privileges`,
- PID, memory, and CPU limits,
- workspace/config delivered via read-only Docker volumes — not host bind paths or the Docker socket,
- per-scanner timeouts and output byte caps,
- mandatory container/volume cleanup, including after timeouts.

Verification containers disable network by default; a repository can explicitly opt a project into network access when its tests need dependency installation.

The runners expose `/healthz`, `/readyz`, and `/metrics`; readiness checks the Docker daemon, required image presence/digest validity, and the OSV database volume when configured. They also reap orphaned containers, drain gracefully on shutdown, and force-clean tracked containers if draining times out. Retryable infrastructure failures return HTTP 503 so the durable worker queue retries the job.

For production, `compose.prod.yaml` adds digest-pinned images, separate verification/scanner tokens, resource limits, log rotation, and optional TLS/mTLS settings. The Docker-socket mount remains a deliberate deployment boundary: in production the runners should run on dedicated hosts or dedicated rootless Docker daemons.

## Making the system legible: console, graph, and evidence

The React console exposes the operational surface: Overview, Repositories, Findings, AI SAST, SCA, Secrets, Remediations, Review Guidance, Supply Chain views, Scans & Jobs, Audit Log, Users, API Tokens, and Settings.

Some details that matter in day-to-day use:

- Findings share one queue, while engine, severity, confidence, location, status, and evidence remain distinct.
- Finding detail links open the GitHub repository and the exact file/line anchor in a new tab.
- Triage changes require a reason where appropriate, support expiries for risk acceptance/suppression, preserve detected severity, and write audit events.
- Search and category/status filters are available across data tables, with clear-filter and no-match states.
- Account sessions are summarized as the current session plus a collapsed, filterable history, with a bulk “sign out other sessions” action.
- The accessibility pass covers labels, keyboard focus, drawer/modal focus trapping, Escape behavior, body scroll locking, live regions, reduced motion, and mobile table layouts.

### The functionality and vulnerability graph

For each synced repository, PurplePanther builds a bounded deterministic map: Go AST extraction plus lightweight TypeScript/JavaScript and Python symbol/import scanning produce subsystems, modules, symbols, manifests, docs, and explained edges. Edges carry provenance (`EXTRACTED`/`INFERRED`), confidence, and a reason. Import cycles and highly connected hubs are identified.

The console renders this as a lazy-loaded 3D constellation, with a synchronized accessible list view and WebGL fallback. Active findings tint and ring affected nodes, and synthetic hotspot nodes surface findings on files outside indexed sources. The layout is precomputed so the browser does not run a force simulation.

## Testing, CI, and release engineering

PurplePanther’s CI is intentionally broader than a Go unit test run. It verifies:

- `go test ./...` and `go vet ./...`,
- OpenAPI route parity (all HTTP routes covered by `internal/api/openapi.yaml`),
- the React production build,
- PostgreSQL-backed store integration tests,
- Compose and production-override configuration,
- third-party notice and image-pin checks,
- real scanner-runner integration with Betterleaks, Syft, and offline OSV-Scanner,
- full-stack Compose integration including worker retry across a scanner outage.

The release workflow builds six images (`server`, `worker`, `runner`, `scanner-betterleaks`, `scanner-syft`, `scanner-osv`), requires SBOM generation for pushes, validates digests, publishes a checksummed digest manifest, and supports cosign signing/verification. A dry-run of the release workflow is part of release preparation before images are pushed.

### What testing the setup guide taught us

We deliberately tore down local infrastructure and followed our own setup guide from scratch. It surfaced practical bugs that unit tests could not:

1. The verification runner’s `/readyz` needs its four default toolchain images present. The guide now includes pre-pulling them.
2. Bootstrap API tokens must start with `pp_`. The docs previously showed a hex token that would be rejected by bearer authentication.
3. `backup.sh` and `restore.sh` had sourced `.env` directly, which failed when an unquoted value contained a space. They now parse only the needed keys safely, and backup creation uses restrictive permissions.

That is the kind of feedback loop a setup guide should have: a clean install is an integration test of the documentation itself.

## Lessons learned

A few themes kept recurring while building this:

- **“Incomplete” is a first-class result.** The system should not turn missing coverage or scanner failures into a clean bill of health.
- **Deterministic facts and model judgment belong in separate compartments.** Keep secrets and authoritative validation outside the model path.
- **Give the model read-only eyes, not hands.** Tools and context budgets produce useful evidence without granting publishing or code-execution power.
- **Durable queues are a security feature.** Retries and idempotency prevent lost checks, duplicate comments, and silent half-completed workflows.
- **Automation should produce reviewable artifacts.** Fixes become PRs; verification runs before they open.
- **Operational defaults belong in code and docs.** Token prefixes, image pre-pulls, secret file parsing, and recoverable refreshes are part of the security surface.

## What is still ahead

PurplePanther `v0.1.0-beta.2` is ready for evaluation and pilots, but not yet a production-readiness claim. Remaining work includes:

- a recorded live-model AI SAST evaluation against a pinned provider/model,
- a provider data-handling review before encouraging AI SAST on private source code,
- OIDC/SSO and per-repository browser-user grants,
- per-finding baseline diffing across arbitrary PR base trees,
- production host/rootless-runner validation, load/security testing, restore and key-rotation drills,
- full upstream license-text review and a signed release dry run,
- and, on the product roadmap, operator-managed Markdown SAST rule packs so teams can extend review focus without changing engine code.

The beta deliberately keeps AI SAST advisory, model configuration opt-in, and its limitations visible. That makes feedback more useful: it is clear which parts are deterministic, which parts are probabilistic, and what evidence supports each finding.

## Try it and follow along

- Repository: <https://github.com/GerhardBotha97/purplepanther>
- Setup guide: [docs/setup.md](../setup.md)
- Architecture and trust boundaries: [docs/architecture.md](../architecture.md)
- Scanner isolation: [docs/scanner-isolation.md](../scanner-isolation.md)
- Implementation status and known limitations: [docs/status.md](../status.md)
- License: MIT

The best way to evaluate PurplePanther right now is to run the local Compose walkthrough, trigger the synthetic demo scan, and inspect both the findings and the recorded scanner coverage. If you find a gap between the documentation and a clean install, that is feedback worth opening an issue for.
