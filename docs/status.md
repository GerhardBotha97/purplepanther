# Implementation status

**Release scope: public beta.** The working slice below is suitable for local
evaluation and self-hosted pilots; this is not a production-readiness claim.
The remaining release gates are listed under [Next](#next) and
[Known limitations](#known-limitations).

The full v1 is being built in dependency order. This page records the current
working slice and the remaining gaps.

## Working now

- Docker Compose stack: Caddy, Go API, Go worker, PostgreSQL, migrations.
- PostgreSQL schema for tenancy, repositories, webhook deliveries, jobs, scan
  runs, findings and occurrences, AI runs, SBOMs, dependency inventory,
  advisories, licenses, audit events, and outbox.
- Durable job queue with leases, `SKIP LOCKED` claiming, retries, dead-lettering,
  and expired-lease reaping.
- React console with Overview, Repositories, Findings, AI SAST, SCA, Secrets,
  Supply Chain, Operations, and Settings views.
- Repository functionality graph: deterministic, bounded code graph extracted
  during repository and demo scans, and built automatically in the background
  for every synced repository even before its first scan (one persisted map
  snapshot per repository, `graph.repository` jobs in bounded batches, plus a
  maintainer `POST /api/v1/repositories/{id}/graph` to queue a missing map).
  Extraction uses Go standard-library AST + lightweight TypeScript/
  JavaScript/Python symbol and import scanning, with subsystem grouping,
  explained `EXTRACTED`/`INFERRED` edges, hubs, import cycles, and a precomputed
  3D layout. The console shows a map roster with one card per repository (status,
  node/subsystem counts, open findings), a repository picker, and deep links per
  repository map. It overlays active vulnerabilities: finding
  files become glowing severity-tinted hotspot nodes (including files outside
  indexed sources), affected nodes are tinted and ringed by severity, and a
  risk panel provides severity counts, severity filtering, and clickable
  hotspots that link to the finding drawer. Includes a lazy-loaded WebGL
  constellation view and an accessible list fallback. Production hardening:
  graph responses include a complete per-repo active-findings overlay, synthetic
  hotspots are capped and prioritised, push webhooks refresh maps, extractor
  versioning triggers automatic rebuilds, superseded snapshots are pruned by
  retention, and the roster reports ready/building/pending/failed states with
  last-error details (see `docs/functionality-graph.md`).
- GitHub App client: App JWT, installation token, PR diff, tarball download,
  check run create/update, idempotent check lookup.
- GitHub App installation/repository sync, default-branch push triggers,
  manual repository scan API/console action, and full repository scans covering
  secrets, SCA, license policy, SBOMs, and optional AI SAST.
- Signed GitHub webhook intake with delivery deduplication and retryable failed
  deliveries.
- Pull request scan job: fetch head tarball, extract with bounds, scan the diff
  with Betterleaks, optionally run AI SAST, persist findings, and publish
  advisory checks.
- Repository **In-depth scan** mode (`POST /api/v1/repositories/{id}/scan` with
  `{"mode":"in_depth"}`, or the **In-depth scan** button on repository detail):
  repository scans only, running AI SAST with expanded file/byte budgets and a
  larger tool-verification step budget. Recorded as an `in_depth` scan run and
  `sast-in-depth` AI run.
- Consolidated pull request security comment listing every finding. Scans with
  only low/informational/unknown findings stay comment-only; medium-or-higher
  scans add a signed one-click **Fix now** link, a **Copy fix** prompt page for
  coding agents, and a console Remediations record.
- Pull request review records for every PR scan comment, including open,
  closed, and merged state updates from webhooks; a console **PRs** tab lists
  open reviewed PRs with severity counts, remediation status, and direct links
  to the PR and review comment.
- Self-hosted **runner** service (`purplepanther runner`) with selectable
  roles (`PURPLEPANTHER_RUNNER_ROLE=verify|scan|all`), separate verification
  and scanner concurrency semaphores, and a generic authenticated scan API
  (`POST /v1/scan`, `/v1/scan/secrets`, `/v1/scan/sbom`) returning normalized
  findings/packages, outcome, limitations, duration, and scanner version.
- **Scanner container isolation**: worker adapters send bounded workspace
  archives and specs to `scanner-runner` instead of running Betterleaks/Syft
  locally. Scanner containers run no-network, read-only rootfs, non-root,
  cap-drop ALL, no-new-privileges, restricted PID/memory/CPU, read-only
  Docker-volume workspace delivery (no host paths), per-scanner
  timeout/output caps, digest pinning, and mandatory cleanup. Compose runs
  separate `runner` (verify) and `scanner-runner` (scan) services; the
  production worker image has no Docker CLI or scanner binaries. Local
  `local|runner` modes remain for development.
- **Runner lifecycle and production hardening**: `/readyz` verifies Docker
  daemon and required image presence/digest state; `/metrics` exposes scan and
  verification counters/durations/pool occupancy/orphan removals; startup and
  periodic orphan reaping skip active resources; graceful shutdown drains and
  force-cleans tracked containers/volumes on timeout; retryable runner
  infrastructure failures return HTTP 503 so worker jobs retry via the durable
  queue; optional TLS/mTLS listener and client config plus token files support
  hardened deployments.
- **Production Compose and supply chain**: `compose.prod.yaml` enforces
  digest-pinned verification/scanner images, separate tokens, resource limits,
  and rotating logs. Betterleaks is pinned to stable `v2.0.2` with version
  stamping and Syft to `v1.57.2` by digest; Dockerfile bases are digest-pinned
  and workflow actions are commit-SHA pinned. `THIRD_PARTY_NOTICES.md` plus
  `scripts/check-third-party-notices.sh` guard pins/notices. Release workflow
  validates digests, requires SBOM for pushes, publishes a checksummed digest
  manifest, and supports cosign signing/verification.
- **OSV-Scanner executor and broader OSV generation/ecosystem coverage**:
  `osv-scanner` is registered as a first-class hardened scanner executor
  (`scanner-osv` pinned to OSV-Scanner `v2.7.1` by digest). It runs
  `--offline` against a read-only Docker-managed OSV database volume with no
  network access; normalized findings include advisory ID/aliases/severity,
  package context, fixed version from OSV ranges, and workspace-relative paths.
  The worker `osv.sync` job downloads per-ecosystem OSV `all.zip` databases
  atomically with ETag/Last-Modified revalidation and bounded size into
  `osv-scalibr/<Ecosystem>/all.zip`, and merges OSV-Scanner matches with the
  advisory/fixture matcher while deduplicating and enriching fixed versions.
  Inventory parsers were broadened with Maven `pom.xml`, `gradle.lockfile`,
  Swift `Package.resolved`, Dart `pubspec.lock`, and Elixir `mix.lock`.
  OSV-Scanner metadata is persisted as `scan_runs.coverage.scanners.osv`.
- **Scanner observability metadata and integration coverage**: worker persists
  `scan_runs.coverage.scanners.{secrets,syft,osv}` (mode, outcome, version,
  duration, limitations), surfaced via `GET /api/v1/scan-runs`. Integration
  scripts exercise real Betterleaks filesystem/diff/config scans, Syft,
  OSV-Scanner offline scans against a seeded DB, concurrency, workspace/network
  isolation, readiness/metrics, full-stack demo scan metadata, and
  scanner-runner outage retry. Architecture diagrams and process flows are in
  `docs/architecture-diagrams.md`.
- Self-hosted **verification runner** flow: worker sends baseline/candidate
  workspaces to the runner, which launches ephemeral non-root, read-only
  toolchain containers for operator-configured tests. Successful verification
  is required before a Fix now remediation opens its fix pull request, and
  results are recorded on the remediation, fix PR body, and console.
- Remediation job that opens a fix pull request against the PR head branch for
  deterministic fixes (fixed dependency versions in npm lockfiles/exact pins,
  pinned requirements.txt, go.mod/go.sum, Cargo.lock, Maven pom.xml/properties,
  gradle.lockfile, NuGet packages.lock.json, Bundler Gemfile.lock, Composer
  composer.lock, Swift Package.resolved, Dart pubspec.lock, Elixir mix.lock,
  and detected secret line removal), plus strict line-edit validation and
  application of model-generated fixes for AI SAST findings when a model is
  configured. Fork pull requests are fetched from the fork repository (with
  base-repository PR-ref fallback); their automated fixes open a patch pull
  request against the base branch instead of writing to the fork branch.
  Per-finding automated/manual outcomes are recorded in the console.
- Standalone pull request verification checks: when a repository has enabled
  verification projects, PR scans run baseline/candidate verification through
  the verification runner, publish a `PurplePanther Verification` check, persist
  the run (including `scan_run_id`) and summarize it in the PR comment. Recent
  runs are exposed by `GET /api/v1/repositories/{id}/verification/runs` and in
  the repository detail console view.
- Operational observability in the console: **Scans & jobs** shows advisory sync
  runs and OSV database download stats (`GET /api/v1/advisory-sync`),
  repository detail shows verification run history, and Settings shows the
  configured default Git history scan depth. `scripts/check-openapi-routes.py`
  enforces HTTP route/OpenAPI parity in CI.
- Bounded Git history secret scanning: set `PURPLEPANTHER_HISTORY_SCAN_DEPTH`
  (0 disables; max 5000) or pass `{"history_depth":N}` on a repository scan to
  clone a bounded shallow history in the worker and run Betterleaks git mode
  through the isolated scanner runner. Findings retain commit evidence and
  coverage metadata under `coverage.scanners.secrets_history`.
- Console Remediations view with Fix now action, GitHub comment and fix PR
  links, and per-finding outcome details.
- Betterleaks v2 adapter: detection-only, redaction, HMAC-capable fingerprints,
  no provider requests.
- AI SAST harness: OpenAI-compatible and mock providers, bounded context,
  secret redaction, untrusted-data prompt markers, structured findings, anchor
  validation, deduplication, and a versioned evaluation corpus with
  recall/precision, invalid-anchor, duplicate and prompt-injection regression
  metrics. `scripts/eval-ai-sast-live.sh` runs the release gate against a
  configured live model; no live-model result is committed in this repository.
- Local inventory for npm/yarn, Python (requirements, Pipfile.lock, pyproject),
  Go Modules, Cargo, NuGet, Bundler, Composer, Maven (pom.xml/gradle.lockfile),
  Swift, Pub, and Hex. Deterministic remediation covers those lockfiles plus
  secret line removal; `licenses.json` supports package, ecosystem and PURL keys
  and Syft license enrichment maps ecosystem aliases. Fixture advisory matcher,
  SPDX license policy, CycloneDX 1.6 and SPDX 2.3 SBOM generation, SBOM storage
  and download.
- Demo scan path: `POST /api/v1/dev/demo-scan` populates findings, inventory,
  SBOMs, licenses, and a clearly marked mock AI finding for a local walkthrough.
- Advisory/enforcement switches for deterministic PR checks
  (`PURPLEPANTHER_ENFORCE` and per-repository overrides), plus an
  organization-wide **PR blocking policy** in console Settings with
  Off/Critical/High/Medium/Low thresholds and explicit opt-in AI SAST
  blocking. The `PurplePanther Security` and opted-in `PurplePanther AI SAST`
  checks fail at or above the configured threshold when the corresponding
  GitHub check is required by branch protection or a repository ruleset.
- Full-scan finding reconciliation marks unobserved deterministic findings
  remediated while preserving manual risk decisions.
- API bearer-token authentication with admin, maintainer, and viewer roles,
  optional repository scopes, bootstrap tokens, and token revocation.
- Repository-scoped filtering on overview counts, repositories, findings, scan
  runs, dependencies, SBOMs, licenses, and SBOM downloads.
- Role-aware console with a finding evidence drawer, triage decisions and
  status transitions, admin token creation/revocation, audit log, filters,
  SBOM downloads, and session handling.
- Local username/password accounts with bcrypt hashes, 12-hour hashed browser
  sessions, a bootstrap administrator, and admin user management for adding,
  removing, role-changing, and password-resetting users.
- Self-service password change and session listing/revocation.
- AI SAST read-only tool loop, independent verification pass, token usage, and
  cost records.
- Repository detail and policy editor, per-repository blocking-threshold
  overrides, organization PR blocking policy settings, and bulk finding
  triage.
- Operator severity adjustment with a required reason, preserved detector
  severity, rescan persistence, and audit records.
- Ecosystem-agnostic adapter registry with support levels, polyglot repository
  discovery (languages, package managers, frameworks, projects, workspaces,
  manifests), persisted repository profiles, and an Ecosystems console view.
- Organization and repository review guidance with security, quality, and custom
  focus modes, layered instructions, false-positive guidance, and deterministic
  ignored-path exclusions.
- Admin-configurable model provider with presets for OpenAI, Anthropic,
  OpenRouter, Ollama, OpenCode Zen, Google Gemini, DeepSeek, Groq, Mistral, xAI,
  Together, LM Studio, vLLM, and custom endpoints. Provider model catalogs are
  loaded on demand; API keys are AES-GCM encrypted with environment fallback.
- Native Anthropic Messages adapter with tool support, alongside the
  OpenAI-compatible adapter.
- OpenAPI contract, offset pagination, idempotency keys, and per-principal rate
  limits.
- Email, Slack, and generic webhook notifications.
- Retention jobs and CSV audit export.
- Accessibility pass, reduced-motion support, skip link, keyboard drawer close,
  and browser support documentation.

## Next

1. OIDC sign-in/session cookies, OIDC group mapping, repository membership
   synchronization, and distributed login rate-limit hardening.
2. Execute and record a live-model AI SAST evaluation with pinned provider/model
   credentials, plus model-provider data-handling review before enabling AI
   SAST on private repositories.
3. Operational validation: restore/rotation drills, internal security review,
   and production host/rootless-Docker deployment of the separate
   verification/scanner runners (load smoke script is implemented).
4. Per-finding baseline diffing across arbitrary PR base trees, production-scale
   OSV archive monitoring thresholds, and remaining newer-ecosystem license
   metadata/parser edge cases.
5. Final release/legal gates: full upstream license texts, third-party notice
   review, and a pushed signed release dry run.

## Known limitations

- Full repository scans scan the current tree by default; bounded Git history
  secret scanning is opt-in via `PURPLEPANTHER_HISTORY_SCAN_DEPTH` or the scan
  request's `history_depth`, and deep history cloning is bounded by the job
  timeout and clone depth (max 5000).
- Scanner containers cover Betterleaks `v2.0.2`, Syft `v1.57.2`, and
  OSV-Scanner `v2.7.1` (offline against a synced OSV database volume).
  Compose integration coverage runs real scanner containers via
  `scripts/scanner-runner-integration.sh`, and the full stack/outage retry via
  `scripts/compose-stack-integration.sh`. OSV-Scanner is disabled by default
  until `PURPLEPANTHER_OSV_SCANNER_MODE=runner` and the OSV database volume are
  configured; full npm archives are large and should be monitored in
  production.
- Ecosystem discovery covers the P0/P1 package managers and additional inputs.
  Inventory extraction and deterministic fixed-version remediation are
  implemented for npm, Python requirements, Go Modules, Cargo, Maven
  (`pom.xml`/`gradle.lockfile`), NuGet, Bundler, Composer, Swift, Pub, and Hex;
  AI SAST findings can receive model-generated line edits when a model is
  configured. Build/test verification workers cover remediation verification
  and standalone PR verification; Level 3–5 planning/simulation adapters for
  some newer ecosystems remain partial. License findings remain manual
  remediation items, and AI-generated fixes are reviewed in a normal pull
  request rather than silently committed to the source branch.
- Scan-run coverage includes attribution counts (`new`, `existing`, `resolved`,
  scope `full` or `pull_request`) and stale-revision fencing is present.
  Per-finding baseline diffing across arbitrary PR base trees (as opposed to
  repository baseline findings and reconciled full scans) remains future work.
- AI SAST is advisory and has no live-model release evaluation recorded yet;
  the expanded corpus, prompt-injection regression cases, gating CLI, and live
  evaluation script are ready for an operator-provided model endpoint.
- Production scanner and verification runners still mount a Docker socket
  (TLS/mTLS, digest enforcement, readiness, reaper, metrics, and
  `compose.prod.yaml` are implemented); run each role on a dedicated host or
  with a restricted/rootless daemon, pre-pull pinned images, and keep
  `PURPLEPANTHER_RUNNER_REQUIRE_DIGEST=true`. Local development retains local
  Betterleaks/Syft fallbacks. Load/security testing on production-sized hosts
  remains a release gate.
- Standalone PR verification publishes a check and persists results for
  repositories with enabled verification projects; projects that need
  dependency installation require either pre-populated caches or the explicit
  per-project `network` opt-in.
- AI SAST has a read-only tool loop and independent verification pass; the
  corpus covers multi-file taint flow and prompt-injection regression, but a
  pinned live-model evaluation still needs to be run and recorded.
- Model API keys are encrypted at rest and `rotate-keys` re-encrypts stored
  keys, but production rotation/restore drills still need to be rehearsed; back
  up `PURPLEPANTHER_ENCRYPTION_KEY` or `master.key` and follow the runbook.
- Fork PRs are scanned by fetching the fork head repository or falling back to
  the base repository's pull-request ref; unreachable fork commits now return a
  clear fetch error. Automated remediation for forks builds a patch from the
  verified fork-head fixes and opens a fix PR against the base branch using the
  current base commit (direct pushes to fork branches are not attempted). If
  the fork patch does not apply cleanly to the base branch, remediation fails
  with the patch error and the Copy fix prompt remains available.
- Local username/password login and API-token RBAC are implemented with
  `HttpOnly; Secure; SameSite=Lax` browser session cookies, double-submit CSRF
  protection for mutating cookie-authenticated requests, and login rate
  limiting. OIDC/SSO and per-repository browser-user grants remain deferred.
- SCA combines a small fixture advisory snapshot with synced OSV querybatch
  advisories and optional offline OSV-Scanner findings; ecosystems beyond the
  implemented parsers can still be discovered by Syft/OSV-Scanner. License
  metadata now includes Composer lockfile licenses, `licenses.json`
  package/ecosystem/PURL keys, Syft ecosystem-alias enrichment, and broader
  SPDX normalization, but some lockfiles still do not declare license metadata.
- License metadata is mostly declared or fixture-provided; runtime license
  detection from source/package files and SPDX expression edge cases need
  broader coverage.
- OSV querybatch advisory generations, withdrawal replay, offline OSV-Scanner
  database sync, archive integrity validation, first-run missing-ecosystem
  bootstrap jobs, and advisory-sync operations API are implemented. Remaining
  OSV rollout work is production-scale monitoring thresholds.
- The application is licensed under MIT; third-party dependency and scanner
  notices still need a release review and full upstream license texts before
  distribution.
