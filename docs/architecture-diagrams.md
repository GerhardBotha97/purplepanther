# Architecture diagrams and process flows

This document visualizes the PurplePanther runtime topology, scanner isolation,
reliability controls, release supply chain, and end-to-end analysis flows.

## 1. System component architecture

```mermaid
flowchart LR
    user["Browser / API client"]
    github["GitHub App / Webhooks"]
    model["Operator-configured AI model provider"]
    osv["OSV API / advisories"]

    subgraph control["Control plane"]
        proxy["Caddy reverse proxy<br/>(only published port)"]
        server["server<br/>API, console, webhook intake<br/>policy, findings, audit"]
        postgres[("PostgreSQL<br/>jobs, scan runs, findings,<br/>SBOMs, advisories, audit")]
    end

    subgraph worker_box["Worker host/container<br/>(no Docker socket, no scanner binaries)"]
        worker["worker<br/>job leases, fetch, adapters,<br/>AI SAST orchestration"]
    end

    subgraph verify_box["Verification runner<br/>RUNNER_ROLE=verify"]
        vrunner["runner<br/>Docker client"]
        vdocker["Docker daemon<br/>(dedicated/rootless in prod)"]
        vcontainers["Ephemeral verification containers<br/>baseline/candidate toolchains<br/>read-only, non-root, optional network opt-in"]
    end

    subgraph scan_box["Scanner runner<br/>RUNNER_ROLE=scan"]
        srunner["scanner-runner<br/>Docker client"]
        sdocker["Docker daemon<br/>(dedicated/rootless in prod)"]
    end

    subgraph scanner_containers["Ephemeral scanner containers<br/>network none, read-only rootfs,<br/>non-root, cap-drop ALL, PID/mem/CPU limits"]
        bl["Betterleaks v2.0.2<br/>detection-only, redacted, HMAC fingerprints"]
        syft["Syft v1.57.2<br/>SBOM JSON package catalog"]
        osv_scanner["OSV-Scanner v2.7.1<br/>offline source scan,<br/>read-only /osv-db volume"]
    end

    user -->|HTTPS| proxy --> server
    server <--> postgres
    github -->|signed webhook| proxy
    server -->|outbox / posts comments, checks| github
    worker <--> postgres
    worker -->|authenticated multipart /v1/verify| vrunner
    vrunner --> vdocker --> vcontainers
    worker -->|authenticated multipart /v1/scan<br/>bounded workspace archive + spec| srunner
    srunner --> sdocker
    sdocker --> bl
    sdocker --> syft
    sdocker -.-> osv_scanner
    worker -->|AI analysis request| model
    worker -->|scheduled osv.sync API queries +<br/>ecosystem all.zip downloads| osv
    worker -->|atomic writes| osvdb[("osvdb Docker volume<br/>osv-scalibr/{Ecosystem}/all.zip")]
    osvdb -.->|read-only mount /osv-db| scanner_containers
    server -->|encrypted model key settings| model
```

## 2. Trust boundaries

```mermaid
flowchart TB
    subgraph untrusted["Untrusted input"]
        repo["Repository content,<br/>PR diffs, archives, configs"]
        webhooks["Inbound webhooks"]
    end

    subgraph authenticated["Authenticated control plane"]
        api["server<br/>bearer/session auth + RBAC"]
        queue["PostgreSQL job queue<br/>leases, retries, dead-lettering"]
    end

    subgraph worker_trust["Worker boundary"]
        worker["worker<br/>no Docker socket<br/>no scanner execution"]
    end

    subgraph runner_trust["Runner boundary<br/>(TLS/mTLS, bearer token)"]
        verify["verification runner<br/>separate token/pool"]
        scanner["scanner runner<br/>separate token/pool"]
        subgraph sandbox["Sandboxed execution"]
            c1["verification container"]
            c2["scanner container<br/>no network, ro rootfs,<br/>read-only volume workspace,<br/>optional ro OSV DB volume,<br/>no host bind paths"]
        end
    end

    repo --> api
    webhooks --> api
    api --> queue
    queue --> worker
    worker -->|bounded tar + spec| verify
    worker -->|bounded tar + spec| scanner
    verify --> c1
    scanner --> c2
    c1 -.->|optional explicit network opt-in| internet["Package registries"]
    c2 -.X internet
```

## 3. Production Compose topology (split runners)

```mermaid
flowchart LR
    internet["Client / GitHub"] -->|published port| caddy["proxy<br/>Caddy"]
    caddy --> server["server<br/>API + console"]
    server --> postgres[("postgres")]

    subgraph prod_override["compose.prod.yaml"]
        migrate["migrate<br/>runs once"]
        worker["worker<br/>SECRETS_MODE=runner<br/>SYFT_MODE=runner<br/>resource limits + log rotation"]
        runner["runner<br/>ROLE=verify<br/>REQUIRE_DIGEST=true<br/>TLS/mTLS files"]
        scanner["scanner-runner<br/>ROLE=scan<br/>REQUIRE_DIGEST=true<br/>TLS/mTLS files"]
        registry["Digest-pinned images<br/>provided as required env vars"]
    end

    migrate --> postgres
    worker --> postgres
    worker -->|RUNNER_URL :8090| runner
    worker -->|SCANNER_RUNNER_URL :8090| scanner
    runner -->|Docker socket or rootless socket| vdocker["Verification Docker daemon"]
    scanner -->|Docker socket or rootless socket| sdocker["Scanner Docker daemon"]
    registry -.-> runner
    registry -.-> scanner
```

In production, deploy the verification and scanner runners on separate hosts
or at minimum with separate Docker daemons/sockets so scanner load and
verification load do not share a daemon or concurrency pool. The socket is
mounted only into the runner containers, never into the worker.

## 4. Secret scan request flow (worker → scanner-runner)

```mermaid
sequenceDiagram
    autonumber
    participant W as worker<br/>(remote.SecretsAdapter)
    participant SR as scanner-runner<br/>HTTP + scan executor
    participant D as Docker daemon
    participant BL as Betterleaks container

    W->>W: read optional config + build scan spec<br/>(mode, revisions/diff, HMAC key)<br/>never log spec
    W->>W: bounded workspace tar.gz<br/>(symlinks skipped, file/byte caps)
    W->>SR: POST /v1/scan/secrets<br/>Authorization: Bearer token<br/>multipart spec + workspace
    SR->>SR: authorize token
    SR->>SR: acquire scanner semaphore
    SR->>SR: bounded multipart + spec validation<br/>(MaxDiffBytes, MaxConfigBytes, HMAC size)
    SR->>SR: safe tar extraction to isolated temp dir<br/>(traversal/link/file/byte limits)
    SR->>SR: mark workspace + config readable by UID 65534
    SR->>D: ensure scanner image (pull if missing)<br/>validate digest pin if required
    SR->>D: create labeled read-only workspace/config volumes
    SR->>D: helper container + docker cp<br/>populate volumes, then remove helper
    SR->>D: create hardened scanner container<br/>network none, read-only, cap-drop ALL,<br/>no-new-privileges, user 65534, limited PID/mem/CPU,<br/>read-only volume mounts, --interactive for diff
    SR->>BL: docker start -a [-i] container<br/>args: filesystem|git|stdin --git-diff<br/>--redact --validate=false --analyze=false --jobs 1
    Note over SR,BL: HMAC key passed via environment name,<br/>not in recorded argv; diff passed via stdin
    BL-->>SR: JSON report on stdout (bounded byte cap)
    SR->>SR: parse + normalize findings<br/>strip /workspace prefix, preserve fingerprints/redaction
    SR->>D: rm -f container + volumes (always, timeout too)
    SR-->>W: 200 result {scanner, outcome, findings,<br/>coverage, limitations, duration_ms, scanner_version}<br/>or 503 retryable infra error
    W->>W: map scanapi.Result → scanner.Result
    W->>W: persist scanner coverage metadata<br/>on scan run
```

## 5. Syft SBOM enrichment flow

```mermaid
flowchart TD
    start["Supply-chain analysis<br/>sca.Analyze(workspace)"] --> mode{"PURPLEPANTHER_SYFT_MODE?"}
    mode -->|disabled| skip["Return lockfile inventory<br/>metadata: mode=disabled"]
    mode -->|local| localbin{"syft binary on PATH?"}
    localbin -->|no| local_skip["Return lockfile inventory<br/>meta: local/skipped"]
    localbin -->|yes| localrun["Run local syft<br/>workspace -o syft-json -q<br/>(2 min timeout, 64 MiB cap)"]
    localrun -->|success| merge1["sca.ParseSyftJSON<br/>merge packages<br/>extend inventory"]
    localrun -->|failure/parse error| local_limit["Add coverage limitation<br/>preserve lockfile inventory"]
    mode -->|runner| upload["Tar bounded workspace<br/>POST /v1/scan/spec scanner=syft"]
    upload --> runnerres{"Runner response"}
    runnerres -->|complete| merge2["Merge normalized packages<br/>add syft.json marker"]
    runnerres -->|timeout/error/incomplete| runner_limit["Add limitation + any runner limitations<br/>preserve lockfile inventory<br/>coverage incomplete"]
    runnerres -->|HTTP/network outage| outage_limit["Log warning<br/>Add 'Syft SBOM enrichment failed' limitation<br/>worker job retry semantics apply to secrets scans"]
    merge1 --> next["Match advisories + license policy<br/>store snapshot + SBOMs"]
    merge2 --> next
    local_limit --> next
    runner_limit --> next
    outage_limit --> next
    skip --> next
    next --> metadata["Persist scanners.syft metadata<br/>(mode, outcome, version, duration, limitations)<br/>in scan_runs.coverage"]
```

## 6. Verification / Fix-now flow

```mermaid
sequenceDiagram
    autonumber
    participant U as Maintainer
    participant API as server
    participant W as worker
    participant VR as verification runner
    participant T as Ephemeral toolchain container
    participant GH as GitHub

    U->>API: Click Fix now / request remediation
    API->>W: remediation job
    W->>W: apply deterministic fixes or validated AI fix
    W->>VR: POST /v1/verify<br/>baseline + candidate archives + project commands
    VR->>VR: acquire verification semaphore<br/>validate paths/commands, extract bounded archives
    VR->>T: create hardened container per project/phase<br/>read-only rootfs, non-root, cap-drop ALL,<br/>network none unless project.network opt-in
    VR->>T: copy workspace, run commands with timeout + output cap
    T-->>VR: exit codes + bounded output
    VR->>VR: remove container (deferred rm -f)
    VR-->>W: structured baseline/candidate command results
    alt passed
        W->>GH: open fix PR against head branch
        W->>API: record verification passed + PR link
    else failed / error / incomplete
        W->>API: record outcome; do not open PR<br/>(Fix now reports verification failure)
    end
```

Standalone PR verification uses the same runner contract during ordinary PR
scans when a repository has enabled verification projects: the base revision
is the baseline archive, the PR head is the candidate archive, and the result
is published as the `PurplePanther Verification` check, persisted with
`scan_run_id`, and summarized in the PR comment. For fork pull requests, the
fix-now flow applies the verified remediation diff to the current base branch
commit and opens the fix PR in the base repository rather than writing to the
fork branch.

## 7. Runner HTTP request lifecycle and hardening

```mermaid
flowchart TD
    req(["Incoming runner request"]) --> role{"Route enabled for role?<br/>verify | scan | all"}
    role -->|no| notfound["404"]
    role -->|yes| auth{"Constant-time bearer token<br/>authorized?"}
    auth -->|no| unauth["401"]
    auth -->|yes| sem["Acquire pool semaphore<br/>verify and scan pools are separate"]
    sem --> body["MaxBytesReader 600 MiB<br/>ParseMultipartForm 64 MiB memory"]
    body --> spec["Validate spec<br/>path/project bounds, digest format,<br/>size caps; never log spec"]
    spec --> extract["Extract archive safely<br/>isolated temp dir, cleanup deferred"]
    extract --> exec["Run verification or scanner container<br/>with role-specific hardening"]
    exec --> result["Structured JSON result"]
    result --> response{"Retryable infra error?"}
    response -->|yes| http503["503 + scanapi.Result retryable=true"]
    response -->|no| http200["200 + result"]
    http200 --> cleanup["Deferred removal:<br/>container/helper + volumes/temp dirs"]
    http503 --> cleanup
    cleanup --> metric["Update metrics counters"]
```

## 8. Runner lifecycle, readiness, orphan reaping, and shutdown

```mermaid
flowchart LR
    start(["Runner starts"]) --> token{"Token present?"}
    token -->|no| fail["Exit with error"]
    token -->|yes| tls["Load optional server TLS/mTLS config"]
    tls --> startup["Startup ReapOrphans<br/>remove stale labeled containers/volumes<br/>skipping active in-process resources"]
    startup --> reaper["Periodic orphan reaper<br/>PURPLEPANTHER_RUNNER_REAP_INTERVAL"]
    startup --> serve["Serve HTTP(S)<br/>/healthz /readyz /metrics role APIs"]
    serve --> ready["GET /readyz:<br/>serialized check of docker info +<br/>required role images present + digest validation"]
    serve --> metrics["GET /metrics:<br/>scan/verify counters, durations,<br/>active pools, orphan removals"]
    serve --> shutdown["SIGINT/SIGTERM"]
    shutdown --> drain["http.Server.Shutdown<br/>wait up to PURPLEPANTHER_RUNNER_SHUTDOWN_TIMEOUT"]
    drain -->|drained| done["Exit cleanly"]
    drain -->|timeout| force["CleanupActive<br/>force rm -f tracked containers/volumes"]
    force --> failed["Return shutdown error"]
```

## 9. Worker job retry / outage behavior

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> running: worker ClaimJob (attempts++)
    running --> succeeded: scan + persist findings
    running --> queued: retryable error<br/>(backoff 5*2^attempts, max 300s)
    running --> dead: attempts >= max_attempts (3)<br/>recorded last_error
    queued --> running: retry when run_at <= now
    note right of queued
      Runner HTTP outage / 401 / 503 retryable
      infra failure fails the job so the queue retries.
      Scanner tool timeout/error can return 200 with
      outcome so coverage is recorded incomplete
      where partial results are reportable.
    end note
    note right of running
      Full-stack integration test stops scanner-runner,
      verifies a queued retry, restarts scanner-runner,
      and confirms the retried job succeeds (attempts >= 2).
    end note
```

## 10. Scan metadata persistence and API surfacing

```mermaid
flowchart LR
    subgraph worker["Worker"]
        sec["Secrets adapter result<br/>outcome, scanner_version, coverage"]
        syft["Syft enrichment detailed result<br/>mode, outcome, version, duration, limitations"]
        osvm["OSV-Scanner detailed result<br/>mode, outcome, version, duration, limitations"]
        cov["scanCoverage map"]
        sec --> cov
        syft --> cov
        osvm --> cov
    end
    cov -->|marshal JSON| update["UpdateScanRun<br/>coverage jsonb"]
    update --> db[("scan_runs.coverage")]
    db --> api["GET /api/v1/scan-runs<br/>returns coverage per scan run"]
    db --> ops["Operators see runner/local mode,<br/>outcome, version, limitations per scanner"]
```

## 11. Release and supply-chain pipeline

```mermaid
flowchart TD
    commit["Signed/tagged commit"] --> build["release-images workflow"]
    build --> matrix["Matrix targets:<br/>server, worker, runner,<br/>scanner-betterleaks, scanner-syft, scanner-osv"]
    matrix --> bases["Pinned base images<br/>Dockerfile @sha256 refs<br/>Syft + OSV image digest args"]
    matrix --> sbom["BuildKit image SBOM<br/>(required when push=true)"]
    matrix --> digest["Validate sha256 digest<br/>upload digest artifact"]
    digest --> push["Optional push to registry"]
    digest --> sign["Optional cosign sign image digest<br/>keyless"]
    sign --> verify["cosign verify identity<br/>issuer + workflow ref"]
    digest --> manifest["release-manifest job<br/>verify all 5 digests present/valid<br/>image-digests.txt + sha256sum"]
    manifest --> signmanifest["Optional cosign sign-blob<br/>image-digests.txt.sig"]
    manifest --> artifacts["Upload release manifest artifacts"]
    build --> checks["CI supply-chain job<br/>check-third-party-notices.sh:<br/>Dockerfile pins ↔ NOTICES,<br/>actions pinned by commit SHA,<br/>compose.prod digest enforcement"]
```

## 12. Platform analysis and publication flow

```mermaid
flowchart TD
    webhook["Signed GitHub webhook / manual scan"] --> job["PostgreSQL durable job"]
    job --> claim["Worker claims job with lease"]
    claim --> fetch["Fetch repository tarball / PR diff<br/>with installation token"]
    fetch --> extract["Bounded safe extraction"]
    extract --> secret["Secrets scan<br/>local or scanner-runner"]
    secret --> sca["SCA inventory parsers<br/>(npm, PyPI, Go, Cargo, Pipenv, Poetry,<br/>NuGet, Bundler, Composer, Maven, Gradle,<br/>Swift, Pub, Hex)<br/>+ Syft enrichment"]
    sca --> osvscan["Optional OSV-Scanner offline scan<br/>(local/runner/disabled)<br/>read-only OSV DB volume"]
    osvscan --> advisories["Advisory match + dedupe/fixed-version enrichment<br/>OSV querybatch generation + OSV-Scanner + fixture fallback"]
    advisories --> licenses["License policy"]
    licenses --> sboms["CycloneDX 1.6 + SPDX 2.3 SBOMs"]
    sboms --> ai["Optional AI SAST<br/>bounded read-only context + verification"]
    ai --> findings["Upsert findings + occurrences<br/>record scan run coverage metadata"]
    findings --> reconcile["Reconcile unobserved deterministic findings"]
    reconcile --> publish["Publish check run / consolidated PR comment<br/>via outbox-capable publisher"]
    publish --> remediation["Fix now remediation<br/>(optional, verified before fix PR)"]
    remediation --> verifyflow["Verification runner baseline/candidate<br/>→ fix PR if passed"]
```

Repository scans can optionally add a bounded shallow history clone and run
Betterleaks git mode through the scanner runner (`secrets_history` coverage).
Fork PR scans resolve the head revision from the fork repository or the base
repository's pull-request ref; standalone PR verification and fork remediation
follow the verification flow above.

## 13. Advisory sync (outbound network stays in control plane)

```mermaid
sequenceDiagram
    autonumber
    participant W as worker
    participant OSV as OSV querybatch API
    participant DB as PostgreSQL advisories

    W->>W: periodic osv.sync job
    W->>DB: ListOSVPackages(limit 5000)
    W->>OSV: bounded batch queries (<=500, 30s timeout,<br/>16 MiB body cap, outbound HTTPS)
    OSV-->>W: vulnerabilities
    W->>W: normalize severity/CVSS/affected versions
    W->>DB: atomic ApplyAdvisoryGeneration<br/>upsert current + withdraw missing
    W->>W: determine ecosystems (configured or inventory-derived)
    W->>OSV: conditional GET /{ecosystem}/all.zip<br/>(bounded, ETag/Last-Modified)
    OSV-->>W: zip archive or 304 not modified
    W->>DB: temp file + fsync + atomic rename into<br/>osvdb/osv-scalibr/{ecosystem}/all.zip
    W->>DB: FinishAdvisorySync stats (osv_db downloaded/not_modified/errors)
    Note over W,DB: Scanner containers never need egress;<br/>repository scans match against stored generation<br/>and optional read-only offline OSV database volume.
```

## 14. OSV-Scanner offline execution flow

```mermaid
sequenceDiagram
    autonumber
    participant W as worker<br/>(SCA + OSV scanner client)
    participant SR as scanner-runner<br/>(ROLE=scan)
    participant D as Docker daemon
    participant DB as osvdb volume<br/>(osv-scalibr/{ecosystem}/all.zip)
    participant OSV as OSV-Scanner container<br/>(--offline)

    W->>W: sca.Analyze + Syft enrichment<br/>build inventory + PURLs
    W->>SR: POST /v1/scan spec {scanner:"osv-scanner"}<br/>bounded workspace archive + bearer token
    SR->>D: validate configured OSV DB volume exists
    SR->>SR: check scanner-osv image + digest pin<br/>ensure image present
    SR->>D: create hardened scanner container<br/>network none, ro rootfs, cap-drop ALL,<br/>user 65534, PID/mem/CPU limits
    SR->>D: mount workspace ro /workspace<br/>and OSV DB volume ro /osv-db
    SR->>OSV: scan source --offline --recursive<br/>--format json --allow-no-lockfiles /workspace<br/>OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db
    OSV->>DB: read-only load all.zip
    OSV-->>SR: JSON findings + packages (exit 0/1)
    SR->>SR: normalize advisory ID/aliases/severity,<br/>fixed version, relative source path,<br/>extraction/no-source limitations
    SR->>D: rm -f container + workspace volumes (always)
    SR-->>W: scanapi.Result (findings/packages/outcome/version)
    W->>W: convert findings → advisory matches<br/>dedupe with querybatch/fixture matches<br/>enrich fixed versions
    W->>W: add missing packages; persist snapshot,<br/>findings, advisory_matches matcher=osv-scanner-v1
    W->>W: persist coverage.scanners.osv metadata
```

## 15. Broader inventory ecosystem coverage

```mermaid
flowchart LR
    repo["Repository workspace"] --> n1["npm package-lock/yarn"]
    repo --> n2["PyPI requirements/Pipfile/pyproject"]
    repo --> n3["Go go.mod"]
    repo --> n4["Rust Cargo.lock"]
    repo --> n5["NuGet packages.lock.json"]
    repo --> n6["Ruby Gemfile.lock"]
    repo --> n7["PHP composer.lock"]
    repo --> n8["Maven pom.xml / Gradle lockfile"]
    repo --> n9["Swift Package.resolved"]
    repo --> n10["Dart pubspec.lock"]
    repo --> n11["Elixir mix.lock"]
    n1 & n2 & n3 & n4 & n5 & n6 & n7 & n8 & n9 & n10 & n11 --> inv["Normalized inventory<br/>PURL + scope + source file"]
    inv --> syft["Syft runner enrichment"]
    inv --> osvexec["OSV-Scanner runner offline matching"]
    syft --> merged["Merged inventory + advisory matches<br/>+ SBOMs + license policy"]
    osvexec --> merged
```

## Operational references

- Production configuration and deployment: [production-runbook.md](./production-runbook.md)
- Scanner isolation details: [scanner-isolation.md](./scanner-isolation.md)
- Verification runner details: [verification-runners.md](./verification-runners.md)
- Main architecture and trust boundaries: [architecture.md](./architecture.md)
- Supply-chain notices and pins: [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)
