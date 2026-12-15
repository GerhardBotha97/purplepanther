# Functionality and vulnerability graph

The console's **Functionality graph** view renders one deterministic, bounded code
map per connected repository and overlays active security findings on top of it.

## Map lifecycle

- Every synced repository gets its own row in `repository_graphs` (latest snapshot
  is served by `GET /api/v1/repositories/{id}/graph`).
- Full repository scans and demo scans build a map alongside the discovery profile.
- The worker also runs lightweight `graph.repository` jobs in the background
  (bounded to 5 active jobs at a time) for repositories without a map or whose
  latest snapshot was built by an older `extractor_version`.
- A default-branch push webhook queues a fresh map build for that revision.
- Maintainers can queue or retry a map with `POST /api/v1/repositories/{id}/graph`.
- Failed jobs are retried with queue backoff, then marked dead and skipped by the
  automatic backfill for 24 hours to avoid looping on inaccessible/empty repos.
  The map roster shows `ready`, `building`, `pending`, or `failed` and surfaces the
  last error for failed builds.
- Retention prunes superseded snapshots older than the configured retention
  window while always keeping the latest snapshot per repository.

## Extraction

- Go: standard-library `go/parser` + `go/ast` for declarations, imports, and
  resolved same-package/imported-package call edges.
- TypeScript/JavaScript and Python: bounded line scanners for declarations,
  imports (including Python relative imports), and relative import resolution.
- Manifests, workflows, and documentation from the discovery rules.
- No repository code is executed and no model is called. Only paths, symbol
  names, line spans, layout positions, and short explanations are stored.

## Limits and budgets

- Up to 140 source files, 30 manifests, 10 docs, 420 symbols, 800 base nodes,
  2500 edges, 16 subsystems, 512 KiB per parsed file.
- Edges carry provenance (`EXTRACTED` or `INFERRED`), confidence, a readable
  reason, path, and line.
- Layout positions are precomputed so the browser does not run a force layout.

## Vulnerability overlay

- `GET /api/v1/repositories/{id}/graph` returns the snapshot together with all
  active findings for that repository (bounded to 5000) so overlays are complete
  even when the global findings queue is paginated.
- Active findings on files that were not indexed become synthetic **hotspot**
  nodes attached to the nearest subsystem. Synthetic hotspots are capped at 80
  per repository, prioritised by severity and finding count; remaining findings
  still aggregate into their subsystem.
- Nodes with findings are tinted toward their worst severity, scaled by finding
  count, and ringed. The risk panel exposes severity counts, severity filtering,
  and ranked clickable hotspots; the list view mirrors the same risk ordering.
- The canvas is hidden from assistive technology; the list view is a complete
  accessible alternative. `prefers-reduced-motion` and missing WebGL fall back
  gracefully.

## Snapshot schema

Snapshots are JSON documents with `schema_version` (shape) and
`extractor_version` (extraction/layout rules), plus `stats`, `limitations`,
`subsystems`, `nodes`, `edges`, and `insights` (`hubs`, import `cycles`).
