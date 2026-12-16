import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, Boxes, FolderGit2, ListTree, Orbit, RotateCcw, Search, ShieldAlert, Sparkles, X } from "lucide-react";
import { GraphScene } from "./GraphScene";
import { GraphListView } from "./GraphListView";
import { NodeDetailPanel } from "./NodeDetailPanel";
import { buildFindingOverlay } from "./findings";
import { KIND_LABELS, severityColor, severityRank, subsystemColorMap } from "./types";
import type { GraphFinding, GraphNode, GraphNodeKind, GraphRepository, RepositoryGraphRecord } from "./types";
import "./graph.css";

type FunctionalityGraphProps = {
  repositories: GraphRepository[];
  initialRepositoryId?: string;
  findings: GraphFinding[];
  refreshKey?: number;
  canRequestGraph?: boolean;
  loadGraph: (repositoryId: string) => Promise<RepositoryGraphRecord>;
  onRequestGraph?: (repositoryId: string) => Promise<void>;
  onRefresh?: () => void;
  onRepositoryChange?: (repository: GraphRepository) => void;
  onSelectFinding: (id: string) => void;
};

type LoadedMapSummary = {
  nodes: number;
  edges: number;
  subsystems: number;
  revision?: string;
  updatedAt?: string;
};

type ViewMode = "3d" | "list";
type RiskFilter = "all" | "critical" | "high" | "medium" | "low";

const RISK_FILTERS: Array<{ id: Exclude<RiskFilter, "all">; label: string }> = [
  { id: "critical", label: "Critical+" },
  { id: "high", label: "High+" },
  { id: "medium", label: "Medium+" },
  { id: "low", label: "Low+" },
];

function readHashParams(): URLSearchParams {
  const queryIndex = window.location.hash.indexOf("?");
  return new URLSearchParams(queryIndex >= 0 ? window.location.hash.slice(queryIndex + 1) : "");
}

function detectWebGL(): boolean {
  try {
    const canvas = document.createElement("canvas");
    return !!(window.WebGLRenderingContext && (canvas.getContext("webgl2") || canvas.getContext("webgl")));
  } catch {
    return false;
  }
}

function useReducedMotion(): boolean {
  const [reduced, setReduced] = useState(() => {
    if (typeof window === "undefined" || !window.matchMedia) return false;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  });
  useEffect(() => {
    if (!window.matchMedia) return;
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const listener = () => setReduced(media.matches);
    media.addEventListener?.("change", listener);
    return () => media.removeEventListener?.("change", listener);
  }, []);
  return reduced;
}

function matchesTokens(node: GraphNode, tokens: string[]): boolean {
  if (tokens.length === 0) return true;
  const haystack = `${node.label} ${node.qualified_name ?? ""} ${node.path ?? ""} ${node.subsystem} ${node.symbol_kind ?? ""}`.toLowerCase();
  return tokens.every((token) => haystack.includes(token));
}

const timestampFormatter = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});

function formatTimestamp(value?: string): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return timestampFormatter.format(date);
}

export default function FunctionalityGraph({
  repositories,
  initialRepositoryId,
  findings,
  refreshKey = 0,
  canRequestGraph = false,
  loadGraph,
  onRequestGraph,
  onRefresh,
  onRepositoryChange,
  onSelectFinding,
}: FunctionalityGraphProps) {
  const loadGraphRef = useRef(loadGraph);
  loadGraphRef.current = loadGraph;
  const reducedMotion = useReducedMotion();
  const [webglOk, setWebglOk] = useState(() => detectWebGL());

  const [selectedRepoId, setSelectedRepoId] = useState(() => {
    const hashRepo = readHashParams().get("repo");
    if (initialRepositoryId && repositories.some((repo) => repo.id === initialRepositoryId)) return initialRepositoryId;
    if (hashRepo && repositories.some((repo) => repo.id === hashRepo)) return hashRepo;
    return repositories[0]?.id ?? "";
  });
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(() => readHashParams().get("node"));
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [record, setRecord] = useState<RepositoryGraphRecord | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [reloadKey, setReloadKey] = useState(0);
  const [loadedMaps, setLoadedMaps] = useState<Record<string, LoadedMapSummary>>({});
  const [requestingGraph, setRequestingGraph] = useState(false);
  const [graphRequestMessage, setGraphRequestMessage] = useState("");
  const rosterRef = useRef<HTMLDivElement | null>(null);

  const [search, setSearch] = useState("");
  const [kindFilter, setKindFilter] = useState<"all" | GraphNodeKind>("all");
  const [subsystemFilter, setSubsystemFilter] = useState("all");
  const [showExtracted, setShowExtracted] = useState(true);
  const [showInferred, setShowInferred] = useState(true);
  const [riskFilter, setRiskFilter] = useState<RiskFilter>("all");
  const [viewMode, setViewMode] = useState<ViewMode>(() => (detectWebGL() ? "3d" : "list"));
  const [resetSignal, setResetSignal] = useState(0);

  // Keep the selected repository valid when access or repository list changes.
  useEffect(() => {
    if (repositories.length === 0) return;
    if (!repositories.some((repo) => repo.id === selectedRepoId)) {
      const hashRepo = readHashParams().get("repo");
      const next = repositories.find((repo) => repo.id === hashRepo)?.id ?? repositories[0].id;
      setSelectedRepoId(next);
      // On the first load repositories may arrive after this component mounts;
      // keep a deep-linked node selection while recovering the repository.
      if (selectedRepoId) setSelectedNodeId(null);
    }
  }, [repositories, selectedRepoId]);

  useEffect(() => {
    if (!initialRepositoryId || initialRepositoryId === selectedRepoId) return;
    if (!repositories.some((repo) => repo.id === initialRepositoryId)) return;
    setSelectedRepoId(initialRepositoryId);
    setSelectedNodeId(null);
  }, [initialRepositoryId, repositories, selectedRepoId]);

  // Reset transient filters when switching repositories.
  useEffect(() => {
    setSearch("");
    setKindFilter("all");
    setSubsystemFilter("all");
    setShowExtracted(true);
    setShowInferred(true);
    setRiskFilter("all");
    setHoveredId(null);
  }, [selectedRepoId]);

  useEffect(() => {
    if (!selectedRepoId) {
      setRecord(null);
      setError("");
      return;
    }
    let active = true;
    setLoading(true);
    setError("");
    setGraphRequestMessage("");
    setRecord(null);
    loadGraphRef.current(selectedRepoId)
      .then((data) => {
        if (!active) return;
        if (!data?.graph || !Array.isArray(data.graph.nodes) || !Array.isArray(data.graph.edges)) {
          throw new Error("Repository graph snapshot is invalid");
        }
        setRecord(data);
        setLoadedMaps((previous) => ({
          ...previous,
          [selectedRepoId]: {
            nodes: data.graph.stats.nodes,
            edges: data.graph.stats.edges,
            subsystems: data.graph.stats.subsystems,
            revision: data.revision || data.graph.revision,
            updatedAt: data.created_at,
          },
        }));
      })
      .catch((cause) => {
        if (active) setError(cause instanceof Error ? cause.message : "Unable to load functionality graph");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedRepoId, reloadKey, refreshKey]);

  const baseSnapshot = record?.graph ?? null;
  const overlayFindings = useMemo(() => {
    const fromProps = findings.filter((finding) => finding.repository_id === selectedRepoId);
    const fromRecord = record?.findings;
    if (!fromRecord) return fromProps;
    if (fromProps.length === 0) return fromRecord;
    const merged = new Map<string, GraphFinding>();
    for (const finding of fromRecord) merged.set(finding.id, finding);
    for (const finding of fromProps) merged.set(finding.id, finding);
    return [...merged.values()];
  }, [findings, record?.findings, selectedRepoId]);
  const findingIndex = useMemo(
    () => buildFindingOverlay(baseSnapshot, selectedRepoId, overlayFindings),
    [baseSnapshot, selectedRepoId, overlayFindings],
  );
  const snapshot = findingIndex.snapshot;
  const nodeById = useMemo(() => new Map((snapshot?.nodes ?? []).map((node) => [node.id, node])), [snapshot]);
  const colorFor = useMemo(() => subsystemColorMap(snapshot?.subsystems ?? []), [snapshot]);
  const hubIds = useMemo(
    () => new Set((snapshot?.insights.hubs ?? []).slice(0, 3).map((hub) => hub.id)),
    [snapshot],
  );

  useEffect(() => {
    if (!snapshot) return;
    if (selectedNodeId && !nodeById.has(selectedNodeId)) setSelectedNodeId(null);
  }, [snapshot, nodeById, selectedNodeId]);

  useEffect(() => {
    if (!selectedRepoId) return;
    const params = new URLSearchParams();
    params.set("repo", selectedRepoId);
    if (selectedNodeId) params.set("node", selectedNodeId);
    const nextHash = `#graph?${params.toString()}`;
    if (window.location.hash !== nextHash) window.history.replaceState(null, "", nextHash);
  }, [selectedRepoId, selectedNodeId]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && selectedNodeId) setSelectedNodeId(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedNodeId]);

  const searchTokens = useMemo(() => search.trim().toLowerCase().split(/\s+/).filter(Boolean), [search]);
  const baseNodes = useMemo(() => {
    if (!snapshot) return [];
    return snapshot.nodes.filter((node) => {
      if (kindFilter !== "all" && node.kind !== kindFilter) return false;
      if (subsystemFilter !== "all" && node.subsystem !== subsystemFilter) return false;
      if (riskFilter !== "all") {
        const summary = findingIndex.byNode.get(node.id);
        if (!summary || severityRank(summary.maxSeverity) > severityRank(riskFilter)) return false;
      }
      return true;
    });
  }, [snapshot, kindFilter, subsystemFilter, riskFilter, findingIndex]);
  const visibleNodeIds = useMemo(() => new Set(baseNodes.map((node) => node.id)), [baseNodes]);
  const visibleEdges = useMemo(() => {
    if (!snapshot) return [];
    return snapshot.edges.filter((edge) => {
      if (!visibleNodeIds.has(edge.source) || !visibleNodeIds.has(edge.target)) return false;
      if (edge.provenance === "EXTRACTED" && !showExtracted) return false;
      if (edge.provenance !== "EXTRACTED" && !showInferred) return false;
      return true;
    });
  }, [snapshot, visibleNodeIds, showExtracted, showInferred]);
  const highlightIds = useMemo(() => {
    if (searchTokens.length === 0) return new Set<string>();
    const matches = new Set<string>();
    for (const node of baseNodes) {
      if (matchesTokens(node, searchTokens)) matches.add(node.id);
    }
    return matches;
  }, [baseNodes, searchTokens]);
  const listNodes = useMemo(
    () => (searchTokens.length === 0 ? baseNodes : baseNodes.filter((node) => matchesTokens(node, searchTokens))),
    [baseNodes, searchTokens],
  );

  const visibleTargets = useMemo(
    () => findingIndex.targets.filter((target) => visibleNodeIds.has(target.nodeId)),
    [findingIndex.targets, visibleNodeIds],
  );
  const selectedRepoMeta = useMemo(
    () => repositories.find((repo) => repo.id === selectedRepoId),
    [repositories, selectedRepoId],
  );
  const missingGraphError = error.toLowerCase().includes("no repository graph");
  const selectedNode = selectedNodeId ? nodeById.get(selectedNodeId) ?? null : null;
  const linkedFindings = selectedNodeId ? findingIndex.findingsByNode.get(selectedNodeId) ?? [] : [];
  const effectiveView: ViewMode = viewMode === "3d" && webglOk ? "3d" : "list";
  const hasFilters =
    search.trim().length > 0 ||
    kindFilter !== "all" ||
    subsystemFilter !== "all" ||
    !showExtracted ||
    !showInferred ||
    riskFilter !== "all";

  const clearFilters = useCallback(() => {
    setSearch("");
    setKindFilter("all");
    setSubsystemFilter("all");
    setShowExtracted(true);
    setShowInferred(true);
    setRiskFilter("all");
  }, []);

  const refreshMapsRef = useRef(onRefresh);
  refreshMapsRef.current = onRefresh;
  useEffect(() => {
    const pending = repositories.some(
      (repo) => !repo.graph_id && !loadedMaps[repo.id] && (repo.graph_status === "pending" || repo.graph_status === "building" || !repo.graph_status),
    );
    if (!pending || !refreshMapsRef.current) return;
    const timer = window.setInterval(() => {
      refreshMapsRef.current?.();
      if (selectedRepoId && !record && error.toLowerCase().includes("no repository graph")) {
        setReloadKey((key) => key + 1);
      }
    }, 8000);
    return () => window.clearInterval(timer);
  }, [repositories, loadedMaps, selectedRepoId, record, error]);

  const handleRepoChange = useCallback(
    (id: string) => {
      setSelectedRepoId(id);
      setSelectedNodeId(null);
      setHoveredId(null);
      setGraphRequestMessage("");
      const repo = repositories.find((item) => item.id === id);
      if (repo) onRepositoryChange?.(repo);
    },
    [onRepositoryChange, repositories],
  );

  const summaryFor = useCallback(
    (repo: GraphRepository): LoadedMapSummary | null => {
      const live = loadedMaps[repo.id];
      if (live) return live;
      if (!repo.graph_id) return null;
      return {
        nodes: repo.graph_nodes ?? 0,
        edges: repo.graph_edges ?? 0,
        subsystems: repo.graph_subsystems ?? 0,
        revision: repo.graph_revision,
        updatedAt: repo.graph_updated_at,
      };
    },
    [loadedMaps],
  );

  useEffect(() => {
    const container = rosterRef.current;
    if (!container) return;
    const active = container.querySelector<HTMLElement>(".fg-map-card.active");
    if (!active) return;
    const containerRect = container.getBoundingClientRect();
    const activeRect = active.getBoundingClientRect();
    const target = Math.max(
      0,
      container.scrollLeft +
        (activeRect.left - containerRect.left) -
        (container.clientWidth - activeRect.width) / 2,
    );
    const distance = Math.abs(target - container.scrollLeft);
    container.scrollTo({
      left: target,
      behavior: reducedMotion || distance > 1200 ? "auto" : "smooth",
    });
  }, [selectedRepoId, repositories.length, reducedMotion]);

  const requestGraph = useCallback(async () => {
    if (!selectedRepoId || !onRequestGraph) return;
    setRequestingGraph(true);
    setGraphRequestMessage("");
    try {
      await onRequestGraph(selectedRepoId);
      setGraphRequestMessage("Map generation queued. It will appear here once the background job finishes.");
      window.setTimeout(() => {
        setReloadKey((key) => key + 1);
        onRefresh?.();
      }, 4000);
    } catch (cause) {
      setGraphRequestMessage(cause instanceof Error ? cause.message : "Unable to queue map generation");
    } finally {
      setRequestingGraph(false);
    }
  }, [onRefresh, onRequestGraph, selectedRepoId]);

  const handleSelectNode = useCallback((id: string) => {
    setSelectedNodeId(id);
  }, []);
  const handleSceneSelect = useCallback((id: string | null) => {
    setSelectedNodeId(id);
  }, []);
  const handleWebGLError = useCallback(() => {
    setWebglOk(false);
    setViewMode("list");
  }, []);

  const revisionLabel = (record?.revision || snapshot?.revision || "").slice(0, 10);
  const generatedLabel = formatTimestamp(record?.created_at);

  if (repositories.length === 0) {
    return (
      <div className="page-stack fg-page">
        <section className="panel fg-state-panel">
          <span className="fg-state-icon"><Boxes size={22} /></span>
          <h2>No repositories yet</h2>
          <p className="subtle">Connect a repository or run the demo scan, then scan it to generate a functionality graph.</p>
        </section>
      </div>
    );
  }

  return (
    <div className="page-stack fg-page">
      <section className="panel fg-intro">
        <div className="fg-intro-main">
          <div>
            <h2>Repository functionality graph</h2>
            <p className="subtle">
              Deterministic map of subsystems, modules, and symbols with explained connections — hotspots tinted and ringed by active finding severity.
            </p>
          </div>
          <label className="fg-repo-picker">
            <span>Repository</span>
            <select value={selectedRepoId} onChange={(event) => handleRepoChange(event.target.value)} aria-label="Repository">
              {repositories.map((repo) => (
                <option key={repo.id} value={repo.id}>{repo.full_name}</option>
              ))}
            </select>
          </label>
        </div>
        {snapshot ? (
          <>
            <div className="fg-meta-row">
              <span className="fg-meta-pill">{snapshot.stats.nodes} nodes</span>
              <span className="fg-meta-pill">{snapshot.stats.edges} edges</span>
              <span className="fg-meta-pill">{snapshot.stats.subsystems} subsystems</span>
              <span className="fg-meta-pill">{snapshot.stats.files_indexed} files indexed</span>
              {revisionLabel ? <span className="fg-meta-pill mono">rev {revisionLabel}</span> : null}
              {generatedLabel ? <span className="fg-meta-pill">{generatedLabel}</span> : null}
              {snapshot.stats.truncated ? <span className="fg-meta-pill bounded" title="The snapshot hit a configured size budget.">bounded</span> : null}
              {snapshot.stats.languages.map((language) => (
                <span className="fg-meta-pill language" key={language.language}>
                  {language.language} · {language.files} {language.files === 1 ? "file" : "files"}
                </span>
              ))}
            </div>
            {(snapshot.limitations ?? []).length > 0 ? (
              <details className="fg-limitations">
                <summary>Snapshot notes ({snapshot.limitations!.length})</summary>
                <ul>
                  {snapshot.limitations!.map((limitation) => (
                    <li key={limitation}>{limitation}</li>
                  ))}
                </ul>
              </details>
            ) : null}
          </>
        ) : null}
      </section>

      <section className="panel fg-roster-panel" aria-label="Repository maps">
        <div className="fg-roster-head">
          <div>
            <h3>Repository maps</h3>
            <p className="subtle">One map per connected repository. Background map builds run for every synced repository, with or without a full scan.</p>
          </div>
          <span className="fg-roster-count">
            {(() => {
              const ready = repositories.filter((repo) => summaryFor(repo)).length;
              if (ready === repositories.length) {
                return `${repositories.length} ${repositories.length === 1 ? "map" : "maps"}`;
              }
              return `${ready} of ${repositories.length} maps ready`;
            })()}
          </span>
        </div>
        <div className="fg-map-roster" role="group" aria-label="Choose a repository map" ref={rosterRef}>
          {repositories.map((repo) => {
            const summary = summaryFor(repo);
            const active = repo.id === selectedRepoId;
            const findingsCount = repo.open_findings ?? 0;
            const status = summary ? "ready" : repo.graph_status ?? "pending";
            const cardTitle = repo.graph_error ? `${repo.full_name} — ${repo.graph_error}` : repo.full_name;
            return (
              <button
                key={repo.id}
                type="button"
                className={active ? "fg-map-card active" : "fg-map-card"}
                aria-pressed={active}
                title={cardTitle}
                onClick={() => handleRepoChange(repo.id)}
              >
                <span className="fg-map-card-name">
                  <FolderGit2 size={13} />
                  <span>{repo.full_name}</span>
                </span>
                <span className="fg-map-card-meta">
                  {status === "ready" && summary ? (
                    <>
                      <span className="fg-map-ready-dot" />
                      {summary.nodes} nodes · {summary.subsystems} subsystems
                    </>
                  ) : status === "failed" ? (
                    <>
                      <span className="fg-map-failed-dot" />
                      Map failed
                    </>
                  ) : status === "building" ? (
                    <>
                      <span className="fg-map-pending-dot" />
                      Building map…
                    </>
                  ) : (
                    <>
                      <span className="fg-map-pending-dot" />
                      Map pending
                    </>
                  )}
                </span>
                <span className="fg-map-card-foot">
                  <span>{summary?.updatedAt ? formatTimestamp(summary.updatedAt) : repo.private ? "Private" : "Public"}</span>
                  {findingsCount > 0 ? (
                    <span className="fg-map-findings">
                      <i className="fg-dot" style={{ background: "#fb7185" }} />
                      {findingsCount} {findingsCount === 1 ? "finding" : "findings"}
                    </span>
                  ) : (
                    <span className="fg-map-clean">No open findings</span>
                  )}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="panel fg-graph-panel" aria-busy={loading}>
        {loading ? (
          <div className="fg-state-panel" role="status">
            <span className="fg-state-icon"><Orbit size={22} className="spin-slow" /></span>
            <h2>Building view…</h2>
            <p className="subtle">Loading the latest functionality graph snapshot for this repository.</p>
            <div className="fg-loading-bars" aria-hidden="true">
              <span /><span /><span />
            </div>
          </div>
        ) : error ? (
          <div className="fg-state-panel" role="alert">
            <span className="fg-state-icon error"><AlertTriangle size={22} /></span>
            <h2>
              {!missingGraphError
                ? "Unable to load graph"
                : selectedRepoMeta?.graph_status === "failed"
                  ? "Map build failed"
                  : "Map is being prepared"}
            </h2>
            <p className="subtle">
              {!missingGraphError
                ? error
                : selectedRepoMeta?.graph_status === "failed"
                  ? `The background map build failed: ${selectedRepoMeta.graph_error || "unknown upstream error"}. You can retry it below.`
                  : "This repository does not have a map snapshot yet. Maps are built automatically in the background — you can also queue one now or refresh in a moment."}
            </p>
            <div className="fg-state-actions">
              {missingGraphError && canRequestGraph && onRequestGraph ? (
                <button type="button" className="button" onClick={() => void requestGraph()} disabled={requestingGraph}>
                  {requestingGraph ? "Queuing…" : selectedRepoMeta?.graph_status === "failed" ? "Retry map build" : "Generate map"}
                </button>
              ) : null}
              {missingGraphError && onRefresh ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => {
                    onRefresh?.();
                    setReloadKey((key) => key + 1);
                  }}
                >
                  Refresh map
                </button>
              ) : null}
              {!missingGraphError ? (
                <button type="button" className="button" onClick={() => setReloadKey((key) => key + 1)}>
                  Retry
                </button>
              ) : null}
            </div>
            {graphRequestMessage ? <p className="subtle fg-request-message" role="status" aria-live="polite">{graphRequestMessage}</p> : null}
          </div>
        ) : !snapshot ? (
          <div className="fg-state-panel">
            <span className="fg-state-icon"><Boxes size={22} /></span>
            <h2>Select a repository</h2>
            <p className="subtle">Choose a repository above to inspect its functionality graph.</p>
          </div>
        ) : (
          <>
            <div className="fg-toolbar" role="search">
              <label className="fg-search">
                <Search size={15} />
                <input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Search symbols, files…"
                  aria-label="Search graph"
                />
                {search ? (
                  <button type="button" className="fg-clear-search" onClick={() => setSearch("")} aria-label="Clear search">
                    <X size={13} />
                  </button>
                ) : null}
              </label>
              <label className="fg-select">
                <select value={kindFilter} onChange={(event) => setKindFilter(event.target.value as "all" | GraphNodeKind)} aria-label="Filter by kind">
                  <option value="all">All kinds</option>
                  <option value="subsystem">Subsystems</option>
                  <option value="module">Modules</option>
                  <option value="symbol">Symbols</option>
                  <option value="manifest">Manifests</option>
                  <option value="doc">Docs</option>
                  <option value="hotspot">Hotspots</option>
                </select>
              </label>
              <label className="fg-select">
                <select value={subsystemFilter} onChange={(event) => setSubsystemFilter(event.target.value)} aria-label="Filter by subsystem">
                  <option value="all">All subsystems</option>
                  {snapshot.subsystems.map((subsystem) => (
                    <option key={subsystem.id} value={subsystem.id}>{subsystem.id}</option>
                  ))}
                </select>
              </label>
              <div className="fg-toggle-group" role="group" aria-label="Edge provenance">
                <button
                  type="button"
                  className={showExtracted ? "fg-toggle active" : "fg-toggle"}
                  aria-pressed={showExtracted}
                  onClick={() => setShowExtracted((value) => !value)}
                >
                  <span className="fg-edge-swatch extracted" /> Extracted
                </button>
                <button
                  type="button"
                  className={showInferred ? "fg-toggle active" : "fg-toggle"}
                  aria-pressed={showInferred}
                  onClick={() => setShowInferred((value) => !value)}
                >
                  <span className="fg-edge-swatch inferred" /> Inferred
                </button>
              </div>
              <label className="fg-select">
                <select
                  value={riskFilter}
                  onChange={(event) => setRiskFilter(event.target.value as RiskFilter)}
                  aria-label="Filter by risk severity"
                >
                  <option value="all">All nodes</option>
                  {RISK_FILTERS.map((filter) => (
                    <option key={filter.id} value={filter.id}>{filter.label}</option>
                  ))}
                </select>
              </label>
              {hasFilters ? (
                <button type="button" className="text-button fg-clear-filters" onClick={clearFilters}>
                  Clear filters
                </button>
              ) : null}
              <div className="fg-toolbar-spacer" />
              <div className="fg-view-toggle" role="group" aria-label="View mode">
                <button
                  type="button"
                  className={effectiveView === "3d" ? "active" : ""}
                  aria-pressed={effectiveView === "3d"}
                  disabled={!webglOk}
                  title={webglOk ? "3D constellation view" : "WebGL is unavailable in this browser"}
                  onClick={() => setViewMode("3d")}
                >
                  <Orbit size={14} /> 3D
                </button>
                <button
                  type="button"
                  className={effectiveView === "list" ? "active" : ""}
                  aria-pressed={effectiveView === "list"}
                  onClick={() => setViewMode("list")}
                >
                  <ListTree size={14} /> List
                </button>
              </div>
              {effectiveView === "3d" ? (
                <button
                  type="button"
                  className="fg-icon-button"
                  title="Reset camera"
                  aria-label="Reset camera"
                  onClick={() => setResetSignal((signal) => signal + 1)}
                >
                  <RotateCcw size={14} />
                </button>
              ) : null}
            </div>

            {effectiveView === "3d" ? (
              <div className="fg-stage fg-stage-3d">
                <GraphScene
                  graphKey={`${selectedRepoId}:${record?.id ?? ""}:${record?.revision ?? ""}`}
                  nodes={baseNodes}
                  edges={visibleEdges}
                  colorFor={colorFor}
                  selectedId={selectedNodeId}
                  hoveredId={hoveredId}
                  highlightIds={highlightIds}
                  findingsByNode={findingIndex.byNode}
                  hubIds={hubIds}
                  resetSignal={resetSignal}
                  reducedMotion={reducedMotion}
                  onHover={setHoveredId}
                  onSelect={handleSceneSelect}
                  onWebGLError={handleWebGLError}
                />

                <div className="fg-stage-count">{baseNodes.length} nodes · {visibleEdges.length} edges</div>

                {searchTokens.length > 0 && highlightIds.size === 0 ? (
                  <div className="fg-search-empty">No nodes match “{search.trim()}”.</div>
                ) : null}

                <div className="fg-legend">
                  <div className="fg-legend-title">Subsystems</div>
                  <div className="fg-legend-subsystems">
                    {snapshot.subsystems.map((subsystem) => {
                      const color = colorFor.get(subsystem.id) ?? "#94a3b8";
                      const active = subsystemFilter === subsystem.id;
                      return (
                        <button
                          key={subsystem.id}
                          type="button"
                          className={active ? "fg-legend-item active" : "fg-legend-item"}
                          title={`Filter to ${subsystem.id}`}
                          aria-pressed={active}
                          onClick={() => setSubsystemFilter(active ? "all" : subsystem.id)}
                        >
                          <span className="fg-dot" style={{ background: color, boxShadow: `0 0 10px ${color}` }} />
                          <span className="fg-legend-label">{subsystem.id}</span>
                          <span className="fg-legend-count">{subsystem.node_count}</span>
                        </button>
                      );
                    })}
                  </div>
                  <div className="fg-legend-edges">
                    <span><i className="fg-edge-swatch extracted" /> Extracted</span>
                    <span><i className="fg-edge-swatch inferred" /> Inferred</span>
                  </div>
                  <div className="fg-legend-severity" aria-label="Finding severity legend">
                    {(["critical", "high", "medium", "low"] as const).map((severity) => (
                      <span key={severity} className="fg-severity-legend">
                        <i className="fg-dot" style={{ background: severityColor(severity), boxShadow: `0 0 8px ${severityColor(severity)}` }} />
                        {severity}
                      </span>
                    ))}
                  </div>
                </div>

                {!selectedNode ? (
                  <div className="fg-insights">
                    <div className="fg-insights-head">
                      <ShieldAlert size={14} />
                      <span>Vulnerabilities</span>
                      {findingIndex.activeCount > 0 ? <span className="fg-insights-total">{findingIndex.activeCount}</span> : null}
                    </div>
                    {findingIndex.activeCount > 0 ? (
                      <>
                        <div className="fg-risk-chips" role="group" aria-label="Filter by minimum severity">
                          {(["critical", "high", "medium", "low"] as const).map((severity) => {
                            const count = findingIndex.severityCounts[severity] ?? 0;
                            if (count === 0) return null;
                            const active = riskFilter === severity;
                            const color = severityColor(severity);
                            return (
                              <button
                                key={severity}
                                type="button"
                                className={active ? "fg-risk-chip active" : "fg-risk-chip"}
                                style={active ? { borderColor: color, background: `${color}22` } : undefined}
                                aria-pressed={active}
                                title={`Show ${severity} and above`}
                                onClick={() => setRiskFilter(active ? "all" : severity)}
                              >
                                <span className="fg-dot" style={{ background: color, boxShadow: `0 0 8px ${color}` }} />
                                <span>{severity}</span>
                                <strong>{count}</strong>
                              </button>
                            );
                          })}
                        </div>
                        {visibleTargets.length > 0 ? (
                          <div className="fg-hub-list">
                            {visibleTargets.slice(0, 6).map((target) => {
                              const color = severityColor(target.summary.maxSeverity);
                              return (
                                <button
                                  key={target.nodeId}
                                  type="button"
                                  className="fg-hub-item fg-risk-target"
                                  title={`${target.subsystem} · ${target.count} ${target.count === 1 ? "finding" : "findings"}`}
                                  onClick={() => handleSelectNode(target.nodeId)}
                                >
                                  <span className="fg-dot" style={{ background: color, boxShadow: `0 0 10px ${color}` }} />
                                  <span className="fg-hub-label">{target.label}</span>
                                  <span className="fg-hub-degree">{target.count}</span>
                                </button>
                              );
                            })}
                          </div>
                        ) : (
                          <p className="fg-muted-note">No hotspots match the current risk filter.</p>
                        )}
                      </>
                    ) : (
                      <p className="fg-muted-note">No active findings for this repository.</p>
                    )}
                    {(snapshot.insights.hubs ?? []).length > 0 ? (
                      <div className="fg-cycles">
                        <div className="fg-insights-head">
                          <Sparkles size={13} />
                          <span>Most connected</span>
                        </div>
                        <div className="fg-hub-list">
                          {snapshot.insights.hubs.slice(0, 4).map((hub) => (
                            <button key={hub.id} type="button" className="fg-hub-item" onClick={() => handleSelectNode(hub.id)}>
                              <span className="fg-dot" style={{ background: colorFor.get(hub.subsystem) ?? "#94a3b8" }} />
                              <span className="fg-hub-label">{hub.label}</span>
                              <span className="fg-hub-degree">{hub.degree}</span>
                            </button>
                          ))}
                        </div>
                      </div>
                    ) : null}
                    {(snapshot.insights.cycles ?? []).length > 0 ? (
                      <div className="fg-cycles">
                        <div className="fg-insights-head"><span>Import cycles</span></div>
                        {(snapshot.insights.cycles ?? []).map((cycle) => {
                          const labels = cycle.map((id) => nodeById.get(id)?.label ?? id);
                          const first = cycle[0];
                          return (
                            <button
                              key={cycle.join(">")}
                              type="button"
                              className="fg-cycle-item"
                              title={cycle.map((id) => nodeById.get(id)?.path ?? id).join(" → ")}
                              onClick={() => first && handleSelectNode(first)}
                            >
                              {labels.join(" → ")}
                            </button>
                          );
                        })}
                      </div>
                    ) : null}
                  </div>
                ) : null}

                {selectedNode ? (
                  <NodeDetailPanel
                    node={selectedNode}
                    nodeById={nodeById}
                    snapshot={snapshot}
                    findingsByNode={findingIndex.byNode}
                    linkedFindings={linkedFindings}
                    colorFor={colorFor}
                    onSelectNode={handleSelectNode}
                    onSelectFinding={onSelectFinding}
                    onClose={() => setSelectedNodeId(null)}
                  />
                ) : null}

                <div className="fg-controls-hint">Drag to orbit · scroll to zoom · click a node</div>
              </div>
            ) : (
              <div className="fg-stage fg-stage-list">
                {!webglOk ? (
                  <div className="fg-webgl-banner">
                    <AlertTriangle size={14} /> WebGL is unavailable in this browser; showing the accessible list view.
                  </div>
                ) : null}
                {searchTokens.length > 0 ? (
                  <div className="fg-list-summary">
                    {listNodes.length} {listNodes.length === 1 ? "match" : "matches"} for “{search.trim()}”
                  </div>
                ) : null}
                <div className={selectedNode ? "fg-list-layout with-detail" : "fg-list-layout"}>
                  <div className="fg-list-scroll">
                    <GraphListView
                      nodes={listNodes}
                      findingsByNode={findingIndex.byNode}
                      colorFor={colorFor}
                      selectedId={selectedNodeId}
                      prioritizeFindings={riskFilter !== "all"}
                      onSelect={handleSelectNode}
                    />
                  </div>
                  {selectedNode ? (
                    <NodeDetailPanel
                      node={selectedNode}
                      nodeById={nodeById}
                      snapshot={snapshot}
                      findingsByNode={findingIndex.byNode}
                      linkedFindings={linkedFindings}
                      colorFor={colorFor}
                      inline
                      onSelectNode={handleSelectNode}
                      onSelectFinding={onSelectFinding}
                      onClose={() => setSelectedNodeId(null)}
                    />
                  ) : null}
                </div>
              </div>
            )}

            <div className="fg-footnote">
              <span>
                {KIND_LABELS.subsystem}s, modules, hotspots, and top symbols are extracted locally with no model calls. Nodes tinted and ringed by severity carry active findings — select one to inspect explained edges and open linked findings.
              </span>
              {findingIndex.activeCount > 0 ? (
                <span className="fg-finding-badge">
                  <span className="fg-ring-swatch" />
                  {findingIndex.mappedCount > 0
                    ? `${findingIndex.mappedCount} of ${findingIndex.activeCount} active ${findingIndex.activeCount === 1 ? "finding" : "findings"} overlaid on graph nodes`
                    : `${findingIndex.activeCount} active ${findingIndex.activeCount === 1 ? "finding" : "findings"} sit outside indexed graph subsystems`}
                </span>
              ) : null}
            </div>
          </>
        )}
      </section>
    </div>
  );
}
