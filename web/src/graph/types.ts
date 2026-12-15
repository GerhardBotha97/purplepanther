export type GraphVec3 = [number, number, number];

export type GraphNodeKind = "subsystem" | "module" | "symbol" | "manifest" | "doc" | "hotspot";

export type GraphNode = {
  id: string;
  label: string;
  qualified_name?: string;
  kind: GraphNodeKind;
  symbol_kind?: string;
  subsystem: string;
  language?: string;
  path?: string;
  start_line?: number;
  end_line?: number;
  lines?: number;
  degree: number;
  exported?: boolean;
  position: GraphVec3;
};

export type GraphEdgeProvenance = "EXTRACTED" | "INFERRED" | "AMBIGUOUS";

export type GraphEdge = {
  source: string;
  target: string;
  relation: string;
  provenance: GraphEdgeProvenance;
  confidence: number;
  reason?: string;
  path?: string;
  line?: number;
};

export type GraphSubsystem = {
  id: string;
  label: string;
  node_count: number;
  position: GraphVec3;
};

export type GraphHub = {
  id: string;
  label: string;
  kind: GraphNodeKind;
  subsystem: string;
  degree: number;
  path?: string;
};

export type GraphInsights = {
  hubs: GraphHub[];
  cycles?: string[][];
};

export type LanguageCount = {
  language: string;
  files: number;
  lines: number;
};

export type GraphStats = {
  files_scanned: number;
  source_candidates: number;
  files_indexed: number;
  nodes: number;
  edges: number;
  symbols: number;
  subsystems: number;
  truncated: boolean;
  languages: LanguageCount[];
};

export type GraphSnapshot = {
  schema_version: number;
  revision?: string;
  stats: GraphStats;
  limitations?: string[];
  subsystems: GraphSubsystem[];
  nodes: GraphNode[];
  edges: GraphEdge[];
  insights: GraphInsights;
};

export type RepositoryGraphRecord = {
  id: string;
  repository_id: string;
  scan_run_id?: string;
  revision?: string;
  graph: GraphSnapshot;
  findings?: GraphFinding[];
  created_at: string;
};

export type FindingSummary = {
  count: number;
  bySeverity: Record<string, number>;
  maxSeverity: string;
};

export type GraphFinding = {
  id: string;
  repository_id: string;
  title: string;
  severity: string;
  status?: string;
  path?: string;
  engine?: string;
};

export type GraphRepository = {
  id: string;
  full_name: string;
  owner?: string;
  name?: string;
  default_branch?: string;
  private?: boolean;
  archived?: boolean;
  graph_id?: string;
  graph_revision?: string;
  graph_updated_at?: string;
  graph_nodes?: number;
  graph_edges?: number;
  graph_subsystems?: number;
  graph_status?: string;
  graph_error?: string;
  open_findings?: number;
};

export const SUBSYSTEM_PALETTE = [
  "#a78bfa",
  "#22d3ee",
  "#fbbf24",
  "#34d399",
  "#fb7185",
  "#60a5fa",
  "#f472b6",
  "#4ade80",
  "#fb923c",
  "#c084fc",
  "#2dd4bf",
  "#e879f9",
  "#38bdf8",
  "#facc15",
  "#f87171",
  "#86efac",
];

export const RELATION_LABELS: Record<string, string> = {
  contains: "contains",
  imports: "imports",
  calls: "calls",
};

export const KIND_LABELS: Record<GraphNodeKind, string> = {
  subsystem: "Subsystem",
  module: "Module",
  symbol: "Symbol",
  manifest: "Manifest",
  doc: "Documentation",
  hotspot: "Finding hotspot",
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational", "info", "unknown"];

export function severityRank(severity: string): number {
  const normalized = severity.toLowerCase();
  const index = SEVERITY_ORDER.indexOf(normalized);
  return index === -1 ? SEVERITY_ORDER.length : index;
}

export function severityColor(severity?: string): string {
  switch ((severity ?? "").toLowerCase()) {
    case "critical":
      return "#f43f5e";
    case "high":
      return "#fb7185";
    case "medium":
      return "#fbbf24";
    case "low":
      return "#38bdf8";
    default:
      return "#94a3b8";
  }
}

export function subsystemColorMap(subsystems: GraphSubsystem[]): Map<string, string> {
  const map = new Map<string, string>();
  subsystems.forEach((subsystem, index) => {
    map.set(subsystem.id, SUBSYSTEM_PALETTE[index % SUBSYSTEM_PALETTE.length]);
  });
  return map;
}
