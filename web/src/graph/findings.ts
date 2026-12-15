import type {
  FindingSummary,
  GraphEdge,
  GraphFinding,
  GraphNode,
  GraphNodeKind,
  GraphSnapshot,
  GraphSubsystem,
} from "./types";
import { severityRank } from "./types";

const INACTIVE_STATUSES = new Set(["remediated", "resolved", "false_positive", "closed", "dismissed"]);

export type RiskTarget = {
  nodeId: string;
  label: string;
  kind: GraphNodeKind;
  subsystem: string;
  count: number;
  summary: FindingSummary;
};

export type FindingOverlay = {
  snapshot: GraphSnapshot | null;
  byNode: Map<string, FindingSummary>;
  findingsByNode: Map<string, GraphFinding[]>;
  activeCount: number;
  mappedCount: number;
  severityCounts: Record<string, number>;
  targets: RiskTarget[];
};

const EMPTY_OVERLAY: FindingOverlay = {
  snapshot: null,
  byNode: new Map(),
  findingsByNode: new Map(),
  activeCount: 0,
  mappedCount: 0,
  severityCounts: {},
  targets: [],
};

function normalizePath(value: string): string {
  return value.replace(/\\/g, "/").replace(/^\.\//, "");
}

function pathBasename(value: string): string {
  const parts = value.split("/");
  return parts[parts.length - 1] || value;
}

function round2(value: number): number {
  const rounded = Math.round(value * 100) / 100;
  return Math.abs(rounded) < 0.005 ? 0 : rounded;
}

function fibonacciUnit(index: number, total: number): [number, number, number] {
  if (total <= 1) return [0.62, 0.25, 0.74];
  const y = 1 - (2 * (index + 0.5)) / total;
  const radius = Math.sqrt(Math.max(0, 1 - y * y));
  const theta = Math.PI * (3 - Math.sqrt(5)) * index;
  return [radius * Math.cos(theta), y, radius * Math.sin(theta)];
}

function resolveSubsystemForPath(pathValue: string, subsystems: GraphSubsystem[]): string | null {
  if (subsystems.length === 0) return null;
  const normalized = normalizePath(pathValue);
  const sorted = [...subsystems].sort((a, b) => b.id.length - a.id.length);
  for (const subsystem of sorted) {
    if (subsystem.id === "root" || subsystem.id === "other") continue;
    if (normalized === subsystem.id || normalized.startsWith(subsystem.id + "/")) return subsystem.id;
  }
  const hasOther = subsystems.some((subsystem) => subsystem.id === "other");
  const hasRoot = subsystems.some((subsystem) => subsystem.id === "root");
  if (normalized.includes("/") && hasOther) return "other";
  if (hasRoot) return "root";
  if (hasOther) return "other";
  return sorted[sorted.length - 1]?.id ?? null;
}

function addToSummary(target: Map<string, FindingSummary>, key: string, severity: string) {
  let summary = target.get(key);
  if (!summary) {
    summary = { count: 0, bySeverity: {}, maxSeverity: severity };
    target.set(key, summary);
  }
  summary.count += 1;
  summary.bySeverity[severity] = (summary.bySeverity[severity] ?? 0) + 1;
  if (severityRank(severity) < severityRank(summary.maxSeverity)) {
    summary.maxSeverity = severity;
  }
}

function summarizeFindings(list: GraphFinding[]): FindingSummary {
  const summary: FindingSummary = { count: list.length, bySeverity: {}, maxSeverity: list[0].severity };
  for (const finding of list) {
    summary.bySeverity[finding.severity] = (summary.bySeverity[finding.severity] ?? 0) + 1;
    if (severityRank(finding.severity) < severityRank(summary.maxSeverity)) {
      summary.maxSeverity = finding.severity;
    }
  }
  return summary;
}

// Builds the vulnerability overlay for a graph snapshot:
// - adds synthetic "hotspot" nodes for active findings on files that were not indexed
//   as source/module/manifest nodes, so every finding with a path is visible in 3D;
// - attaches finding counts and lists to nodes and subsystems;
// - derives severity totals and ranked risk targets for the insights panel.
export function buildFindingOverlay(
  base: GraphSnapshot | null,
  repositoryId: string,
  findings: GraphFinding[],
): FindingOverlay {
  if (!base || !repositoryId) return EMPTY_OVERLAY;

  const active = findings.filter(
    (finding) =>
      finding.repository_id === repositoryId &&
      !INACTIVE_STATUSES.has((finding.status ?? "").toLowerCase()),
  );
  const severityCounts: Record<string, number> = {};
  for (const finding of active) {
    const severity = finding.severity.toLowerCase();
    severityCounts[severity] = (severityCounts[severity] ?? 0) + 1;
  }

  const findingsByPath = new Map<string, GraphFinding[]>();
  for (const finding of active) {
    if (!finding.path || !finding.path.trim()) continue;
    const key = normalizePath(finding.path);
    const list = findingsByPath.get(key);
    if (list) list.push(finding);
    else findingsByPath.set(key, [finding]);
  }

  const existingPaths = new Set<string>();
  const childCounts = new Map<string, number>();
  for (const node of base.nodes) {
    if (node.path && node.kind !== "symbol") existingPaths.add(normalizePath(node.path));
    if (node.kind !== "subsystem" && node.kind !== "symbol") {
      childCounts.set(node.subsystem, (childCounts.get(node.subsystem) ?? 0) + 1);
    }
  }

  const maxSyntheticHotspots = 80;
  const missingPaths = [...findingsByPath.keys()]
    .filter((pathValue) => !existingPaths.has(pathValue))
    .sort((a, b) => {
      const aList = findingsByPath.get(a) ?? [];
      const bList = findingsByPath.get(b) ?? [];
      const aRank = aList.reduce((rank, finding) => Math.min(rank, severityRank(finding.severity)), 99);
      const bRank = bList.reduce((rank, finding) => Math.min(rank, severityRank(finding.severity)), 99);
      if (aRank !== bRank) return aRank - bRank;
      if (aList.length !== bList.length) return bList.length - aList.length;
      return a.localeCompare(b);
    })
    .slice(0, maxSyntheticHotspots);
  const syntheticBySubsystem = new Map<string, string[]>();
  for (const pathValue of missingPaths) {
    const subsystem = resolveSubsystemForPath(pathValue, base.subsystems);
    if (!subsystem) continue;
    const list = syntheticBySubsystem.get(subsystem);
    if (list) list.push(pathValue);
    else syntheticBySubsystem.set(subsystem, [pathValue]);
  }

  const extraNodes: GraphNode[] = [];
  const extraEdges: GraphEdge[] = [];
  const extraBySubsystem = new Map<string, number>();
  const anchors = new Map(base.subsystems.map((subsystem) => [subsystem.id, subsystem.position]));
  for (const [subsystem, paths] of syntheticBySubsystem) {
    const anchor = anchors.get(subsystem) ?? [0, 0, 0];
    const existing = childCounts.get(subsystem) ?? 0;
    const radius = 7.5 + 1.4 * Math.sqrt(existing + paths.length);
    paths.forEach((pathValue, index) => {
      const id = `hotspot:${pathValue}`;
      const unit = fibonacciUnit(index, paths.length);
      const position: [number, number, number] = [
        round2(anchor[0] + unit[0] * radius),
        round2(anchor[1] + unit[1] * radius),
        round2(anchor[2] + unit[2] * radius),
      ];
      extraNodes.push({
        id,
        label: pathBasename(pathValue),
        qualified_name: pathValue,
        kind: "hotspot",
        subsystem,
        path: pathValue,
        degree: 1,
        position,
      });
      extraEdges.push({
        source: `subsystem:${subsystem}`,
        target: id,
        relation: "contains",
        provenance: "EXTRACTED",
        confidence: 1,
        reason: `finding located at ${pathValue}`,
        path: pathValue,
      });
      extraBySubsystem.set(subsystem, (extraBySubsystem.get(subsystem) ?? 0) + 1);
    });
  }

  let snapshot = base;
  if (extraNodes.length > 0) {
    snapshot = {
      ...base,
      stats: {
        ...base.stats,
        nodes: base.nodes.length + extraNodes.length,
        edges: base.edges.length + extraEdges.length,
      },
      subsystems: base.subsystems.map((subsystem) => ({
        ...subsystem,
        node_count: subsystem.node_count + (extraBySubsystem.get(subsystem.id) ?? 0),
      })),
      nodes: [
        ...base.nodes.map((node) =>
          node.kind === "subsystem"
            ? { ...node, degree: node.degree + (extraBySubsystem.get(node.subsystem) ?? 0) }
            : node,
        ),
        ...extraNodes,
      ],
      edges: [...base.edges, ...extraEdges],
    };
  }

  const byNode = new Map<string, FindingSummary>();
  const findingsByNode = new Map<string, GraphFinding[]>();
  const subsystemFindings = new Map<string, GraphFinding[]>();
  const subsystemSummaries = new Map<string, FindingSummary>();
  const mappedFindings = new Set<string>();
  for (const [pathValue, pathFindings] of findingsByPath) {
    const subsystem = resolveSubsystemForPath(pathValue, snapshot.subsystems);
    if (!subsystem) continue;
    const list = subsystemFindings.get(subsystem);
    if (list) list.push(...pathFindings);
    else subsystemFindings.set(subsystem, [...pathFindings]);
    for (const finding of pathFindings) {
      addToSummary(subsystemSummaries, subsystem, finding.severity);
      mappedFindings.add(finding.id);
    }
  }

  const summaryByPath = new Map<string, FindingSummary>();
  for (const [pathValue, list] of findingsByPath) {
    summaryByPath.set(pathValue, summarizeFindings(list));
  }

  for (const node of snapshot.nodes) {
    if (node.kind === "subsystem") {
      const summary = subsystemSummaries.get(node.subsystem);
      if (summary) byNode.set(node.id, { ...summary, bySeverity: { ...summary.bySeverity } });
      const list = subsystemFindings.get(node.subsystem);
      if (list) findingsByNode.set(node.id, list);
      continue;
    }
    if (!node.path) continue;
    const key = normalizePath(node.path);
    const list = findingsByPath.get(key);
    if (!list) continue;
    findingsByNode.set(node.id, list);
    if (node.kind === "symbol") continue;
    const summary = summaryByPath.get(key);
    if (summary) byNode.set(node.id, { ...summary, bySeverity: { ...summary.bySeverity } });
  }

  const targets: RiskTarget[] = [];
  for (const node of snapshot.nodes) {
    if (node.kind === "subsystem" || node.kind === "symbol") continue;
    const summary = byNode.get(node.id);
    if (!summary) continue;
    targets.push({
      nodeId: node.id,
      label: node.label,
      kind: node.kind,
      subsystem: node.subsystem,
      count: summary.count,
      summary,
    });
  }
  targets.sort((a, b) => {
    const rank = severityRank(a.summary.maxSeverity) - severityRank(b.summary.maxSeverity);
    if (rank !== 0) return rank;
    if (a.count !== b.count) return b.count - a.count;
    if (a.label !== b.label) return a.label.localeCompare(b.label);
    return a.nodeId.localeCompare(b.nodeId);
  });

  return {
    snapshot,
    byNode,
    findingsByNode,
    activeCount: active.length,
    mappedCount: mappedFindings.size,
    severityCounts,
    targets,
  };
}
