import { useMemo } from "react";
import type { FindingSummary, GraphNode } from "./types";
import { KIND_LABELS, severityColor, severityRank } from "./types";

type GraphListViewProps = {
  nodes: GraphNode[];
  findingsByNode: Map<string, FindingSummary>;
  colorFor: Map<string, string>;
  selectedId: string | null;
  prioritizeFindings?: boolean;
  onSelect: (id: string) => void;
};

const MAX_ROWS = 300;

export function GraphListView({
  nodes,
  findingsByNode,
  colorFor,
  selectedId,
  prioritizeFindings,
  onSelect,
}: GraphListViewProps) {
  const rows = useMemo(() => {
    return [...nodes].sort((a, b) => {
      if (prioritizeFindings) {
        const aSummary = findingsByNode.get(a.id);
        const bSummary = findingsByNode.get(b.id);
        const aRank = aSummary ? severityRank(aSummary.maxSeverity) : 99;
        const bRank = bSummary ? severityRank(bSummary.maxSeverity) : 99;
        if (aRank !== bRank) return aRank - bRank;
        const aCount = aSummary?.count ?? 0;
        const bCount = bSummary?.count ?? 0;
        if (aCount !== bCount) return bCount - aCount;
      }
      if (b.degree !== a.degree) return b.degree - a.degree;
      if (a.label !== b.label) return a.label.localeCompare(b.label);
      return a.id.localeCompare(b.id);
    });
  }, [nodes, findingsByNode, prioritizeFindings]);

  if (rows.length === 0) {
    return (
      <div className="fg-empty-list">
        <strong>No nodes match the current filters</strong>
        <span>Clear the search or filters to see the repository functionality graph.</span>
      </div>
    );
  }

  const limited = rows.slice(0, MAX_ROWS);
  return (
    <div className="fg-list-wrap">
      <table className="fg-list-table">
        <thead>
          <tr>
            <th>Node</th>
            <th>Kind</th>
            <th>Subsystem</th>
            <th>Source</th>
            <th>Links</th>
            <th>Findings</th>
          </tr>
        </thead>
        <tbody>
          {limited.map((node) => {
            const summary = findingsByNode.get(node.id);
            const color = summary ? severityColor(summary.maxSeverity) : colorFor.get(node.subsystem) ?? "#94a3b8";
            return (
              <tr key={node.id} className={node.id === selectedId ? "fg-list-row selected" : "fg-list-row"}>
                <td>
                  <button type="button" className="fg-node-link" onClick={() => onSelect(node.id)}>
                    <span className="fg-dot" style={{ background: color, boxShadow: `0 0 12px ${color}` }} />
                    <span>{node.label}</span>
                  </button>
                </td>
                <td>
                  <span className="fg-kind-chip">{KIND_LABELS[node.kind]}</span>
                </td>
                <td className="mono">{node.subsystem}</td>
                <td className="mono fg-source-cell">
                  {node.path ? `${node.path}${node.start_line ? `:${node.start_line}` : ""}` : "—"}
                </td>
                <td>{node.degree}</td>
                <td>
                  {summary ? (
                    <span className="fg-finding-cell">
                      <span className="fg-dot" style={{ background: severityColor(summary.maxSeverity) }} />
                      {summary.count}
                    </span>
                  ) : (
                    <span className="subtle">—</span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {rows.length > MAX_ROWS ? (
        <p className="fg-list-note">Showing the {MAX_ROWS} most connected nodes of {rows.length}. Use search or filters to narrow the list.</p>
      ) : null}
    </div>
  );
}
