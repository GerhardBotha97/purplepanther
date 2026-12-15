import { useMemo } from "react";
import { X } from "lucide-react";
import type { FindingSummary, GraphEdge, GraphFinding, GraphNode, GraphSnapshot } from "./types";
import { KIND_LABELS, RELATION_LABELS, severityColor, severityRank } from "./types";

type NodeDetailPanelProps = {
  node: GraphNode;
  nodeById: Map<string, GraphNode>;
  snapshot: GraphSnapshot;
  findingsByNode: Map<string, FindingSummary>;
  linkedFindings: GraphFinding[];
  colorFor: Map<string, string>;
  inline?: boolean;
  onSelectNode: (id: string) => void;
  onSelectFinding: (id: string) => void;
  onClose: () => void;
};

type Connection = {
  edge: GraphEdge;
  other?: GraphNode;
  direction: "outgoing" | "incoming";
};

function locationFor(node: GraphNode): string {
  if (!node.path) return node.subsystem;
  if (node.start_line) {
    const end = node.end_line && node.end_line !== node.start_line ? `-${node.end_line}` : "";
    return `${node.path}:${node.start_line}${end}`;
  }
  return node.path;
}

export function NodeDetailPanel({
  node,
  nodeById,
  snapshot,
  findingsByNode,
  linkedFindings,
  colorFor,
  inline,
  onSelectNode,
  onSelectFinding,
  onClose,
}: NodeDetailPanelProps) {
  const color = colorFor.get(node.subsystem) ?? "#94a3b8";
  const summary = findingsByNode.get(node.id);
  const connections = useMemo(() => {
    const list: Connection[] = [];
    for (const edge of snapshot.edges) {
      if (edge.source === node.id) list.push({ edge, other: nodeById.get(edge.target), direction: "outgoing" });
      else if (edge.target === node.id) list.push({ edge, other: nodeById.get(edge.source), direction: "incoming" });
    }
    list.sort((a, b) => {
      if (a.direction !== b.direction) return a.direction === "outgoing" ? -1 : 1;
      if (a.edge.relation !== b.edge.relation) return a.edge.relation.localeCompare(b.edge.relation);
      return (a.other?.label ?? "").localeCompare(b.other?.label ?? "");
    });
    return list;
  }, [node.id, nodeById, snapshot.edges]);

  const sortedFindings = useMemo(() => {
    return [...linkedFindings].sort((a, b) => {
      const rank = severityRank(a.severity) - severityRank(b.severity);
      if (rank !== 0) return rank;
      return a.title.localeCompare(b.title);
    });
  }, [linkedFindings]);
  const displaySeverity = summary?.maxSeverity ?? sortedFindings[0]?.severity;

  return (
    <aside className={inline ? "fg-detail-panel inline" : "fg-detail-panel"} aria-label={`Details for ${node.label}`}>
      <div className="fg-detail-head">
        <div className="fg-detail-title">
          <div className="fg-detail-badges">
            <span className="fg-kind-chip">{KIND_LABELS[node.kind]}</span>
            {node.symbol_kind ? <span className="fg-kind-chip subtle-chip">{node.symbol_kind}</span> : null}
            {node.exported ? <span className="fg-kind-chip exported-chip">exported</span> : null}
            {displaySeverity ? (
              <span
                className="fg-kind-chip risk-chip"
                style={{
                  color: severityColor(displaySeverity),
                  borderColor: `${severityColor(displaySeverity)}66`,
                  background: `${severityColor(displaySeverity)}18`,
                }}
              >
                {displaySeverity} risk
              </span>
            ) : null}
            <span className="fg-subsystem-chip">
              <span className="fg-dot" style={{ background: color, boxShadow: `0 0 10px ${color}` }} />
              {node.subsystem}
            </span>
          </div>
          <h3>{node.label}</h3>
          <p className="mono fg-detail-path">{locationFor(node)}</p>
        </div>
        <button type="button" className="icon-button" title="Close details" aria-label="Close details" onClick={onClose}>
          <X size={15} />
        </button>
      </div>

      <div className="fg-detail-metrics">
        <div>
          <span>Connections</span>
          <strong>{node.degree}</strong>
        </div>
        <div>
          <span>Lines</span>
          <strong>{node.lines ?? (node.start_line && node.end_line ? node.end_line - node.start_line + 1 : "—")}</strong>
        </div>
        <div>
          <span>Findings</span>
          <strong style={displaySeverity ? { color: severityColor(displaySeverity) } : undefined}>
            {summary?.count ?? linkedFindings.length}
          </strong>
        </div>
      </div>

      <section className="fg-detail-section">
        <div className="fg-detail-section-head">
          <h4>Connections</h4>
          <span className="count-pill">{connections.length}</span>
        </div>
        {connections.length === 0 ? (
          <p className="fg-muted-note">No visible connections in the current graph snapshot.</p>
        ) : (
          <div className="fg-connection-list">
            {connections.map(({ edge, other, direction }) => (
              <button
                key={`${edge.source}-${edge.target}-${edge.relation}`}
                type="button"
                className="fg-connection"
                disabled={!other}
                onClick={() => other && onSelectNode(other.id)}
              >
                <div className="fg-connection-top">
                  <span className="fg-direction" aria-hidden="true">{direction === "outgoing" ? "→" : "←"}</span>
                  <span className="fg-connection-label">{other?.label ?? edge.target}</span>
                  <span className="fg-relation-chip">{RELATION_LABELS[edge.relation] ?? edge.relation}</span>
                  <span className={`fg-prov ${edge.provenance.toLowerCase()}`} title={`Confidence ${Math.round(edge.confidence * 100)}%`}>
                    {edge.provenance}
                  </span>
                </div>
                {edge.reason ? <p className="fg-connection-reason">{edge.reason}</p> : null}
                <p className="fg-connection-meta">
                  {other ? `${KIND_LABELS[other.kind]} · ${other.label}` : edge.target}
                  {edge.path ? ` · ${edge.path}${edge.line ? `:${edge.line}` : ""}` : ""}
                </p>
              </button>
            ))}
          </div>
        )}
      </section>

      <section className="fg-detail-section">
        <div className="fg-detail-section-head">
          <h4>Linked findings</h4>
          <span className="count-pill">{sortedFindings.length}</span>
        </div>
        {sortedFindings.length === 0 ? (
          <p className="fg-muted-note">
            {summary
              ? "This node aggregates findings from another level of the graph."
              : "No active findings are linked to this node in the current console data."}
          </p>
        ) : (
          <div className="fg-finding-list">
            {sortedFindings.slice(0, 20).map((finding) => (
              <button key={finding.id} type="button" className="fg-finding-item" onClick={() => onSelectFinding(finding.id)}>
                <span className="fg-dot" style={{ background: severityColor(finding.severity), boxShadow: `0 0 10px ${severityColor(finding.severity)}` }} />
                <span className="fg-finding-title">{finding.title}</span>
                <span className="fg-severity-chip" style={{ color: severityColor(finding.severity) }}>{finding.severity}</span>
              </button>
            ))}
            {sortedFindings.length > 20 ? (
              <p className="fg-muted-note">Showing the first 20 findings; open the Findings queue for all of them.</p>
            ) : null}
          </div>
        )}
      </section>
    </aside>
  );
}
