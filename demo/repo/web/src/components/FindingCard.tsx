import type { Finding } from "../api/client";

export function FindingCard({ finding }: { finding: Finding }) {
  return (
    <article className={`finding finding-${finding.severity}`}>
      <h3>{finding.title}</h3>
      <span>{finding.severity}</span>
    </article>
  );
}
