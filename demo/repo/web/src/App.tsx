import { useEffect, useState } from "react";
import { fetchFindings, type Finding } from "./api/client";
import { FindingCard } from "./components/FindingCard";

export default function App() {
  const [findings, setFindings] = useState<Finding[]>([]);

  useEffect(() => {
    void fetchFindings().then(setFindings);
  }, []);

  return (
    <main>
      <h1>Demo dashboard</h1>
      {findings.map((finding) => (
        <FindingCard key={finding.id} finding={finding} />
      ))}
    </main>
  );
}
