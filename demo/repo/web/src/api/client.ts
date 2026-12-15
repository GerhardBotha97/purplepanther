export type Finding = {
  id: string;
  severity: string;
  title: string;
};

export async function fetchFindings(): Promise<Finding[]> {
  const response = await fetch("/api/findings");
  if (!response.ok) throw new Error("Unable to load findings");
  return (await response.json()) as Finding[];
}
