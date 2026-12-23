// Pure helpers of the table view: columns, sorting, filtering. No DOM and no
// app state, so they are unit-tested directly.
import type { graph } from "./models";

export type SortKey = "type" | "name" | "status" | "severity" | "tag";
export interface Sort { key: SortKey; dir: 1 | -1 }

/** What a person calls this node: its type, or "external" for a foreign host. */
export function kindOf(n: Pick<graph.Node, "type" | "props">): string {
  return n.type === "subdomain" && n.props?.external === true ? "external" : n.type;
}

const SEV: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

/** Severity as a number (0 = none). A CISA-KEV CVE outranks everything. */
export function severityRank(n: Pick<graph.Node, "props">): number {
  if (n.props?.known_exploited === true) return 6;
  return SEV[String(n.props?.severity ?? "").toLowerCase()] ?? 0;
}

function statusNum(n: graph.Node): number {
  const v = parseInt(String(n.props?.status ?? ""), 10);
  return Number.isFinite(v) ? v : 0;
}

// numeric: "host10" sorts after "host9", 10.0.0.10 after 10.0.0.9.
const names = new Intl.Collator("en", { numeric: true, sensitivity: "base" });
const byName = (a: graph.Node, b: graph.Node) => names.compare(a.label ?? "", b.label ?? "") || names.compare(a.id, b.id);

/** Sorted copy. Nodes without a value go last in BOTH directions. */
export function sortNodes(nodes: graph.Node[], sort: Sort, tagRank: (id: string) => number = () => 0): graph.Node[] {
  const { key, dir } = sort;
  if (key === "name") return [...nodes].sort((a, b) => dir * byName(a, b));
  if (key === "type") return [...nodes].sort((a, b) => dir * names.compare(kindOf(a), kindOf(b)) || byName(a, b));
  const value = key === "status" ? statusNum : key === "severity" ? severityRank : (n: graph.Node) => tagRank(n.id);
  return [...nodes].sort((a, b) => {
    const x = value(a), y = value(b);
    if (!x !== !y) return x ? -1 : 1;
    return dir * (x - y) || byName(a, b);
  });
}

/** First click sorts the useful way round: worst severity first, names A→Z. */
export function nextSort(cur: Sort, key: SortKey): Sort {
  if (cur.key === key) return { key, dir: cur.dir === 1 ? -1 : 1 };
  return { key, dir: key === "severity" || key === "tag" ? -1 : 1 };
}

export function filterNodes(nodes: graph.Node[], query: string, kind: string): graph.Node[] {
  const q = query.trim().toLowerCase();
  return nodes.filter(
    (n) => (kind === "all" || kindOf(n) === kind) && (!q || (n.label ?? "").toLowerCase().includes(q) || n.id.toLowerCase().includes(q)),
  );
}

/** Node count per kind, for the type filter and the legend. */
export function countKinds(nodes: graph.Node[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const n of nodes) out[kindOf(n)] = (out[kindOf(n)] ?? 0) + 1;
  return out;
}
