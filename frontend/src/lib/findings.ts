// Pure helpers of the findings view.
import type { Finding } from "./api";

export type StatusFilter = "open" | "closed" | "all";
const CLOSED = new Set(["fixed", "accepted", "fp"]);
export const isOpen = (f: Pick<Finding, "status">) => !CLOSED.has(f.status);

export interface FindingFilter { query: string; severity: string; status: StatusFilter }

/** The server already sorted the list (KEV first, then severity); order is kept. */
export function filterFindings(all: Finding[], f: FindingFilter): Finding[] {
  const q = f.query.trim().toLowerCase();
  return all.filter(
    (x) =>
      (f.severity === "all" || x.severity === f.severity) &&
      (f.status === "all" || isOpen(x) === (f.status === "open")) &&
      (!q || [x.label, x.id, x.description, x.guide?.cwe].some((s) => (s ?? "").toLowerCase().includes(q))),
  );
}

/** "CWE-538" → its MITRE page; "" for anything else. */
export function cweURL(cwe: string | undefined): string {
  const m = /^CWE-(\d+)$/.exec(cwe ?? "");
  return m ? `https://cwe.mitre.org/data/definitions/${m[1]}.html` : "";
}
