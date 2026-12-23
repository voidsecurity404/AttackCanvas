// Colours and HTTP status classes of graph nodes (canvas, legend, chips).
import { tr } from "./lang";
import type { graph } from "./models";
import { kindOf } from "./table";

const TYPE_COLOR: Record<string, string> = {
  ip: "#f59e0b",
  domain: "#38bdf8",
  subdomain: "#60a5fa",
  external: "#7c8aa0",
  port: "#a78bfa",
  service: "#34d399",
  technology: "#f472b6",
  certificate: "#fbbf24",
  asn: "#fb923c",
  whois_org: "#94a3b8",
  url: "#22d3ee",
  email: "#e879f9",
  cve: "#ef4444",
  finding: "#fb7185",
  param: "#2dd4bf",
  bucket: "#fbbf24",
};
const FALLBACK = "#64748b";

export function severityColor(sev: string): string {
  switch (sev.toLowerCase()) {
    case "critical": return "#dc2626";
    case "high": return "#f97316";
    case "medium": return "#eab308";
    case "low": return "#84cc16";
    case "info": return "#38bdf8";
  }
  return "";
}

/** HTTP status classes: node colour + legend entry. Order = legend order. */
export interface StatusClass {
  key: string;
  label: string;
  hint: string;
  color: string;
}
export const STATUS_CLASSES: StatusClass[] = [
  { key: "2xx", label: "2xx", hint: tr("OK — страница открывается"), color: "#22c55e" },
  { key: "3xx", label: "3xx", hint: tr("Редирект — перенаправляет на другой адрес"), color: "#3b82f6" },
  { key: "auth", label: "401/403", hint: tr("Нужна авторизация / запрещено — защищённый ресурс"), color: "#a855f7" },
  { key: "4xx", label: "4xx", hint: tr("Ошибка клиента (404 и т. п.)"), color: "#eab308" },
  { key: "5xx", label: "5xx", hint: tr("Ошибка сервера — признак неисправности"), color: "#ef4444" },
  { key: "other", label: tr("другое"), hint: tr("1xx или нестандартный код"), color: "#94a3b8" },
];
const STATUS_BY_KEY = new Map(STATUS_CLASSES.map((c) => [c.key, c]));

/** HTTP status code of a node (from the http probe / fuzzer), or null. */
export function statusOf(n: graph.Node | null | undefined): number | null {
  const v = n?.props?.status;
  if (v == null || v === "") return null;
  const code = typeof v === "number" ? v : parseInt(String(v), 10);
  return Number.isFinite(code) && code > 0 ? code : null;
}

/** Status class key for a code: 2xx, 3xx, auth (401/403), 4xx, 5xx, other. */
export function statusClassOf(code: number | null): StatusClass | null {
  if (code == null) return null;
  if (code === 401 || code === 403) return STATUS_BY_KEY.get("auth")!;
  if (code >= 200 && code < 300) return STATUS_BY_KEY.get("2xx")!;
  if (code >= 300 && code < 400) return STATUS_BY_KEY.get("3xx")!;
  if (code >= 400 && code < 500) return STATUS_BY_KEY.get("4xx")!;
  if (code >= 500 && code < 600) return STATUS_BY_KEY.get("5xx")!;
  return STATUS_BY_KEY.get("other")!;
}

export function colorFor(n: graph.Node): string {
  if (n.type === "cve" || n.type === "finding") {
    const col = severityColor(String(n.props?.severity ?? ""));
    if (col) return col;
  }
  // Anything that answered an HTTP request is coloured by its status code.
  const sc = statusClassOf(statusOf(n));
  if (sc) return sc.color;
  return kindColor(kindOf(n));
}

/** Base colour of a node kind (legend, chips). */
export function kindColor(kind: string): string {
  return TYPE_COLOR[kind] ?? FALLBACK;
}
