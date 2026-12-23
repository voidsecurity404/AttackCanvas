// The demo on GitHub Pages has no server: `attackcanvas -export-demo` stored the
// answers as files. Notes and statuses work in memory until the page is closed;
// anything that needs the program explains that instead of failing silently.
import { lang, tr } from "./lang";

export const isStatic = typeof document !== "undefined" && !!document.querySelector('meta[name="attackcanvas-static"]');

const files = new Map<string, Promise<any>>();
function file(name: string): Promise<any> {
  let p = files.get(name);
  if (!p) {
    p = fetch(`demo/${lang}/${name}.json`).then((r) => {
      if (!r.ok) throw new Error(r.statusText || String(r.status));
      return r.json();
    });
    p.catch(() => files.delete(name));
    files.set(name, p);
  }
  // Callers may change what they get; the stored answer must not change.
  return p.then((v) => structuredClone(v));
}

type Note = { tags?: string[]; text?: string; status?: string };
const notes: Record<string, Note> = {};
const CLOSED = ["fixed", "accepted", "fp"];

/** The findings as the server would report them with these notes. */
export function withNotes(findings: any[], own: Record<string, Note>): any[] {
  const out = findings.map((f) => {
    const n = own[f.id];
    if (!n) return f;
    // Only what was changed here replaces the stored value.
    const status = n.tags?.includes("fp") ? "fp" : n.status === undefined ? f.status : n.status || "new";
    return { ...f, status, note: n.text === undefined ? f.note : n.text || undefined };
  });
  const closed = (f: any) => (CLOSED.includes(f.status) ? 1 : 0);
  return out.sort((a, b) => closed(a) - closed(b)); // stable: severity order is kept
}

/** Recount the overview; risk scores stay those of the original scan. */
export function recount(overview: any, findings: any[]): any {
  const open = findings.filter((f) => !CLOSED.includes(f.status));
  const severities: Record<string, number> = {};
  for (const f of open) severities[f.severity] = (severities[f.severity] ?? 0) + 1;
  return {
    ...overview, severities, open: open.length, closed: findings.length - open.length,
    kev: open.filter((f) => f.kev).length, top: open.slice(0, 5),
  };
}

const needsProgram = () => new Error(tr("Это демонстрация в браузере — установите AttackCanvas, чтобы выполнить это действие"));

function change(id: string, p: { tags?: string[]; text?: string; status?: string; addTag?: string }): Note {
  const n = (notes[id] ??= {});
  if (p.tags) n.tags = p.tags;
  if (p.text !== undefined) n.text = p.text;
  if (p.status !== undefined) n.status = p.status;
  if (p.addTag && !n.tags?.includes(p.addTag)) n.tags = [...(n.tags ?? []), p.addTag];
  return { ...n };
}

export async function staticRequest(method: string, path: string, body?: any): Promise<unknown> {
  const u = new URL(path, "http://demo");
  const name = u.pathname.replace("/api/", "");
  if (method === "GET") {
    switch (name) {
      case "nmap":
        return true;
      case "notes":
        return structuredClone(notes);
      case "findings":
        return withNotes(await file("findings"), notes);
      case "overview":
        return recount(await file("overview"), withNotes(await file("findings"), notes));
      case "path":
        return (await file("paths"))[u.searchParams.get("id") ?? ""] ?? null;
      case "snapshot": case "status": case "risk": case "timings": case "checks":
      case "config": case "history": case "projects": case "monitor": case "queue":
        return file(name);
    }
  }
  if (name === "demo") return file("snapshot");
  if (name === "language") return null;
  if (name === "notes" && method === "PUT") return change(body.node, body);
  if (name === "notes/bulk") {
    return Object.fromEntries(body.nodes.map((id: string) => [id, change(id, { addTag: body.addTag, status: body.status })]));
  }
  throw needsProgram();
}

export async function staticExport(format: string): Promise<Response> {
  if (format === "pdf") throw needsProgram();
  const r = await fetch(`demo/${lang}/export-${format}`);
  if (!r.ok) return r;
  const ext: Record<string, string> = { urls: "txt", obsidian: "zip" };
  return new Response(await r.blob(), { headers: { "Content-Disposition": `attachment; filename="attackcanvas-demo.${ext[format] ?? format}"` } });
}
