import { beforeEach, describe, expect, it, vi } from "vitest";
import { recount, staticExport, staticRequest, withNotes } from "../staticDemo";

const F = [
  { id: "a", severity: "critical", status: "new", kev: true },
  { id: "b", severity: "high", status: "new" },
  { id: "c", severity: "high", status: "new" },
];

describe("static demo", () => {
  it("applies notes like the server does", () => {
    const r = withNotes(F, { a: { status: "fixed" }, b: { tags: ["fp"], status: "confirmed" }, c: { text: "x" } });
    expect(r.map((f) => [f.id, f.status])).toEqual([["c", "new"], ["a", "fixed"], ["b", "fp"]]);
    expect(r[0].note).toBe("x");
    expect(F[0].status).toBe("new");
  });
  it("recounts the overview", () => {
    const o = recount({ score: 90 }, withNotes(F, { a: { status: "accepted" } }));
    expect(o).toMatchObject({ score: 90, open: 2, closed: 1, kev: 0, severities: { high: 2 } });
    expect(o.top).toHaveLength(2);
  });
});

describe("the demo without a server", () => {
  const stored: Record<string, any> = {
    findings: [{ id: "f1", severity: "high", status: "new" }, { id: "f2", severity: "low", status: "confirmed", note: "seen" }],
    overview: { open: 2 }, paths: { f1: [{ id: "root" }, { id: "f1" }] }, snapshot: { nodes: [] },
  };
  let asked: string[] = [];
  beforeEach(() => {
    asked = [];
    vi.stubGlobal("fetch", async (u: string) => {
      asked.push(u);
      const name = u.split("/").pop()!.replace(".json", "");
      return stored[name] ? new Response(JSON.stringify(stored[name])) : new Response("", { status: 404 });
    });
  });

  it("answers from files and remembers notes", async () => {
    expect(await staticRequest("GET", "/api/path?id=f1")).toHaveLength(2);
    expect(await staticRequest("GET", "/api/path?id=zz")).toBeNull();
    await staticRequest("PUT", "/api/notes", { node: "f1", status: "fixed" });
    const o: any = await staticRequest("GET", "/api/overview");
    expect([o.open, o.closed, o.severities]).toEqual([1, 1, { low: 1 }]);
    await staticRequest("POST", "/api/notes/bulk", { nodes: ["f1", "f2"], addTag: "fp" });
    expect((await staticRequest("GET", "/api/findings") as any[]).map((f) => f.status)).toEqual(["fp", "fp"]);
    expect(asked.filter((u) => u.includes("findings"))).toHaveLength(1);
  });

  it("a stored answer cannot be changed by its reader", async () => {
    const a: any = await staticRequest("GET", "/api/snapshot");
    a.nodes.push("x");
    expect(((await staticRequest("GET", "/api/snapshot")) as any).nodes).toEqual([]);
  });

  it("asks again after a failed download, and refuses what needs the program", async () => {
    await expect(staticRequest("GET", "/api/risk")).rejects.toThrow();
    stored.risk = [];
    expect(await staticRequest("GET", "/api/risk")).toEqual([]);
    await expect(staticRequest("POST", "/api/scan", {})).rejects.toThrow(/AttackCanvas/);
    await expect(staticExport("pdf")).rejects.toThrow(/AttackCanvas/);
    expect((await staticExport("md")).status).toBe(404);
  });
});

// Writing a note on a finding must not take its status away.
it("a note alone keeps the status of the finding", () => {
  const f = [{ id: "f", status: "confirmed", note: "old" }];
  expect(withNotes(f, { f: { text: "hi" } })[0]).toMatchObject({ status: "confirmed", note: "hi" });
  expect(withNotes(f, { f: { tags: ["vuln"] } })[0]).toMatchObject({ status: "confirmed", note: "old" });
  expect(withNotes(f, { f: { status: "" } })[0]).toMatchObject({ status: "new" });
  expect(withNotes(f, { f: { text: "" } })[0].note).toBeUndefined();
});
