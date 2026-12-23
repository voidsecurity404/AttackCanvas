import { describe, expect, it } from "vitest";
import { CARD_W, FEW, FRAME_W, layoutCanvas, type Layout } from "../canvasLayout";
import { GraphStore } from "../store";
import type { graph } from "../models";

const node = (id: string, props: Record<string, any> = {}): graph.Node =>
  ({ id, type: id.split(":")[0], label: id.slice(id.indexOf(":") + 1), props }) as graph.Node;
const edge = (source: string, target: string, label = "x"): graph.Edge => ({ id: `${source}->${target}`, source, target, label }) as graph.Edge;
const store = (nodes: graph.Node[], edges: graph.Edge[]) => {
  const g = new GraphStore();
  g.apply({ nodes, edges } as graph.Delta);
  return g;
};

/** A typical scan: subdomains, one shared IP, ports, services, CVEs, many URLs. */
function scan(hosts = 12, urls = 9) {
  const n = [node("domain:a.com", { root: true }), node("asn:1"), node("finding:spf", { severity: "medium" }), node("ip:9.9.9.9")];
  const e = [edge("domain:a.com", "asn:1", "belongs_to_asn"), edge("domain:a.com", "finding:spf", "finding")];
  for (let i = 0; i < hosts; i++) {
    const h = `subdomain:h${i}.a.com`;
    n.push(node(h));
    e.push(edge("domain:a.com", h, "subdomain"));
    if (i % 3 === 0) e.push(edge(h, "ip:9.9.9.9", "resolves_to"));
    if (i % 2 === 0) {
      const ip = `ip:10.0.0.${i}`, port = `port:10.0.0.${i}:443`, svc = `service:10.0.0.${i}:443`;
      n.push(node(ip), node(port), node(svc));
      e.push(edge(h, ip, "resolves_to"), edge(ip, port, "has_port"), edge(port, svc, "runs_service"));
      if (i === 4) {
        n.push(node("cve:CVE-1", { severity: "critical" }));
        e.push(edge(svc, "cve:CVE-1", "has_cve"));
      }
      for (let u = 0; u < urls; u++) {
        n.push(node(`url:https://h${i}.a.com/${u}`));
        e.push(edge(h, `url:https://h${i}.a.com/${u}`, "path"));
      }
    }
  }
  return store(n, e);
}

/** Rectangles that overlap by more than a hair. */
function overlaps(rects: { x: number; y: number; w: number; h: number }[]) {
  let n = 0;
  for (let i = 0; i < rects.length; i++)
    for (let j = i + 1; j < rects.length; j++) {
      const a = rects[i], b = rects[j];
      if (a.x + 1 < b.x + b.w && b.x + 1 < a.x + a.w && a.y + 1 < b.y + b.h && b.y + 1 < a.y + a.h) n++;
    }
  return n;
}
const cardsOf = (l: Layout) => l.frames.flatMap((f) => f.cards.map((c) => ({ ...c, x: f.x + c.x, y: f.y + c.y })));

describe("canvas layout", () => {
  it("puts every node into exactly one frame", () => {
    const g = scan();
    const l = layoutCanvas(g);
    const all = l.frames.flatMap((f) => f.members);
    expect(all.length).toBe(g.nodes.size);
    expect(new Set(all).size).toBe(g.nodes.size);
  });

  it("never overlaps frames or cards, whatever the size", () => {
    for (const [h, u] of [[0, 0], [1, 1], [12, 9], [80, 30]]) {
      const l = layoutCanvas(scan(h, u));
      expect(overlaps(l.frames)).toBe(0);
      expect(overlaps(cardsOf(l))).toBe(0);
      for (const f of l.frames)
        for (const c of f.cards) {
          expect(c.x).toBeGreaterThanOrEqual(0);
          expect(c.x + c.w).toBeLessThanOrEqual(FRAME_W);
          expect(c.y + c.h).toBeLessThanOrEqual(f.h);
        }
    }
  });

  it("starts with the target, then the riskiest host", () => {
    const l = layoutCanvas(scan());
    expect(l.frames[0]).toMatchObject({ id: "domain:a.com", x: 0, y: 0 });
    expect(l.frames[1].id).toBe("subdomain:h4.a.com");
    expect(l.frames[1].risk).toBe(5);
  });

  it("files a host's finds under it, indented along the way to them", () => {
    const f = layoutCanvas(scan()).frames[1];
    const at = (id: string) => f.cards.find((c) => c.id === id)!;
    expect(at("ip:10.0.0.4").parent).toBe("subdomain:h4.a.com");
    expect(at("port:10.0.0.4:443").parent).toBe("ip:10.0.0.4");
    expect(at("cve:CVE-1").parent).toBe("service:10.0.0.4:443");
    expect(at("cve:CVE-1").x).toBeGreaterThan(at("ip:10.0.0.4").x);
    expect(f.cards[0]).toMatchObject({ id: "subdomain:h4.a.com", w: CARD_W, parent: null });
  });

  it("gives an address shared by several names its own frame", () => {
    expect(layoutCanvas(scan()).frameOf.get("ip:9.9.9.9")!.id).toBe("ip:9.9.9.9");
  });

  it("collects hosts with nothing on them in one list", () => {
    const f = layoutCanvas(scan()).frameOf.get("subdomain:h1.a.com")!;
    expect(f).toMatchObject({ id: "group:subdomain", title: "subdomain", head: null });
  });

  it("collapses long lists, opens them in steps and shows what is asked for", () => {
    const g = scan(12, 200);
    const key = "subdomain:h2.a.com|url";
    const frame = (o = {}) => layoutCanvas(g, o).frameOf.get("subdomain:h2.a.com")!;
    const urls = (f: ReturnType<typeof frame>) => f.cards.filter((c) => c.id.startsWith("url:")).length;
    expect(urls(frame())).toBe(FEW);
    expect(frame().cards.find((c) => c.more)!.more).toMatchObject({ kind: "url", hidden: 195 });
    expect(urls(frame({ open: new Map([[key, 55]]) }))).toBe(55);
    const all = frame({ open: new Map([[key, 205]]) });
    expect(urls(all)).toBe(200);
    expect(all.cards.find((c) => c.more)!.more!.hidden).toBe(0); // "collapse"
    const far = "url:https://h2.a.com/150";
    expect(frame().cards.some((c) => c.id === far)).toBe(false);
    expect(frame({ reveal: new Set([far]) }).cards.some((c) => c.id === far)).toBe(true);
    // Revealing something deep opens the whole way to it.
    const deep = layoutCanvas(g, { reveal: new Set(["cve:CVE-1"]) });
    expect(cardsOf(deep).some((c) => c.id === "cve:CVE-1")).toBe(true);
  });

  it("is the same for the same scan, in whatever order it arrived", () => {
    const a = scan();
    const b = store([...a.nodes.values()].reverse(), [...a.edges.values()].reverse());
    const plain = (l: Layout) => l.frames.map((f) => [f.id, f.x, f.y, f.cards.map((c) => c.id)]);
    expect(plain(layoutCanvas(b))).toEqual(plain(layoutCanvas(a)));
  });

  it("keeps frames in their column and order while a scan grows", () => {
    const g = scan(12, 3);
    const before = layoutCanvas(g);
    g.apply({ nodes: [node("cve:CVE-2", { severity: "critical" }), node("subdomain:new.a.com"), node("url:https://new")],
      edges: [edge("service:10.0.0.8:443", "cve:CVE-2"), edge("domain:a.com", "subdomain:new.a.com"), edge("subdomain:new.a.com", "url:https://new")] } as graph.Delta);
    const after = layoutCanvas(g, { keep: before });
    for (const f of before.frames) expect(after.frames.find((x) => x.id === f.id)?.x).toBe(f.x);
    expect(overlaps(after.frames)).toBe(0);
  });

  it("leaves a dragged frame where the user put it, and the others where they were", () => {
    const before = layoutCanvas(scan());
    const l = layoutCanvas(scan(), { pinned: new Map([["subdomain:h4.a.com", { x: -900, y: 150 }]]) });
    expect(l.frameOf.get("subdomain:h4.a.com")).toMatchObject({ x: -900, y: 150, pinned: true });
    expect(l.bounds.x1).toBe(-900);
    for (const f of before.frames) if (f.id !== "subdomain:h4.a.com") expect(l.frameOf.get(f.members[0])).toMatchObject({ x: f.x, y: f.y });
  });

  it("moves what hangs on a dragged card with it", () => {
    const at = (l: Layout, id: string) => cardsOf(l).find((c) => c.id === id)!;
    const a = layoutCanvas(scan()), b = layoutCanvas(scan(), { nudged: new Map([["ip:10.0.0.4", { x: 500, y: 20 }]]) });
    expect(at(b, "cve:CVE-1").x - at(a, "cve:CVE-1").x).toBe(500);
    expect(at(b, "subdomain:h4.a.com").x).toBe(at(a, "subdomain:h4.a.com").x);
  });

  it("hides a kind but not what hangs on it", () => {
    const l = layoutCanvas(scan(), { hiddenKinds: new Set(["port", "subdomain"]) });
    const ids = cardsOf(l).map((c) => c.id);
    expect(ids.some((i) => i.startsWith("port:") || i.startsWith("subdomain:"))).toBe(false);
    expect(ids).toContain("cve:CVE-1");
  });

  it("files a page of a scanned address under the port that served it", () => {
    const o = "url:http://10.0.0.1:8080";
    const g = store(
      [node("ip:10.0.0.1", { root: true }), node("port:10.0.0.1:8080"), node("port:10.0.0.1:8443"), node(o), node("url:https://10.0.0.1:8443/"), node(o + "/app.js"), node("url:https://10.0.0.1:8443/app.js"), node("url:http://10.0.0.1:9/lost")],
      [edge("ip:10.0.0.1", "port:10.0.0.1:8080"), edge("ip:10.0.0.1", "port:10.0.0.1:8443"), edge("port:10.0.0.1:8080", o), edge("port:10.0.0.1:8443", "url:https://10.0.0.1:8443/"),
        edge("ip:10.0.0.1", o + "/app.js"), edge("ip:10.0.0.1", "url:https://10.0.0.1:8443/app.js"), edge("ip:10.0.0.1", "url:http://10.0.0.1:9/lost")],
    );
    const l = layoutCanvas(g);
    expect(l.frameOf.get(o + "/app.js")!.id).toBe("port:10.0.0.1:8080");
    expect(l.frameOf.get("url:https://10.0.0.1:8443/app.js")!.id).toBe("port:10.0.0.1:8443");
    expect(l.frameOf.get("url:http://10.0.0.1:9/lost")!.id).toBe("ip:10.0.0.1"); // no such page: stays
    expect(l.frames.flatMap((f) => f.members).sort()).toEqual([...g.nodes.keys()].sort());
  });

  it("survives a graph without a target, with loops and with islands", () => {
    const g = store([node("url:x"), node("subdomain:b"), node("ip:1"), node("email:e")],
      [edge("subdomain:b", "url:x"), edge("url:x", "subdomain:b"), edge("ip:1", "ip:1")]);
    const l = layoutCanvas(g);
    expect(l.root).toBeNull();
    expect(l.frames.flatMap((f) => f.members).sort()).toEqual([...g.nodes.keys()].sort());
    expect(layoutCanvas(new GraphStore()).frames).toEqual([]);
  });

  it("lays out ten thousand nodes quickly", () => {
    const g = scan(300, 65);
    expect(g.nodes.size).toBeGreaterThan(10000);
    const t = performance.now();
    layoutCanvas(g);
    expect(performance.now() - t).toBeLessThan(1000);
  });
});

describe("graph store", () => {
  it("holds an edge back until both ends exist", () => {
    const g = store([node("ip:1")], [edge("ip:1", "port:1")]);
    expect(g.edges.size).toBe(0);
    g.apply({ nodes: [node("port:1")], edges: [] } as unknown as graph.Delta);
    expect(g.edges.size).toBe(1);
    expect(g.neighborsOf("port:1")).toEqual([{ id: "ip:1", type: "ip", label: "1", rel: "x", dir: "in" }]);
  });
  it("skips broken elements, keeps the rest, updates props and drops stale nodes", () => {
    const g = store([null as any, node("ip:1"), { id: "" } as any], [null as any, { id: "e" } as any]);
    g.apply({ nodes: [{ ...node("ip:1", { root: true }), label: "" }] } as any);
    expect(g.nodes.get("ip:1")).toMatchObject({ label: "1", props: { root: true } });
    g.sync({ nodes: [node("ip:2")], edges: [] } as any);
    expect([...g.nodes.keys()]).toEqual(["ip:2"]);
    g.apply(null);
  });
});
