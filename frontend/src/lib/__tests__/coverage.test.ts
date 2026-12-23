// The interface must know everything the scanner can report: a new finding or
// relation in the Go code without a text here fails this test.
import { describe, expect, it } from "vitest";
import { guideFor } from "../guidance";
import { relName } from "../i18n";
import type { graph } from "../models";

const go = Object.entries(import.meta.glob("../../../../internal/{recon,scan,cve}/*.go", { query: "?raw", import: "default", eager: true }) as Record<string, string>)
  .filter(([p]) => !p.endsWith("_test.go")).map(([, s]) => s).join("\n");
const all = (re: RegExp) => [...new Set([...go.matchAll(re)].map((m) => m[1]))];
const node = (type: string, id: string, props = {}) => ({ id: `${type}:${id}`, type, label: id, props }) as graph.Node;

describe("knows what the scanner reports", () => {
  it("has a guide for every kind of finding", () => {
    const kinds = all(/(?:Finding|Evidence)\((?:[^\n]*?)"([a-z][a-z-]+):"\s*\+/g);
    expect(kinds.length).toBeGreaterThan(20);
    expect(kinds.filter((k) => !guideFor(node("finding", `${k}:x.test`)))).toEqual([]);
  });

  it("names every relation", () => {
    const rels = all(/\.Edge\([^\n]*"([a-z_]+)"\)/g);
    expect(rels.length).toBeGreaterThan(20);
    expect(rels.filter((r) => relName(r) === r)).toEqual([]);
  });

  it("guides through ports, answers and other nodes", () => {
    expect(guideFor(node("port", "1.1.1.1:22/tcp", { port: 22 }))?.title).toContain("SSH");
    expect(guideFor(node("port", "1.1.1.1:8443/tcp", { port: 8443, service: "https-alt" }))?.tools).toContain("nuclei");
    expect(guideFor(node("port", "1.1.1.1:5/tcp", { port: 5 }))).toBeNull();
    expect(guideFor({ ...node("port", "x"), label: "445/tcp", props: undefined } as any)?.title).toContain("445");
    for (const [code, want] of [[200, null], [302, "302"], [403, "403"], [404, null], [503, "503"]] as const) {
      const g = guideFor(node("url", "http://x", { status: code }));
      want ? expect(g?.title).toContain(want) : expect(g).toBeNull();
    }
    expect(guideFor(node("cve", "CVE-1"))).not.toBeNull();
    expect(guideFor(node("ip", "1.1.1.1"))).toBeNull();
    expect(guideFor(null as any)).toBeNull();
  });
});
