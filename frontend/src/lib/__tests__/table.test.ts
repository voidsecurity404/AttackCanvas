import { describe, expect, it } from "vitest";
import { countKinds, filterNodes, kindOf, nextSort, sortNodes } from "../table";

const n = (id: string, type: string, props: any = {}, label = id) => ({ id, type, label, props }) as any;
const ids = (l: any[]) => l.map((x) => x.id);

describe("kindOf", () => {
  it("separates foreign hosts from real subdomains", () => {
    expect(kindOf(n("a", "subdomain"))).toBe("subdomain");
    expect(kindOf(n("a", "subdomain", { external: true }))).toBe("external");
    expect(kindOf(n("a", "ip", { external: true }))).toBe("ip");
  });
});

describe("sortNodes", () => {
  it("sorts names naturally and does not mutate the input", () => {
    const list = [n("h10", "ip"), n("h9", "ip"), n("H1", "ip")];
    expect(ids(sortNodes(list, { key: "name", dir: 1 }))).toEqual(["H1", "h9", "h10"]);
    expect(ids(sortNodes(list, { key: "name", dir: -1 }))).toEqual(["h10", "h9", "H1"]);
    expect(ids(list)).toEqual(["h10", "h9", "H1"]);
  });
  it("puts the worst severity first, KEV above critical, empty last both ways", () => {
    const list = [
      n("none", "ip"), n("low", "finding", { severity: "low" }), n("crit", "cve", { severity: "CRITICAL" }),
      n("kev", "cve", { severity: "medium", known_exploited: true }),
    ];
    expect(ids(sortNodes(list, { key: "severity", dir: -1 }))).toEqual(["kev", "crit", "low", "none"]);
    expect(ids(sortNodes(list, { key: "severity", dir: 1 }))).toEqual(["low", "crit", "kev", "none"]);
  });
  it("sorts by HTTP status given as number or string", () => {
    const list = [n("a", "url", { status: "500" }), n("b", "url"), n("c", "url", { status: 200 })];
    expect(ids(sortNodes(list, { key: "status", dir: 1 }))).toEqual(["c", "a", "b"]);
  });
  it("sorts by tag rank", () => {
    const list = [n("a", "ip"), n("b", "ip")];
    expect(ids(sortNodes(list, { key: "tag", dir: -1 }, (id) => (id === "b" ? 4 : 0)))).toEqual(["b", "a"]);
  });
});

describe("nextSort", () => {
  it("toggles the same column and picks a useful default for a new one", () => {
    expect(nextSort({ key: "name", dir: 1 }, "name")).toEqual({ key: "name", dir: -1 });
    expect(nextSort({ key: "name", dir: 1 }, "severity")).toEqual({ key: "severity", dir: -1 });
    expect(nextSort({ key: "severity", dir: 1 }, "status")).toEqual({ key: "status", dir: 1 });
  });
});

describe("filterNodes / countKinds", () => {
  const list = [n("subdomain:www.a.com", "subdomain", {}, "www.a.com"), n("subdomain:ns.x.net", "subdomain", { external: true }, "ns.x.net")];
  it("filters by kind and text", () => {
    expect(ids(filterNodes(list, "", "external"))).toEqual(["subdomain:ns.x.net"]);
    expect(ids(filterNodes(list, " WWW ", "all"))).toEqual(["subdomain:www.a.com"]);
  });
  it("counts kinds", () => expect(countKinds(list)).toEqual({ subdomain: 1, external: 1 }));
});
