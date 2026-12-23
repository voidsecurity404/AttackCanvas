import { describe, expect, it } from "vitest";
import type { Finding } from "../api";
import { rankCommands, matchScore, isTyping } from "../commands";
import { cweURL, filterFindings } from "../findings";
import { glyph } from "../glyphs";
import { percent, stageSteps } from "../progress";

describe("progress", () => {
  const p = { phase: "Probe", done: 5, total: 10, finished: false };
  it("percent", () => {
    expect(percent(null)).toBe(0);
    expect(percent(p)).toBe(50);
    expect(percent({ ...p, done: 10 })).toBe(99); // not finished yet
    expect(percent({ ...p, total: 0 })).toBe(0);
    expect(percent({ ...p, phase: "Done", done: 10, finished: true })).toBe(100);
    expect(percent({ ...p, done: 10, finished: true, aborted: "timeout" })).toBe(99);
  });
  it("stages", () => {
    expect(stageSteps(p).map((s) => s.state)).toEqual(["done", "done", "now", "todo", "todo", "todo"]);
    expect(stageSteps(null).every((s) => s.state === "todo")).toBe(true);
    expect(stageSteps({ ...p, phase: "Done", finished: true }).every((s) => s.state === "done")).toBe(true);
  });
});

describe("command palette", () => {
  const items = [{ title: "api.example.com" }, { title: "Export PDF", keywords: "report" }, { title: "Table" }, { title: "My reports" }];
  it("ranks title matches over keywords and needs every word", () => {
    expect(rankCommands("report", items).map((x) => x.title)).toEqual(["My reports", "Export PDF"]);
    expect(rankCommands("export pdf", items)).toHaveLength(1);
    expect(rankCommands("export table", items)).toEqual([]);
    expect(rankCommands("", items)).toHaveLength(4);
    expect(rankCommands("", items, 2)).toHaveLength(2);
  });
  it("prefers a word start", () => expect(matchScore("example", items[0])).toBe(1));
  it("knows when the user is typing", () => {
    expect(isTyping({ tagName: "INPUT", type: "text" } as any)).toBe(true);
    expect(isTyping({ tagName: "INPUT", type: "checkbox" } as any)).toBe(false);
    expect(isTyping({ tagName: "BUTTON" } as any)).toBe(false);
    expect(isTyping(null)).toBe(false);
  });
});

describe("findings", () => {
  const f = (id: string, severity: string, status: Finding["status"], cwe = ""): Finding =>
    ({ id, label: id, kind: "finding", severity, status, guide: { cwe }, path: null });
  const all = [f("a", "critical", "new", "CWE-1"), f("b", "high", "fixed"), f("c", "high", "reopened"), f("d", "low", "fp")];
  const ids = (q: string, severity: string, status: "open" | "closed" | "all") => filterFindings(all, { query: q, severity, status }).map((x) => x.id).join("");
  it("filters", () => {
    expect(ids("", "all", "open")).toBe("ac");
    expect(ids("", "all", "closed")).toBe("bd");
    expect(ids("", "high", "all")).toBe("bc");
    expect(ids("cwe-1", "all", "all")).toBe("a");
  });
  it("links CWE", () => {
    expect(cweURL("CWE-538")).toContain("/538.html");
    expect(cweURL("javascript:1")).toBe("");
  });
});

it("glyphs exist for the main kinds only", () => {
  expect(glyph("domain")).toMatch(/^data:image\/svg/);
  expect(glyph("url")).toBe("");
  expect(glyph("url", true)).not.toBe("");
});
