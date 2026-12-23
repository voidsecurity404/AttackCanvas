import { describe, expect, it } from "vitest";
import { recount, withNotes } from "../staticDemo";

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
