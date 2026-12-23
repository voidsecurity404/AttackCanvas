// Starting, stopping and opening scans, with a fake server.
import { beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  StartScan: vi.fn(), CancelScan: vi.fn(), Status: vi.fn(), Snapshot: vi.fn(), HistoryOpen: vi.fn(),
  HistoryCompare: vi.fn(), DemoOpen: vi.fn(), PathGet: vi.fn(), NotesLoad: vi.fn(),
}));
vi.mock("../api", () => api);
(globalThis as any).window ??= globalThis;
(globalThis as any).requestAnimationFrame = (f: () => void) => f();

import { app } from "../state.svelte";
import { cancelScan, startScan } from "../scan";
import { compareScans, exitDiff, openDemo, openScan, showNode, showPath, when } from "../actions";

const snap = { nodes: [{ id: "ip:1", type: "ip", label: "1", props: {} }], edges: [] };
const view = () => ({
  reset: vi.fn(), apply: vi.fn(), finalize: vi.fn(), markDiff: vi.fn(), clearDiff: vi.fn(), setTags: vi.fn(), setHiddenKinds: vi.fn(),
  counts: () => ({ nodes: 1, edges: 0 }), statusCounts: () => ({}), allNodes: () => snap.nodes, rawOf: () => undefined,
  focusNode: vi.fn(() => snap.nodes[0]), hiddenKinds: () => ["port"], showPath: vi.fn(() => true),
});
let v: ReturnType<typeof view>;

beforeEach(() => {
  Object.values(api).forEach((f) => f.mockReset());
  api.NotesLoad.mockResolvedValue({});
  api.Status.mockResolvedValue({ running: false, target: "a.test" });
  v = view();
  Object.assign(app, {
    view: v, target: "a.test", graphTarget: "", running: false, cancelling: false, error: "", toast: "", diff: null, demo: false,
    mode: "overview", selected: null, notes: {}, hiddenKinds: [], liveCounts: { nodes: 0, edges: 0 },
  });
});

describe("scan", () => {
  it("starts once, however often the button is pressed", async () => {
    api.StartScan.mockResolvedValue(undefined);
    await Promise.all([startScan(true), startScan(true)]);
    expect(api.StartScan.mock.calls).toEqual([["a.test", true, "standard"]]);
    expect(app.running).toBe(true);
    expect(app.mode).toBe("graph");
  });

  it("does nothing without a target", async () => {
    app.target = "  ";
    await startScan(false);
    expect(api.StartScan).not.toHaveBeenCalled();
  });

  it("keeps the open graph and shows the reason when refused", async () => {
    api.StartScan.mockRejectedValue(new Error("bad target"));
    await startScan(false);
    expect([app.running, app.error, app.mode]).toEqual([false, "bad target", "overview"]);
    expect(v.reset).not.toHaveBeenCalled();
    // Another tab started a scan meanwhile; then the server is gone.
    api.Status.mockResolvedValue({ running: true, target: "b.test" });
    await startScan(false);
    expect(app.running).toBe(true);
    app.running = false;
    api.Status.mockRejectedValue(new Error("down"));
    await startScan(false);
    expect(app.running).toBe(false);
  });

  it("stays in «stopping» until the server says the scan is over", async () => {
    vi.useFakeTimers();
    app.running = true;
    api.CancelScan.mockResolvedValue(undefined);
    api.Status.mockResolvedValueOnce({ running: true }).mockRejectedValueOnce(new Error("net")).mockResolvedValue({ running: false });
    const p = cancelScan();
    void cancelScan(); // a second press
    await vi.advanceTimersByTimeAsync(2500);
    expect([app.running, app.cancelling]).toEqual([true, true]);
    await vi.advanceTimersByTimeAsync(1000);
    await p;
    expect([app.running, app.cancelling]).toEqual([false, false]);
    expect(api.CancelScan).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
  });
});

describe("stored scans", () => {
  it("opens one", async () => {
    api.HistoryOpen.mockResolvedValue(snap);
    app.demo = true;
    await openScan("b.test", "1");
    expect(v.apply).toHaveBeenCalledWith(snap);
    expect([app.target, app.graphTarget, app.demo]).toEqual(["b.test", "b.test", false]);
  });

  it("leaves everything as it was when it cannot be opened", async () => {
    api.HistoryOpen.mockRejectedValue(new Error("gone"));
    app.graphTarget = "a.test";
    await openScan("b.test", "1");
    expect(app.graphTarget).toBe("a.test");
    expect(v.reset).not.toHaveBeenCalled();
    expect(app.toast).toContain("gone");
  });

  it("never replaces the graph of a running scan", async () => {
    app.running = true;
    await openScan("b.test", "1");
    await compareScans("b.test");
    await openDemo();
    expect(api.HistoryOpen.mock.calls.length + api.HistoryCompare.mock.calls.length + api.DemoOpen.mock.calls.length).toBe(0);
    expect(app.toast).not.toBe("");
  });

  it("compares two and goes back", async () => {
    api.HistoryCompare.mockResolvedValue({ target: "a.test", from: "1", to: "2", graph: snap, added: ["ip:1"], removed: null });
    await compareScans("a.test");
    expect(v.markDiff).toHaveBeenCalledWith(["ip:1"], []);
    expect(app.diff).toEqual({ target: "a.test", from: "1", to: "2", added: 1, removed: 0 });
    api.Snapshot.mockResolvedValue(snap);
    await exitDiff();
    expect(app.diff).toBeNull();
    expect(app.graphTarget).toBe("a.test");
  });

  it("explains that there is nothing to compare with", async () => {
    await compareScans(" ");
    expect(api.HistoryCompare).not.toHaveBeenCalled();
    api.HistoryCompare.mockResolvedValue({ from: "" });
    await compareScans("a.test");
    expect(app.diff).toBeNull();
    expect(v.reset).not.toHaveBeenCalled();
  });

  it("opens the sample", async () => {
    api.DemoOpen.mockResolvedValue(snap);
    await openDemo();
    expect([app.demo, app.mode, app.graphTarget]).toEqual([true, "overview", "a.test"]);
  });
});

describe("notes and navigation", () => {
  it("ignores notes that arrive after another graph was opened", async () => {
    let done!: (v: unknown) => void;
    api.NotesLoad.mockReturnValueOnce(new Promise((r) => (done = r)));
    app.graphTarget = "a.test";
    const slow = app.loadNotes();
    app.graphTarget = "b.test";
    await app.loadNotes();
    done({ x: { text: "of a.test" } });
    await slow;
    expect(app.notes).toEqual({});
  });

  it("ignores a late failure for another graph as well", async () => {
    let fail!: (e: unknown) => void;
    api.NotesLoad.mockReturnValueOnce(new Promise((_, r) => (fail = r)));
    app.graphTarget = "a.test";
    const slow = app.loadNotes();
    app.graphTarget = "b.test";
    api.NotesLoad.mockResolvedValueOnce({ "ip:1": { text: "mine" } });
    await app.loadNotes();
    fail(new Error("timeout"));
    await slow;
    expect(app.notes).toEqual({ "ip:1": { text: "mine" } });
  });

  it("shows a node and a path", async () => {
    showNode("ip:1");
    expect([app.mode, app.selected?.id, app.hiddenKinds.join()]).toEqual(["graph", "ip:1", "port"]);
    app.mode = "findings";
    api.PathGet.mockResolvedValue(null);
    await showPath("x");
    expect(app.mode).toBe("findings");
    await showPath("x", ["a", "x"]);
    expect(v.showPath).toHaveBeenCalledWith(["a", "x"]);
    expect(app.mode).toBe("graph");
  });

  it("switches kinds and drawers", () => {
    app.toggleKind("ip");
    app.toggleKind("port");
    app.toggleKind("ip");
    expect(v.setHiddenKinds).toHaveBeenLastCalledWith(["port"]);
    app.toggleDrawer("risk");
    app.toggleDrawer("monitor");
    expect(app.drawer).toBe("monitor");
    app.toggleDrawer("monitor");
    expect(app.drawer).toBeNull();
  });

  it("formats times and keeps what is not one", () => {
    expect(when("nonsense")).toBe("nonsense");
    expect(when("2026-01-02T03:04:05Z")).toMatch(/\d/);
  });
});
