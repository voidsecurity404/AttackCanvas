// Graph-level actions shared by several components.
import { tr } from "./lang";
import { app, errMsg } from "./state.svelte";
import { DemoOpen, HistoryCompare, HistoryOpen, PathGet, Snapshot, Status } from "./api";
import type { graph } from "./models";

/** Replace the whole graph with a delta and settle the layout. */
export function showGraph(d: graph.Delta | null | undefined) {
  const v = app.view;
  if (!v) return;
  app.selected = null;
  app.statusFilter = null;
  v.reset();
  if (d) v.apply(d);
  app.refreshCounts();
  v.finalize();
}

/** Visual diff of two stored scans (empty ids = latest vs the one before). */
export async function compareScans(target: string, from = "", to = "") {
  if (app.running) {
    app.flash(tr("ℹ️ Идёт сканирование — сравните после завершения"));
    return;
  }
  if (!target.trim()) {
    app.flash(tr("ℹ️ Сначала просканируйте цель или откройте её из истории"));
    return;
  }
  try {
    const c = await HistoryCompare(target, from, to);
    if (!c.from) {
      app.flash(tr("ℹ️ Предыдущее сканирование не найдено — просканируйте ещё раз, чтобы сравнить"));
      return;
    }
    showGraph(c.graph);
    app.view?.markDiff(c.added ?? [], c.removed ?? []);
    app.graphTarget = c.target || target;
    app.loadNotes(app.graphTarget);
    app.diff = { target: c.target, from: c.from, to: c.to, added: c.added?.length ?? 0, removed: c.removed?.length ?? 0 };
    app.mode = "graph";
  } catch (e) {
    app.flash("❌ " + errMsg(e));
  }
}

/** Leave diff mode: redraw the server's current graph. */
export async function exitDiff() {
  app.diff = null;
  app.view?.clearDiff();
  try {
    const [snap, st] = await Promise.all([Snapshot(), Status()]);
    showGraph(snap);
    app.graphTarget = st.target ?? "";
    app.loadNotes();
  } catch (e) {
    app.flash("❌ " + errMsg(e));
  }
}

/** Make a stored scan the current graph (server side too, so exports match). */
export async function openScan(target: string, id: string) {
  if (app.running) {
    app.flash(tr("ℹ️ Идёт сканирование — дождитесь завершения"));
    return;
  }
  try {
    const d = await HistoryOpen(target, id);
    app.diff = null;
    app.target = target;
    app.graphTarget = target;
    app.demo = false;
    app.error = "";
    app.logs = [];
    app.progress = null;
    app.timings = [];
    showGraph(d);
    app.loadNotes(target);
    app.flash(tr("Сканирование открыто: ") + target);
  } catch (e) {
    app.flash("❌ " + errMsg(e));
  }
}

/** Open the built-in sample scan. */
export async function openDemo() {
  if (app.running) {
    app.flash(tr("ℹ️ Идёт сканирование — дождитесь завершения"));
    return;
  }
  try {
    const d = await DemoOpen();
    app.diff = null;
    app.error = "";
    app.logs = [];
    app.progress = null;
    app.timings = [];
    showGraph(d);
    app.graphTarget = (await Status()).target ?? "";
    app.demo = true;
    app.loadNotes();
    app.mode = "overview";
  } catch (e) {
    app.flash("❌ " + errMsg(e));
  }
}

/** Show one node on the graph with its panel open. */
export function showNode(id: string) {
  app.mode = "graph";
  // The graph is display:none in other views; let it get a size first.
  requestAnimationFrame(() => {
    app.selected = app.view?.focusNode(id) ?? app.selected;
    app.hiddenKinds = app.view?.hiddenKinds() ?? [];
  });
}

/** Light up the attack path from the target to a node. */
export async function showPath(id: string, known?: string[]) {
  try {
    const ids = known ?? ((await PathGet(id)) ?? []).map((s) => s.id);
    if (ids.length < 2) {
      app.flash(tr("ℹ️ Путь от цели до этого узла не найден"));
      return;
    }
    app.mode = "graph";
    app.statusFilter = null;
    requestAnimationFrame(() => {
      if (!app.view?.showPath(ids)) app.flash(tr("ℹ️ Путь от цели до этого узла не найден"));
      app.hiddenKinds = app.view?.hiddenKinds() ?? [];
    });
  } catch (e) {
    app.flash("❌ " + errMsg(e));
  }
}

/** Short local date-time for history lists. */
export function when(iso: string): string {
  const d = new Date(iso);
  return isNaN(+d) ? iso : d.toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" });
}
