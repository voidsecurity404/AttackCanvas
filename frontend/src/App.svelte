<script lang="ts">
  import { tr } from "./lib/lang";
  import { onMount } from "svelte";
  import { CanvasView } from "./lib/canvas";
  import {
    NmapInstalled,
    Snapshot,
    Status,
    Timings,
    EventsOn,
    OnReconnect,
    OverviewGet,
  } from "./lib/api";
  import type { core, graph } from "./lib/models";
  import { app } from "./lib/state.svelte";
  import { exitDiff, openDemo } from "./lib/actions";
  import { isTyping } from "./lib/commands";
  import Sidebar from "./components/Sidebar.svelte";
  import Topbar from "./components/Topbar.svelte";
  import Overview from "./components/Overview.svelte";
  import FindingsView from "./components/FindingsView.svelte";
  import CommandPalette from "./components/CommandPalette.svelte";
  import Icon from "./components/Icon.svelte";
  import DetailPanel from "./components/DetailPanel.svelte";
  import SettingsModal from "./components/SettingsModal.svelte";
  import Footer from "./components/Footer.svelte";
  import Legend from "./components/Legend.svelte";
  import HistoryDrawer from "./components/HistoryDrawer.svelte";
  import MonitorDrawer from "./components/MonitorDrawer.svelte";
  import ProjectsDrawer from "./components/ProjectsDrawer.svelte";
  import RiskDrawer from "./components/RiskDrawer.svelte";
  import SourcesDrawer from "./components/SourcesDrawer.svelte";
  import TableView from "./components/TableView.svelte";
  import Gallery from "./components/Gallery.svelte";

  // When a long scan finishes while the user is on another tab, mark the page
  // title so they notice; it reverts the moment they come back.
  const BASE_TITLE = document.title;
  function notifyDoneInTitle() {
    if (!document.hidden) return;
    document.title = "✅ " + BASE_TITLE;
    const restore = () => {
      if (document.hidden) return;
      document.title = BASE_TITLE;
      document.removeEventListener("visibilitychange", restore);
    };
    document.addEventListener("visibilitychange", restore);
  }

  let graphEl: HTMLDivElement;
  let graphSearch = $state("");
  let hits = $state(0);
  let hitAt = $state(0);
  // The user's own arrangement of the canvas is remembered per target; a
  // comparison of two scans is a picture of its own.
  $effect(() => {
    const key = app.diff ? "" : app.graphTarget; // read first: app.view is not reactive
    app.view?.setKey(key);
  });
  function runGraphSearch() {
    hits = app.view?.search(graphSearch) ?? 0;
    hitAt = hits ? 1 : 0;
  }

  function searchKey(e: KeyboardEvent) {
    if (e.key === "Enter") hitAt = app.view?.nextMatch(e.shiftKey ? -1 : 1) ?? 0;
    else if (e.key === "Escape" && graphSearch) {
      graphSearch = "";
      runGraphSearch();
    } else return;
    e.preventDefault();
    e.stopPropagation();
  }

  // Delta coalescing buffer (plain, non-reactive).
  let pending: { nodes: any[]; edges: any[] } | null = null;
  let rafScheduled = false;
  let scanGen = 0; // bumped on every new scan; invalidates in-flight resyncs

  function flushPending() {
    const p = pending;
    pending = null;
    rafScheduled = false;
    if (p && app.view) app.view.apply(p as unknown as graph.Delta);
  }

  onMount(() => {
    const view = new CanvasView(graphEl, (n) => (app.selected = n));
    app.view = view;
    // Read-only diagnostics handle (layout quality checks from the console/E2E).
    (window as any).__attackCanvas = { view };
    view.onTap = () => (app.statusFilter = null); // any graph click replaces the status highlight
    NmapInstalled().then((v) => (app.nmapOk = v)).catch(() => {});

    // Coalesce bursts of deltas into one apply per animation frame. A setTimeout
    // runs alongside the rAF as a fallback for hidden tabs (rAF paused).
    const doFlush = () => {
      if (!pending) return;
      try {
        flushPending();
        app.refreshCounts();
      } catch (err) {
        console.error("graph flush failed", err);
        rafScheduled = false;
      }
    };
    const offDelta = EventsOn("scan:delta", (d: graph.Delta) => {
      if (app.diff) return; // a diff view is on screen; the live graph resyncs on exit
      if (!pending) pending = { nodes: [], edges: [] };
      if (d.nodes) pending.nodes.push(...d.nodes);
      if (d.edges) pending.edges.push(...d.edges);
      if (!rafScheduled) {
        rafScheduled = true;
        requestAnimationFrame(doFlush);
        setTimeout(doFlush, 500);
      }
    });
    const offLog = EventsOn("scan:log", (l: core.LogLine) => {
      app.logs = [...app.logs.slice(-300), l];
    });
    const offProg = EventsOn("scan:progress", (p: core.Progress) => {
      app.progress = p;
      if (p.finished) {
        const cancelled = app.cancelling;
        app.running = false;
        app.cancelling = false;
        flushPending();
        app.refreshCounts();
        view.finalize();
        if (!cancelled) {
          app.flash("✅ " + tr("Сканирование завершено"));
          notifyDoneInTitle();
        }
      }
    });
    // A scan started — by this tab, another tab or the monitor. The server has
    // already replaced its graph, so every tab starts from an empty view
    // (otherwise a monitor scan got merged on top of the old graph).
    const offStart = EventsOn("scan:start", (s: { target: string; monitor?: boolean; project?: string }) => {
      scanGen++;
      pending = null;
      rafScheduled = false;
      app.error = ""; // a stale "invalid target" banner no longer applies
      app.diff = null;
      app.logs = [];
      app.selected = null;
      app.progress = null;
      app.timings = [];
      app.statusFilter = null;
      if (!app.running) app.target = s.target; // not started from this tab's input
      app.graphTarget = s.target;
      app.demo = false;
      app.openFindings = 0;
      app.running = true;
      app.cancelling = false;
      view.reset();
      graphSearch = "";
      app.refreshCounts();
      app.loadNotes(s.target);
      if (s.monitor) app.flash(tr("Запущено сканирование мониторинга: ") + s.target);
      else if (s.project) app.flash("ℹ️ " + s.project + tr(": сканирование ") + s.target);
    });
    // The server graph was replaced (a stored scan was opened somewhere).
    const offReset = EventsOn("graph:reset", () => {
      if (!app.running && !app.diff) resync();
    });
    const offTiming = EventsOn("scan:timing", (t: any) => {
      const i = app.timings.findIndex((x) => x.name === t.name);
      if (i >= 0) app.timings[i] = t;
      else app.timings = [...app.timings, t];
    });

    // Full re-sync from the server: on SSE reconnect and when opened mid-scan.
    let retry: number | undefined;
    const resync = async () => {
      clearTimeout(retry);
      const gen = scanGen;
      try {
        const [snap, st, tm, ov] = await Promise.all([Snapshot(), Status(), Timings(), OverviewGet()]);
        if (gen !== scanGen || app.diff) return; // stale, or a diff is on screen
        if (st.target && !app.target && !ov.demo) app.target = st.target;
        app.graphTarget = st.target ?? "";
        app.demo = ov.demo;
        app.openFindings = ov.open;
        app.running = st.running;
        if (!st.running) app.cancelling = false;
        app.timings = tm ?? [];
        // sync, not apply: drop what the server no longer has (its graph may
        // have been replaced while this tab was disconnected).
        pending = null;
        if (snap) view.sync(snap);
        app.selected = null;
        app.loadNotes();
        app.refreshCounts();
        if (!st.running) view.finalize();
      } catch {
        // The server is still starting or was restarted: without another try the
        // page would stay empty although a graph is there.
        if (gen === scanGen) retry = window.setTimeout(resync, 3000);
      }
    };
    const offReconnect = OnReconnect(resync);
    resync();

    return () => {
      clearTimeout(retry);
      offReconnect();
      offDelta();
      offLog();
      offProg();
      offStart();
      offReset();
      offTiming();
      view.destroy();
    };
  });

  const VIEWS = ["overview", "findings", "graph", "table", "gallery"] as const;

  function onKey(e: KeyboardEvent) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      app.palette = !app.palette;
      return;
    }
    if (e.defaultPrevented || app.palette || app.settings || document.querySelector(".modal-bg")) return;
    if (e.key === "Escape") {
      if (app.selected) app.selected = null;
      else if (app.drawer) app.drawer = null;
      else app.view?.clear();
      return;
    }
    if (e.ctrlKey || e.metaKey || e.altKey || isTyping(e.target)) return;
    if (e.key === "/") {
      e.preventDefault();
      const box = document.querySelector<HTMLInputElement>("[data-search]");
      if (box) box.focus();
      else app.palette = true;
    } else if (e.key >= "1" && e.key <= "5") app.mode = VIEWS[Number(e.key) - 1];
  }

  const toastKind = $derived(app.toast.startsWith("✅") ? "ok" : app.toast.startsWith("❌") ? "error" : "info");
</script>

<svelte:window onkeydown={onKey} />

<div class="app">
  <Sidebar />
  <div class="main">
  <Topbar />

  {#if app.toast}<div class="toast {toastKind}" role="status"><Icon name={toastKind} size={18} /> {app.toast.replace(/^(✅|❌|ℹ️?)\s*/, "")}</div>{/if}
  {#if app.error}<div class="error" role="alert"><Icon name="error" /> {app.error}</div>{/if}
  {#if app.demo}
    <div class="demo-bar"><Icon name="demo" /> {tr("Демонстрационные данные: компания вымышленная, запросы в сеть отключены.")}</div>
  {/if}

  <div class="body">
    <div class="graph" bind:this={graphEl} class:hidden={app.mode !== "graph"}></div>

    {#if app.mode === "graph" && app.liveCounts.nodes === 0 && !app.running}
      <div class="graph-empty">
        <Icon name="graph" size={40} />
        <p>{tr("Введите домен или IP-адрес вверху и нажмите")} <b>{tr("«Сканировать»")}</b>.</p>
        <p class="muted sm">{tr("На холсте: клик по карточке — связи и подробности; карточки и рамки можно перетаскивать; колесо — масштаб.")}</p>
        <button class="primary" onclick={openDemo}><Icon name="demo" /> {tr("Посмотреть пример")}</button>
      </div>
    {/if}
    {#if app.mode === "graph"}
      <div class="graph-search">
        <input type="search" data-search placeholder={tr("Поиск на холсте…")} aria-label={tr("Поиск на холсте…")} bind:value={graphSearch} oninput={runGraphSearch} onkeydown={searchKey} />
        {#if graphSearch.trim()}
          <span class="graph-hits" class:none={!hits} role="status">{hits ? `${hitAt} / ${hits}` : tr("Ничего не найдено")}</span>
        {/if}
      </div>
    {/if}
    {#if app.mode === "overview"}<Overview />{/if}
    {#if app.mode === "findings"}<FindingsView />{/if}
    {#if app.mode === "table"}<TableView />{/if}
    {#if app.mode === "gallery"}<Gallery />{/if}

    {#if app.diff}
      <div class="diff-banner" class:with-drawer={!!app.drawer}>
        <span><Icon name="compare" /> <strong>{app.diff.target}</strong> {tr("— отличия от предыдущего сканирования:")}</span>
        <span class="plus">+{app.diff.added} {tr("новых")}</span>
        <span class="minus">−{app.diff.removed} {tr("исчезло")}</span>
        <button class="ghost sm" onclick={exitDiff}>{tr("Выйти из сравнения")}</button>
      </div>
    {/if}

    {#if app.mode === "graph"}
    <div class="zoom-controls" class:shifted={!!app.drawer}>
      <button title={tr("Увеличить")} aria-label={tr("Увеличить")} onclick={() => app.view?.zoomBy(1.25)}><Icon name="plus" /></button>
      <button title={tr("Уменьшить")} aria-label={tr("Уменьшить")} onclick={() => app.view?.zoomBy(0.8)}><Icon name="minus" /></button>
      <button title={tr("Показать всё")} aria-label={tr("Показать всё")} onclick={() => app.view?.fit()}><Icon name="fit" /></button>
      <button title={tr("Разложить заново (сбросить перемещения)")} aria-label={tr("Разложить заново")} onclick={() => app.view?.relayout()}><Icon name="refresh" /></button>
    </div>
    {/if}

    <Legend />
    <DetailPanel />
    {#if app.drawer === "history"}<HistoryDrawer />{/if}
    {#if app.drawer === "monitor"}<MonitorDrawer />{/if}
    {#if app.drawer === "projects"}<ProjectsDrawer />{/if}
    {#if app.drawer === "risk"}<RiskDrawer />{/if}
    {#if app.drawer === "sources"}<SourcesDrawer />{/if}
  </div>

  <Footer />
  </div>
  <SettingsModal bind:open={app.settings} />
  {#if app.palette}<CommandPalette />{/if}
</div>
