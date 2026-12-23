<script lang="ts">
  import { tr } from "../lib/lang";
  import { app } from "../lib/state.svelte";
  import { STATUS_CLASSES, kindColor } from "../lib/graph";
  import { typeName } from "../lib/i18n";
  import Icon from "./Icon.svelte";

  let open = $state(typeof matchMedia === "undefined" || !matchMedia("(max-width: 900px)").matches);
  const items = $derived(STATUS_CLASSES.filter((c) => app.statusCounts[c.key]));
  const kinds = $derived(Object.entries(app.kindCounts).sort((a, b) => b[1] - a[1]));

  function toggle(key: string) {
    app.statusFilter = app.statusFilter === key ? null : key;
    app.selected = null;
    app.view?.highlightStatus(app.statusFilter);
  }
  function showAll() {
    app.hiddenKinds = [];
    app.view?.setHiddenKinds([]);
  }
</script>

{#if app.mode === "graph" && kinds.length > 0}
  <div class="status-legend" class:shifted={!!app.selected}>
    <button class="legend-title" aria-expanded={open} onclick={() => (open = !open)}>
      {tr("Легенда")}{#if app.hiddenKinds.length}&nbsp;· {tr("скрыто: {0}", app.hiddenKinds.length)}{/if} <Icon name={open ? "down" : "right"} size={14} />
    </button>
    {#if open}
      <div class="legend-list">
        {#each kinds as [k, n] (k)}
          {@const off = app.hiddenKinds.includes(k)}
          <button class="legend-item" class:faded={off} aria-pressed={!off} title={off ? tr("Показать") : tr("Скрыть")} onclick={() => app.toggleKind(k)}>
            <span class="legend-dot" style="background:{kindColor(k)}"></span>
            <span class="legend-label">{typeName(k)}</span>
            <span class="legend-count">{n}</span>
          </button>
        {/each}
        {#if app.hiddenKinds.length}<button class="legend-item" onclick={showAll}>{tr("Показать все типы")}</button>{/if}
        {#if items.length > 0}
          <div class="legend-sub" title={tr("Цвета по HTTP-статусам — нажмите, чтобы выделить")}>{tr("HTTP-статус")}</div>
          {#each items as c}
            <button class="legend-item" class:active={app.statusFilter === c.key} class:faded={app.statusFilter !== null && app.statusFilter !== c.key}
              title={c.hint} onclick={(e) => { e.stopPropagation(); toggle(c.key); }}>
              <span class="legend-dot" style="background:{c.color}"></span>
              <span class="legend-label">{c.label}</span>
              <span class="legend-count">{app.statusCounts[c.key]}</span>
            </button>
          {/each}
        {/if}
      </div>
    {/if}
  </div>
{/if}
