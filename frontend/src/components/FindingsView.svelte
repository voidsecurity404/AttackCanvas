<script lang="ts">
  import { tr } from "../lib/lang";
  import { untrack } from "svelte";
  import { app, errMsg } from "../lib/state.svelte";
  import { FindingsGet, type Finding } from "../lib/api";
  import { filterFindings, isOpen, type StatusFilter } from "../lib/findings";
  import { severityName } from "../lib/i18n";
  import FindingCard from "./FindingCard.svelte";

  let all = $state<Finding[]>([]);
  let loaded = $state(false);
  let query = $state("");
  let severity = $state("all");
  let status = $state<StatusFilter>("open");
  let opened = $state<string | null>(null);
  let seq = 0;

  async function load() {
    const n = ++seq;
    try {
      const r = (await FindingsGet()) ?? [];
      if (n !== seq) return; // a newer request is on its way
      all = r;
      loaded = true;
      app.openFindings = r.filter(isOpen).length;
      const want = untrack(() => app.openFinding);
      if (want) {
        opened = want;
        app.openFinding = null;
        const f = r.find((x) => x.id === want);
        if (f && !isOpen(f)) status = "all";
        requestAnimationFrame(() => document.querySelector(".finding.open")?.scrollIntoView({ block: "center" }));
      }
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }
  // Refresh when the graph changes; at most every 1.5 s while a scan streams in.
  let timer: number | undefined;
  $effect(() => {
    app.version;
    app.running;
    clearTimeout(timer);
    timer = window.setTimeout(load, untrack(() => (loaded && app.running ? 1500 : 0)));
    return () => clearTimeout(timer);
  });

  const rows = $derived(filterFindings(all, { query, severity, status }));
  const SEVS = ["critical", "high", "medium", "low", "info"];
  const count = (s: string) => filterFindings(all, { query: "", severity: s, status }).length;
</script>

<section class="pane" aria-label={tr("Находки")}>
  <div class="table-controls">
    <input class="tsearch" type="search" data-search placeholder={tr("Поиск по находкам, CVE, CWE…")} aria-label={tr("Поиск")} bind:value={query} />
    <div class="seg" role="radiogroup" aria-label={tr("Статус")}>
      {#each [["open", tr("Открытые")], ["closed", tr("Закрытые")], ["all", tr("Все")]] as [k, label]}
        <button role="radio" aria-checked={status === k} class:on={status === k} onclick={() => (status = k as StatusFilter)}>{label}</button>
      {/each}
    </div>
    <div class="sev-filter">
      {#each SEVS as s}
        {@const n = count(s)}
        {#if n}
          <button class="sev {s}" class:off={severity !== "all" && severity !== s} aria-pressed={severity === s}
            onclick={() => (severity = severity === s ? "all" : s)}>{severityName(s)} {n}</button>
        {/if}
      {/each}
    </div>
  </div>
  <div class="pane-scroll">
    <ul class="findings">
      {#each rows as f (f.id)}
        <FindingCard {f} open={opened === f.id} ontoggle={() => (opened = opened === f.id ? null : f.id)} onchanged={load} />
      {/each}
    </ul>
    {#if loaded && rows.length === 0}
      <p class="muted center">
        {#if all.length}{tr("Под фильтр ничего не подходит.")}{:else if app.running}{tr("Находок пока нет — сканирование продолжается.")}{:else}{tr("Находок нет.")}{/if}
      </p>
    {/if}
  </div>
</section>
