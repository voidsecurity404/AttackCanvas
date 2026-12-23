<script lang="ts">
  import Icon from "./Icon.svelte";
  import { untrack } from "svelte";
  import { tr } from "../lib/lang";
  import { app, errMsg } from "../lib/state.svelte";
  import { HistoryTargets, HistoryList, HistoryDelete, type HistoryTarget, type HistoryEntry } from "../lib/api";
  import { compareScans, openScan, when } from "../lib/actions";

  let targets = $state<HistoryTarget[]>([]);
  let expanded = $state<string | null>(null);
  let scans = $state<HistoryEntry[]>([]);
  let loading = $state(false);

  async function load() {
    loading = true;
    try {
      targets = await HistoryTargets();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    } finally {
      loading = false;
    }
  }
  async function expand(t: string) {
    if (expanded === t) {
      expanded = null;
      return;
    }
    expanded = t;
    scans = [];
    loadScans();
  }
  async function loadScans() {
    const t = expanded;
    if (!t) return;
    try {
      const r = await HistoryList(t);
      if (t === expanded) scans = r; // another target was opened meanwhile
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }
  /** The complete scan before number i: a stopped one makes a false "new". */
  const before = (i: number) => scans.slice(i + 1).find((s) => !s.partial);
  async function del(t: string, id: string) {
    if (!confirm(tr("Удалить это сканирование из истории?"))) return;
    try {
      await HistoryDelete(t, id);
      scans = scans.filter((s) => s.id !== id);
      load();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }

  // Reload whenever the drawer opens or a scan finishes.
  $effect(() => {
    app.running;
    load();
    untrack(loadScans);
  });
</script>

<aside class="drawer">
  <div class="drawer-head">
    <h2>{tr("История сканирований")}</h2>
    <button class="ghost sm" onclick={() => (app.drawer = null)} aria-label={tr("Закрыть")}><Icon name="close" /></button>
  </div>
  {#if loading && targets.length === 0}
    <p class="muted">{tr("Загрузка…")}</p>
  {:else if targets.length === 0}
    <p class="muted">{tr("Сохранённых сканирований пока нет. Каждое завершённое сканирование сохраняется сюда автоматически.")}</p>
  {/if}
  <ul class="hist">
    {#each targets as t (t.target)}
      <li>
        <button class="hist-target" class:open={expanded === t.target} onclick={() => expand(t.target)}>
          <span class="name">{t.target}</span>
          <span class="meta">{tr("сканирований:")} {t.scans} · {when(t.last)}</span>
        </button>
        {#if expanded === t.target}
          <ul class="hist-scans">
            {#each scans as s, i (s.id)}
              <li>
                <div class="scan-line">
                  <span class="when">{when(s.when)}</span>
                  <span class="meta">{tr("узлов:")} {s.nodes} {tr("· находок:")} {s.findings}{#if s.partial} · <span class="warn-text" title={tr("Сканирование было остановлено или прервано по времени — для сравнения и мониторинга не используется")}>{tr("неполное")}</span>{/if}</span>
                </div>
                <div class="scan-actions">
                  <button class="ghost sm" onclick={() => openScan(t.target, s.id)} disabled={app.running}>{tr("Открыть")}</button>
                  {#if before(i) && !s.partial}
                    <button class="ghost sm" onclick={() => compareScans(t.target, before(i)!.id, s.id)} disabled={app.running} title={tr("Сравнить с предыдущим сканированием")}>{tr("Сравнить")}</button>
                  {/if}
                  <button class="ghost sm danger-text" onclick={() => del(t.target, s.id)} title={tr("Удалить")} aria-label={tr("Удалить")}><Icon name="trash" /></button>
                </div>
              </li>
            {/each}
          </ul>
        {/if}
      </li>
    {/each}
  </ul>
</aside>
