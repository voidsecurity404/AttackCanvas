<script lang="ts">
  import { tr } from "../lib/lang";
  import { onMount } from "svelte";
  import { app, errMsg } from "../lib/state.svelte";
  import { compareScans } from "../lib/actions";
  import { startScan, cancelScan } from "../lib/scan";
  import { Export, HistoryTargets, ProxyReplay, type ExportFormat, type Profile } from "../lib/api";
  import { lastTarget } from "../lib/recent";
  import { percent } from "../lib/progress";
  import ConsentDialog from "./ConsentDialog.svelte";
  import Icon from "./Icon.svelte";

  let targetEl: HTMLInputElement;
  let showExport = $state(false);
  let asking = $state(false);
  // Previously scanned targets, offered as type-ahead on the input so the user
  // picks one instead of retyping — then presses Scan for a fresh scan.
  let recent = $state<string[]>([]);
  onMount(() => {
    // Prefill the last target when nothing else is on screen, so reopening the
    // tool is one keypress. A running or stored scan (graphTarget) wins.
    if (!app.target.trim() && !app.running && !app.demo && !app.graphTarget) {
      const last = lastTarget();
      if (last) app.target = last;
    }
    targetEl?.focus();
    targetEl?.select(); // a prefilled value is then trivial to type over
    HistoryTargets()
      .then((ts) => (recent = (ts ?? []).map((t) => t.target)))
      .catch(() => {});
  });

  const PROFILES: { key: Profile; label: string; hint: string }[] = [
    { key: "quick", label: tr("Быстрый"), hint: tr("Первый взгляд за несколько минут: 100 портов, без перебора по словарям") },
    { key: "standard", label: tr("Стандартный"), hint: tr("Ровно то, что выбрано в настройках") },
    { key: "full", label: tr("Полный"), hint: tr("Все проверки, 5000 портов, большие словари — долго") },
  ];

  function start() {
    if (app.running) return;
    if (!app.target.trim()) {
      app.error = tr("Введите IP-адрес или домен.");
      targetEl?.focus();
      return;
    }
    app.error = "";
    if (app.active) asking = true;
    else startScan(false);
  }

  const EXPORTS: [ExportFormat, string][] = [
    ["pdf", tr("PDF (отчёт для заказчика)")],
    ["html", "HTML"],
    ["md", "Markdown"],
    ["csv", "CSV"],
    ["sarif", "SARIF"],
    ["json", "JSON"],
    ["obsidian", tr("Хранилище Obsidian (.zip)")],
    ["urls", tr("Список URL (.txt) — Burp, ffuf, nuclei")],
  ];
  async function doExport(format: ExportFormat) {
    showExport = false;
    try {
      app.flash("✅ " + (await Export(format, app.graphTarget || app.target.trim())));
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }
  async function sendToProxy() {
    showExport = false;
    app.flash(tr("Отправка URL через прокси…"));
    try {
      const r = await ProxyReplay();
      app.flash(tr("✅ В прокси отправлено URL: {0}{1} — смотрите Site map в Burp/ZAP", r.sent, r.failed ? tr(", ошибок: {0}", r.failed) : ""));
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }
  const empty = $derived(app.liveCounts.nodes === 0);
</script>

<svelte:window onclick={() => (showExport = false)} onkeydown={(e) => e.key === "Escape" && (showExport = false)} />

<header>
  <div class="controls">
    <input
      type="text"
      id="target"
      list="recent-targets"
      bind:this={targetEl}
      bind:value={app.target}
      aria-label={tr("Цель")}
      autocomplete="off"
      spellcheck="false"
      placeholder={tr("Введите IP или домен — например, 1.1.1.1 или example.com")}
      onkeydown={(e) => e.key === "Enter" && start()}
      disabled={app.running}
    />
    {#if recent.length}
      <datalist id="recent-targets">
        {#each recent as t}<option value={t}></option>{/each}
      </datalist>
    {/if}
    <div class="seg" role="radiogroup" aria-label={tr("Режим сканирования")}>
      <button role="radio" aria-checked={!app.active} class:on={!app.active} disabled={app.running} onclick={() => (app.active = false)}
        title={tr("Только открытые базы и DNS: без HTTP-запросов к цели и сканирования портов")}><Icon name="eye" /> {tr("Пассивно")}</button>
      <button role="radio" aria-checked={app.active} class:on={app.active} class:hot={app.active} disabled={app.running} onclick={() => (app.active = true)}
        title={tr("Порты, HTTP-запросы и проверки. Нужно разрешение владельца")}><Icon name="aim" /> {tr("Активно")}</button>
    </div>
    <select bind:value={app.profile} disabled={app.running} aria-label={tr("Профиль сканирования")} title={PROFILES.find((p) => p.key === app.profile)?.hint}>
      {#each PROFILES as p}<option value={p.key} title={p.hint}>{p.label}</option>{/each}
    </select>
    {#if app.running}
      <button class="danger" onclick={cancelScan} disabled={app.cancelling}><Icon name="stop" /> {app.cancelling ? tr("Остановка…") : tr("Остановить")}</button>
    {:else}
      <button class="primary" onclick={start}><Icon name="play" /> {tr("Сканировать")}</button>
    {/if}
  </div>
  <div class="top-actions">
    <button class="ghost" onclick={() => compareScans(app.graphTarget)} disabled={app.running || app.demo || !app.graphTarget}
      title={tr("Сравнить два последних сканирования на холсте")}><Icon name="compare" /> <span class="wide-only">{tr("Сравнить")}</span></button>
    <div class="dropdown">
      <button class="ghost" disabled={app.running || empty} title={tr("Экспорт отчёта")} aria-haspopup="menu" aria-expanded={showExport}
        onclick={(e) => { e.stopPropagation(); showExport = !showExport; }}><Icon name="download" /> <span class="wide-only">{tr("Экспорт")}</span> <Icon name="down" size={14} /></button>
      {#if showExport}
        <div class="menu" role="menu" tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={() => {}}>
          {#each EXPORTS as [f, label]}<button role="menuitem" onclick={() => doExport(f)}>{label}</button>{/each}
          {#if !app.demo}
            <button role="menuitem" onclick={sendToProxy} title={tr("Повторить запросы ко всем URL, к которым обращалось сканирование, через прокси из настроек")}>{tr("Отправить в Burp / ZAP")}</button>
          {/if}
        </div>
      {/if}
    </div>
    <button class="ghost" onclick={() => (app.palette = true)} title={tr("Команды и поиск (Ctrl+K)")} aria-label={tr("Команды и поиск (Ctrl+K)")}><Icon name="search" /> <kbd class="wide-only">Ctrl K</kbd></button>
  </div>
  {#if app.running}
    <div class="scanbar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow={percent(app.progress)} aria-label={tr("Ход сканирования")}>
      <div style="width:{Math.max(3, percent(app.progress))}%"></div>
    </div>
  {/if}
</header>

{#if asking}
  <ConsentDialog target={app.target.trim()} profile={app.profile} oncancel={() => (asking = false)}
    onconfirm={() => { asking = false; startScan(true); }} />
{/if}
