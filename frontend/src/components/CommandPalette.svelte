<script lang="ts">
  import { tr } from "../lib/lang";
  import { onMount } from "svelte";
  import { app, type Mode } from "../lib/state.svelte";
  import { rankCommands, type Command } from "../lib/commands";
  import { compareScans, openDemo, openScan, showNode } from "../lib/actions";
  import { cancelScan } from "../lib/scan";
  import { HistoryList, HistoryTargets } from "../lib/api";
  import { typeName } from "../lib/i18n";
  import { kindOf } from "../lib/table";
  import Icon from "./Icon.svelte";

  let query = $state("");
  let at = $state(0);
  let input: HTMLInputElement;
  let list: HTMLUListElement;
  let stored = $state<Command[]>([]);

  const go = (m: Mode) => () => (app.mode = m);
  const base: Command[] = [
    { id: "v1", title: tr("Обзор"), hint: "1", run: go("overview") },
    { id: "v2", title: tr("Находки"), hint: "2", keywords: "findings cve", run: go("findings") },
    { id: "v3", title: tr("Холст"), hint: "3", keywords: "graph canvas", run: go("graph") },
    { id: "v4", title: tr("Таблица"), hint: "4", keywords: "table", run: go("table") },
    { id: "v5", title: tr("Скриншоты"), hint: "5", keywords: "gallery", run: go("gallery") },
    { id: "risk", title: tr("Приоритеты"), run: () => (app.drawer = "risk") },
    { id: "hist", title: tr("История сканирований"), run: () => (app.drawer = "history") },
    { id: "proj", title: tr("Проекты"), run: () => (app.drawer = "projects") },
    { id: "mon", title: tr("Мониторинг"), run: () => (app.drawer = "monitor") },
    { id: "src", title: tr("Источники"), run: () => (app.drawer = "sources") },
    { id: "set", title: tr("Настройки"), keywords: "settings api keys", run: () => (app.settings = true) },
    ...(app.running
      ? [{ id: "stop", title: tr("Остановить"), run: () => void cancelScan() }]
      : [
          { id: "demo", title: tr("Посмотреть пример"), keywords: "demo", run: () => void openDemo() },
          { id: "cmp", title: tr("Сравнить"), keywords: "diff", run: () => void compareScans(app.graphTarget) },
        ]),
  ];
  const nodes: Command[] = (app.view?.allNodes() ?? []).map((n) => ({
    id: "n:" + n.id, title: n.label || n.id, hint: typeName(kindOf(n)), keywords: n.type, run: () => showNode(n.id),
  }));
  // Nodes only once something is typed: thousands of them would bury the commands.
  const items = $derived(rankCommands(query, query.trim() ? [...base, ...stored, ...nodes] : [...base, ...stored], 30));

  onMount(() => {
    const before = document.activeElement as HTMLElement | null;
    input?.focus();
    if (!app.running)
      HistoryTargets()
        .then((ts) => {
          stored = (ts ?? []).slice(0, 50).map((t) => ({
            id: "h:" + t.target, title: t.target, hint: tr("последнее сканирование"),
            run: () => void HistoryList(t.target).then((l) => l?.[0] && openScan(t.target, l[0].id)).catch(() => {}),
          }));
        })
        .catch(() => {});
    return () => before?.focus?.();
  });

  function close() {
    app.palette = false;
  }
  function run(c: Command | undefined) {
    if (!c) return;
    close();
    c.run();
  }
  function key(e: KeyboardEvent) {
    if (e.key === "Escape") close();
    else if (e.key === "ArrowDown") at = Math.max(0, Math.min(at + 1, items.length - 1));
    else if (e.key === "ArrowUp") at = Math.max(at - 1, 0);
    else if (e.key === "Enter") run(items[at]);
    else return;
    e.preventDefault();
    e.stopPropagation();
    requestAnimationFrame(() => list?.querySelector(".at")?.scrollIntoView({ block: "nearest" }));
  }
</script>

<div class="modal-bg palette-bg" role="presentation" onclick={close}>
  <div class="palette" role="dialog" aria-modal="true" aria-label={tr("Команды и поиск (Ctrl+K)")} tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={key}>
    <div class="palette-in"><Icon name="search" size={18} />
      <input type="text" bind:this={input} bind:value={query} oninput={() => (at = 0)} placeholder={tr("Команда, хост, CVE или прошлое сканирование…")}
        role="combobox" aria-expanded="true" aria-controls="palette-list" aria-activedescendant={items[at] ? "p-" + at : undefined} />
    </div>
    <ul id="palette-list" role="listbox" bind:this={list}>
      {#each items as c, i (c.id)}
        <li id={"p-" + i} role="option" aria-selected={i === at} class:at={i === at} onmousemove={() => (at = i)}>
          <button tabindex="-1" onclick={() => run(c)}><span>{c.title}</span>{#if c.hint}<small>{c.hint}</small>{/if}</button>
        </li>
      {/each}
    </ul>
    {#if items.length === 0}<p class="muted center">{tr("Ничего не найдено.")}</p>{/if}
  </div>
</div>
