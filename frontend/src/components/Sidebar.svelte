<script lang="ts">
  import { tr, lang, storeLang, LANG_NAME } from "../lib/lang";
  import { app, type Drawer, type Mode } from "../lib/state.svelte";
  import { LanguageSave } from "../lib/api";
  import { currentTheme, toggleTheme, type Theme } from "../lib/theme";
  import Icon, { type IconName } from "./Icon.svelte";

  let theme = $state<Theme>(currentTheme());
  function flipTheme() {
    theme = toggleTheme();
  }

  const VIEWS: { mode: Mode; icon: IconName; label: string }[] = [
    { mode: "overview", icon: "overview", label: tr("Обзор") },
    { mode: "findings", icon: "findings", label: tr("Находки") },
    { mode: "graph", icon: "graph", label: tr("Холст") },
    { mode: "table", icon: "table", label: tr("Таблица") },
    { mode: "gallery", icon: "gallery", label: tr("Скриншоты") },
  ];
  const PANELS: { drawer: Exclude<Drawer, null>; icon: IconName; label: string }[] = [
    { drawer: "risk", icon: "risk", label: tr("Приоритеты") },
    { drawer: "history", icon: "history", label: tr("История") },
    { drawer: "projects", icon: "projects", label: tr("Проекты") },
    { drawer: "monitor", icon: "monitor", label: tr("Мониторинг") },
    { drawer: "sources", icon: "sources", label: tr("Источники") },
  ];

  const other = lang === "en" ? "ru" : "en";
  async function switchLang() {
    storeLang(other);
    await LanguageSave(other).catch(() => {}); // the page itself switches anyway
    location.reload();
  }
</script>

<nav class="sidebar" aria-label={tr("Разделы")}>
  <div class="brand"><Icon name="logo" size={20} /><span>AttackCanvas</span></div>
  <div class="side-group">
    {#each VIEWS as v, i}
      <button class="side-item" class:on={app.mode === v.mode} aria-current={app.mode === v.mode ? "page" : undefined}
        title="{v.label} ({i + 1})" onclick={() => (app.mode = v.mode)}>
        <Icon name={v.icon} size={18} /><span class="side-label">{v.label}</span>
        {#if v.mode === "findings" && app.openFindings > 0}<span class="side-badge">{app.openFindings}</span>{/if}
      </button>
    {/each}
  </div>
  <div class="side-title">{tr("Панели")}</div>
  <div class="side-group">
    {#each PANELS as p}
      <button class="side-item" class:on={app.drawer === p.drawer} aria-expanded={app.drawer === p.drawer} title={p.label}
        onclick={() => app.toggleDrawer(p.drawer)}>
        <Icon name={p.icon} size={18} /><span class="side-label">{p.label}</span>
      </button>
    {/each}
  </div>
  <div class="side-grow"></div>
  <div class="side-group">
    <button class="side-item" title={theme === "dark" ? tr("Светлая тема") : tr("Тёмная тема")} onclick={flipTheme}>
      {#if theme === "dark"}
        <svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></svg>
      {:else}
        <svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" /></svg>
      {/if}
      <span class="side-label">{theme === "dark" ? tr("Светлая тема") : tr("Тёмная тема")}</span>
    </button>
    <button class="side-item" title={tr("Настройки")} onclick={() => (app.settings = true)}>
      <Icon name="settings" size={18} /><span class="side-label">{tr("Настройки")}</span>
    </button>
    <button class="side-item" title={LANG_NAME[other]} disabled={app.running} onclick={switchLang}>
      <Icon name="lang" size={18} /><span class="side-label">{LANG_NAME[other]}</span>
    </button>
  </div>
</nav>
