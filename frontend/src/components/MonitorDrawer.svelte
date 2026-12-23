<script lang="ts">
  import Icon from "./Icon.svelte";
  import { tr } from "../lib/lang";
  import { app, errMsg } from "../lib/state.svelte";
  import { MonitorList, MonitorAdd, MonitorRemove, NotifyTest, type Watch, type AlertFilter } from "../lib/api";
  import { when } from "../lib/actions";

  // Alert filter presets — mirror PresetFilter in monitor_filter.go.
  const PRESETS: Record<string, { label: string; filter: AlertFilter }> = {
    important: {
      label: tr("Важные изменения (рекомендуется)"),
      filter: { preset: "important", types: ["domain", "subdomain", "ip", "port", "service", "certificate", "cve", "finding", "bucket"] },
    },
    critical: { label: tr("Только опасное (high/critical, новые порты)"), filter: { preset: "critical", types: ["port", "cve", "finding", "bucket"], minSeverity: "high", ignoreRemoved: true } },
    all: { label: tr("Все изменения"), filter: { preset: "all" } },
    custom: { label: tr("Выбрать вручную…"), filter: { preset: "custom" } },
  };
  // Node types the user can pick, grouped under readable names.
  const TYPES: { label: string; types: string[] }[] = [
    { label: tr("Поддомены"), types: ["domain", "subdomain"] },
    { label: tr("IP-адреса"), types: ["ip"] },
    { label: tr("Открытые порты"), types: ["port"] },
    { label: tr("Сервисы"), types: ["service"] },
    { label: tr("Находки"), types: ["finding"] },
    { label: "CVE", types: ["cve"] },
    { label: tr("Сертификаты"), types: ["certificate"] },
    { label: tr("URL / эндпоинты"), types: ["url"] },
    { label: tr("Параметры"), types: ["param"] },
    { label: tr("Технологии"), types: ["technology"] },
    { label: tr("Email-адреса"), types: ["email"] },
    { label: "ASN / WHOIS", types: ["asn", "whois_org"] },
  ];
  const SEVERITIES = [
    ["", tr("любая")],
    ["low", tr("low и выше")],
    ["medium", tr("medium и выше")],
    ["high", tr("high и выше")],
    ["critical", tr("только critical")],
  ];

  let watches = $state<Watch[]>([]);
  let target = $state("");
  let interval = $state(360);
  let consent = $state(false);
  let preset = $state("important");
  // custom filter state
  let picked = $state<string[]>([tr("Поддомены"), tr("IP-адреса"), tr("Открытые порты"), tr("Находки"), "CVE"]);
  let minSeverity = $state("");
  let ignoreRemoved = $state(false);

  function currentFilter(): AlertFilter {
    if (preset !== "custom") return PRESETS[preset].filter;
    const types = TYPES.filter((g) => picked.includes(g.label)).flatMap((g) => g.types);
    return { preset: "custom", types, minSeverity, ignoreRemoved };
  }

  /** One-line description of a watch's filter. */
  function describe(f?: AlertFilter): string {
    if (!f || (!f.types?.length && !f.minSeverity && !f.ignoreRemoved)) return tr("все изменения");
    if (f.preset && f.preset !== "custom" && PRESETS[f.preset]) return PRESETS[f.preset].label.replace(tr(" (рекомендуется)"), "").toLowerCase();
    const names = TYPES.filter((g) => g.types.some((t) => f.types?.includes(t))).map((g) => g.label.toLowerCase());
    let s = names.length ? names.join(", ") : tr("все типы");
    if (f.minSeverity) s += ` · ${f.minSeverity}+`;
    if (f.ignoreRemoved) s += tr(" · только новые");
    return s;
  }

  async function load() {
    try {
      watches = await MonitorList();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }
  async function add() {
    const t = (target || app.graphTarget || app.target).trim();
    if (!t) {
      app.flash(tr("Введите цель"));
      return;
    }
    const f = currentFilter();
    if (preset === "custom" && !f.types?.length) {
      app.flash(tr("Отметьте хотя бы один тип"));
      return;
    }
    try {
      await MonitorAdd(t, interval, consent, f);
      target = "";
      load();
      app.flash(tr("✅ Наблюдение сохранено: ") + t);
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }
  /** Load a watch into the form so its interval/filter can be changed. */
  function edit(w: Watch) {
    target = w.target;
    interval = w.intervalMin;
    consent = w.consent;
    const f = w.filter ?? {};
    if (f.preset && f.preset !== "custom" && PRESETS[f.preset]) preset = f.preset;
    else if (!f.types?.length && !f.minSeverity && !f.ignoreRemoved) preset = "all";
    else {
      preset = "custom";
      picked = TYPES.filter((g) => g.types.some((t) => f.types?.includes(t))).map((g) => g.label);
      minSeverity = f.minSeverity ?? "";
      ignoreRemoved = !!f.ignoreRemoved;
    }
  }
  async function remove(t: string) {
    try {
      await MonitorRemove(t);
      load();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }
  async function testNotify() {
    try {
      await NotifyTest();
      app.flash(tr("✅ Тестовое сообщение отправлено"));
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }

  $effect(() => {
    app.running; // refresh after scans
    load();
  });
</script>

<aside class="drawer">
  <div class="drawer-head">
    <h2>{tr("Мониторинг")}</h2>
    <button class="ghost sm" onclick={() => (app.drawer = null)} aria-label={tr("Закрыть")}><Icon name="close" /></button>
  </div>
  <p class="muted sm">{tr("Цель автоматически пересканируется с заданным интервалом; если появятся изменения, подходящие под фильтр, придёт уведомление в Telegram или на вебхук.")}</p>

  <div class="mon-add">
    <input type="text" placeholder={tr("Цель (пусто = текущая)")} bind:value={target} />
    <label class="mon-int">{tr("Каждые")}
      <select bind:value={interval}>
        <option value={5}>{tr("5 минут")}</option>
        <option value={60}>{tr("1 час")}</option>
        <option value={360}>{tr("6 часов")}</option>
        <option value={720}>{tr("12 часов")}</option>
        <option value={1440}>{tr("1 день")}</option>
      </select>
    </label>
    <label class="mon-int">{tr("Уведомлять")}
      <select bind:value={preset} class="mon-preset">
        {#each Object.entries(PRESETS) as [k, p]}<option value={k}>{p.label}</option>{/each}
      </select>
    </label>
    {#if preset === "custom"}
      <div class="mon-filter">
        <div class="mon-types">
          {#each TYPES as g}
            <label class="row sm"><input type="checkbox" bind:group={picked} value={g.label} /> {g.label}</label>
          {/each}
        </div>
        <label class="mon-int">{tr("Серьёзность находок/CVE")}
          <select bind:value={minSeverity}>
            {#each SEVERITIES as [v, l]}<option value={v}>{l}</option>{/each}
          </select>
        </label>
        <label class="row sm"><input type="checkbox" bind:checked={ignoreRemoved} /> {tr("Только новые (не сообщать об исчезнувших)")}</label>
      </div>
    {/if}
    <label class="row sm"><input type="checkbox" bind:checked={consent} /> {tr("Активное сканирование (есть разрешение)")}</label>
    <div class="mon-actions">
      <button class="primary sm" onclick={add}>{tr("Сохранить")}</button>
      <button class="ghost sm" onclick={testNotify}>{tr("Тестовое сообщение")}</button>
    </div>
  </div>

  {#if watches.length === 0}
    <p class="muted center sm">{tr("Пока нет целей под наблюдением.")}</p>
  {/if}
  <ul class="mon-list">
    {#each watches as w (w.target)}
      <li>
        <div class="mon-line">
          <span class="name">{w.target}</span>
          <span>
            <button class="ghost sm" onclick={() => edit(w)} title={tr("Изменить")} aria-label={tr("Изменить")}><Icon name="edit" /></button>
            <button class="ghost sm danger-text" onclick={() => remove(w.target)} title={tr("Удалить")} aria-label={tr("Удалить")}><Icon name="trash" /></button>
          </span>
        </div>
        <div class="meta">{tr("Каждые")} {w.intervalMin} {tr("мин · следующее")} {when(w.nextRun)}{w.consent ? tr(" · активное") : ""}</div>
        <div class="meta mon-filter-sum">{describe(w.filter)}</div>
        {#if w.lastChange}<div class="mon-change">{w.lastChange}</div>{/if}
      </li>
    {/each}
  </ul>
</aside>
