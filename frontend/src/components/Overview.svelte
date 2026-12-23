<script lang="ts">
  import { tr } from "../lib/lang";
  import { onDestroy, untrack } from "svelte";
  import { app } from "../lib/state.svelte";
  import { OverviewGet, type OverviewData } from "../lib/api";
  import { compareScans, openDemo, showNode } from "../lib/actions";
  import { severityColor } from "../lib/graph";
  import { severityName, stageName, typeName } from "../lib/i18n";
  import { percent, stageSteps } from "../lib/progress";
  import AISummary from "./AISummary.svelte";
  import Icon from "./Icon.svelte";

  let o = $state<OverviewData | null>(null);
  let failed = $state(false);
  let seq = 0;
  async function load() {
    const n = ++seq;
    try {
      const r = await OverviewGet();
      if (n !== seq) return;
      o = r;
      failed = false;
      app.openFindings = r.open;
    } catch {
      failed = n === seq;
    }
  }
  let timer: number | undefined;
  $effect(() => {
    app.version;
    app.running;
    app.notes;
    // Throttled, not debounced: during a scan changes never pause, so a timer
    // restarted on each of them would never fire.
    timer ??= window.setTimeout(() => {
      timer = undefined;
      load();
    }, untrack(() => (o && app.running && o.target === app.graphTarget ? 1500 : 0)));
  });
  onDestroy(() => clearTimeout(timer));

  const SEVS = ["critical", "high", "medium", "low", "info"];
  const KINDS = ["subdomain", "ip", "port", "service", "url", "param", "external"];
  const empty = $derived(app.liveCounts.nodes === 0 && !app.running);
  const when = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

  function openFinding(id: string) {
    app.openFinding = id;
    app.mode = "findings";
  }
</script>

<section class="pane" aria-label={tr("Обзор")}>
  <div class="pane-scroll">
    {#if empty}
      <div class="hero">
        <Icon name="logo" size={44} />
        <h1>{tr("Карта внешней поверхности атаки")}</h1>
        <p>{tr("Введите домен или IP-адрес вверху и нажмите «Сканировать». Поддомены, порты, сервисы, уязвимости и связи между ними появятся здесь.")}</p>
        <div class="hero-actions">
          <button class="primary" onclick={openDemo}><Icon name="demo" /> {tr("Посмотреть пример")}</button>
          <button class="ghost" onclick={() => document.getElementById("target")?.focus()}><Icon name="aim" /> {tr("Указать цель")}</button>
        </div>
        <div class="hero-modes">
          <div class="card"><h3><Icon name="eye" /> {tr("Пассивно")}</h3><p>{tr("Только открытые базы и DNS: без HTTP-запросов к цели и сканирования портов.")}</p></div>
          <div class="card"><h3><Icon name="aim" /> {tr("Активно")}</h3><p>{tr("Порты, HTTP-запросы и проверки. Только для своих систем или с разрешения владельца.")}</p></div>
        </div>
      </div>
    {:else if o}
      <div class="ov-head">
        <div>
          <h1>{app.graphTarget || o.target}</h1>
          <p class="muted">
            {#if app.running}{tr("Идёт сканирование…")}{:else if o.scannedAt}{tr("Просканировано")} {when(o.scannedAt)}{/if}
            {#if o.partial && !app.running}<span class="pill st-reopened">{tr("неполное")}</span>{/if}
          </p>
        </div>
        {#if o.change}
          <button class="ghost" onclick={() => compareScans(app.graphTarget)} title={tr("Сравнить два последних сканирования на холсте")}>
            <Icon name="compare" /> {tr("С прошлого раза:")} <b class="plus">+{o.change.added}</b> <b class="minus">−{o.change.removed}</b>
          </button>
        {/if}
      </div>

      {#if app.running}
        <div class="card stages">
          <div class="stage-line">
            {#each stageSteps(app.progress) as s}
              <span class="stage {s.state}">{#if s.state === "done"}<Icon name="check" size={14} />{/if}{stageName(s.stage)}</span>
            {/each}
          </div>
          <div class="bar"><div style="width:{percent(app.progress)}%"></div></div>
          <p class="muted">{percent(app.progress)}% {#if app.progress?.running}· {app.progress.running}{/if}</p>
        </div>
      {/if}

      <div class="ov-grid">
        <div class="card riskcard" style="--lv:{severityColor(o.level) || 'var(--ok)'}">
          <h2>{tr("Риск")}</h2>
          <div class="score-num">{o.score}<small>/100</small></div>
          <div class="bar"><div style="width:{o.score}%;background:var(--lv)"></div></div>
          <p class="muted">{o.level === "none" ? app.running ? tr("Пока проблем не видно — сканирование продолжается") : tr("Открытых проблем не найдено") : tr("Уровень самого рискованного хоста: {0}", severityName(o.level))}</p>
        </div>

        <div class="card">
          <h2>{tr("Открытые находки")} · {o.open}</h2>
          {#if o.open}
            <ul class="sevbars">
              {#each SEVS as s}
                {@const n = o.severities[s] ?? 0}
                {#if n}
                  <li><span>{severityName(s)}</span><div class="bar"><div style="width:{(n / o.open) * 100}%;background:{severityColor(s)}"></div></div><b>{n}</b></li>
                {/if}
              {/each}
            </ul>
          {:else}<p class="muted">{tr("Находок нет.")}</p>{/if}
          <p class="muted">
            {#if o.kev}<span class="pill bad">KEV {o.kev}</span> {tr("— эксплуатируется прямо сейчас")}{/if}
            {#if o.closed}<br />{tr("Закрыто: {0}", o.closed)}{/if}
          </p>
        </div>

        <div class="card">
          <h2>{tr("Поверхность")}</h2>
          <ul class="kinds">
            {#each KINDS as k}
              {#if o.kinds[k]}<li><b>{o.kinds[k]}</b><span>{typeName(k)}</span></li>{/if}
            {/each}
          </ul>
        </div>
      </div>

      {#if o.open && !app.running}<AISummary />{/if}

      <div class="ov-grid two">
        <div class="card">
          <h2>{tr("Исправить в первую очередь")}</h2>
          {#if o.top.length}
            <ol class="toplist">
              {#each o.top as f (f.id)}
                <li><button class="toprow" onclick={() => openFinding(f.id)}>
                  <span class="sev {f.severity}">{severityName(f.severity)}</span>
                  <span class="toprow-main"><b>{f.label}</b>{#if f.path && f.path.length > 2}<small>{f.path[f.path.length - 2].label}</small>{/if}</span>
                  {#if f.kev}<span class="pill bad">KEV</span>{/if}
                  <Icon name="right" />
                </button></li>
              {/each}
            </ol>
          {:else}<p class="muted">{tr("Находок и CVE пока нет — ранжировать нечего.")}</p>{/if}
        </div>
        <div class="card">
          <h2>{tr("Самые рискованные хосты")}</h2>
          {#if o.hosts.length}
            <ul class="toplist">
              {#each o.hosts as h (h.id)}
                <li><button class="toprow" onclick={() => showNode(h.id)}>
                  <span class="toprow-main"><b>{h.host}</b></span>
                  <span class="bar slim"><span style="width:{h.score}%;background:{severityColor(h.level)}"></span></span>
                  <b class="num">{h.score}</b>
                </button></li>
              {/each}
            </ul>
          {:else}<p class="muted">{tr("Находок нет.")}</p>{/if}
        </div>
      </div>
    {:else if failed}
      <p class="muted center">{tr("Сервер не отвечает — проверьте, запущен ли AttackCanvas.")}</p>
    {/if}
  </div>
</section>
