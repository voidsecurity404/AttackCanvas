<script lang="ts">
  import Icon from "./Icon.svelte";
  import { tr } from "../lib/lang";
  import { app, errMsg } from "../lib/state.svelte";
  import { showNode } from "../lib/actions";
  import { RiskRank, type HostRisk } from "../lib/api";
  import { severityColor } from "../lib/graph";
  import { severityName } from "../lib/i18n";

  let ranked = $state<HostRisk[]>([]);
  let open = $state<string | null>(null);

  async function load() {
    try {
      ranked = await RiskRank();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }

  const pick = showNode;

  $effect(() => {
    // Re-rank when a scan finishes or the pentester tags something (false positives drop out).
    app.running;
    app.notes;
    load();
  });
</script>

<aside class="drawer">
  <div class="drawer-head">
    <h2>{tr("Приоритеты")}</h2>
    <button class="ghost sm" onclick={() => (app.drawer = null)} aria-label={tr("Закрыть")}><Icon name="close" /></button>
  </div>
  <p class="muted sm">
    {tr("Хосты по убыванию риска (0–100): серьёзность находок и CVE, CISA KEV и EPSS. Узлы с тегом «Ложное» не учитываются. Начинайте сверху.")}
  </p>

  {#if ranked.length === 0}
    <p class="muted center sm">{tr("Находок и CVE пока нет — ранжировать нечего.")}</p>
  {/if}
  <ul class="mon-list">
    {#each ranked as h, i (h.id)}
      <li>
        <div class="mon-line">
          <button class="ghost sm risk-host" onclick={() => pick(h.id)} title={tr("Показать на холсте")}>
            <span class="risk-rank">#{i + 1}</span> {h.host}
          </button>
          <span class="risk-score" style="background:{severityColor(h.level)}" title={severityName(h.level)}>{h.score}</span>
        </div>
        <div class="risk-bar"><div style="width:{h.score}%;background:{severityColor(h.level)}"></div></div>
        <div class="meta risk-counts">
          {#if h.critical}<span><i class="risk-dot" style="background:{severityColor('critical')}"></i>{h.critical} {tr("крит.")}</span>{/if}
          {#if h.high}<span><i class="risk-dot" style="background:{severityColor('high')}"></i>{h.high} {tr("выс.")}</span>{/if}
          {#if h.medium}<span><i class="risk-dot" style="background:{severityColor('medium')}"></i>{h.medium} {tr("сред.")}</span>{/if}
          {#if h.low}<span><i class="risk-dot" style="background:{severityColor('low')}"></i>{h.low} {tr("низ.")}</span>{/if}
          {#if h.kev}<span>KEV {h.kev}</span>{/if}
          <button class="ghost sm" onclick={() => (open = open === h.id ? null : h.id)} title={open === h.id ? tr("Свернуть") : tr("Показать проблемы")}><Icon name={open === h.id ? "minus" : "plus"} size={12} /></button>
        </div>
        {#if open === h.id}
          <ul class="risk-issues">
            {#each h.issues as is (is.id)}
              <li>
                <button class="ghost sm" onclick={() => pick(is.id)}>
                  <span class="risk-dot" style="background:{severityColor(is.severity)}"></span>
                  {is.label}{is.kev ? " · KEV" : ""}{is.epss ? ` · EPSS ${(is.epss * 100).toFixed(0)}%` : ""}
                </button>
              </li>
            {/each}
          </ul>
        {/if}
      </li>
    {/each}
  </ul>
</aside>

<style>
  .risk-host { text-align: left; font-weight: 600; padding: 2px 4px; }
  .risk-rank { color: var(--muted); font-weight: 400; margin-right: 4px; }
  .risk-score { min-width: 34px; text-align: center; border-radius: 6px; padding: 2px 6px; font-weight: 700; color: #0b1120; font-size: 12px; }
  .risk-bar { height: 4px; background: var(--border); border-radius: 2px; margin: 4px 0; overflow: hidden; }
  .risk-bar div { height: 100%; }
  .risk-issues { list-style: none; padding: 0 0 0 6px; margin: 4px 0 0; }
  .risk-issues button { text-align: left; font-size: 12px; padding: 2px 4px; }
  .risk-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 4px; }
</style>
