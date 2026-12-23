<script lang="ts">
  import { tr } from "../lib/lang";
  import { app, errMsg } from "../lib/state.svelte";
  import { StatusSave, OpenURL, type Finding } from "../lib/api";
  import { cweURL } from "../lib/findings";
  import { STATUS_NAME, severityName } from "../lib/i18n";
  import { showNode, showPath } from "../lib/actions";
  import Icon from "./Icon.svelte";
  import PathTrail from "./PathTrail.svelte";

  let { f, open, ontoggle, onchanged }: { f: Finding; open: boolean; ontoggle: () => void; onchanged: () => void } = $props();
  let saving = $state(false);

  const ACTIONS: { key: string; label: string }[] = [
    { key: "", label: tr("Новая") },
    { key: "confirmed", label: tr("Подтверждена") },
    { key: "fixed", label: tr("Исправлена") },
    { key: "accepted", label: tr("Риск принят") },
  ];
  const current = $derived(f.status === "new" ? "" : f.status);

  async function set(status: string) {
    saving = true;
    try {
      await StatusSave(app.graphTarget, f.id, status);
      await app.loadNotes();
      onchanged();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    } finally {
      saving = false;
    }
  }
</script>

<li class="finding" class:open>
  <button class="finding-head" aria-expanded={open} onclick={ontoggle}>
    <span class="sev {f.severity}">{severityName(f.severity)}</span>
    <span class="finding-title">{f.label}</span>
    {#if f.kev}<span class="pill bad" title={tr("Активно эксплуатируется (CISA KEV)")}>KEV</span>{/if}
    {#if f.status !== "new"}<span class="pill st-{f.status}">{STATUS_NAME[f.status] ?? f.status}</span>{/if}
    <span class="chev" class:turned={open}><Icon name="down" /></span>
  </button>
  {#if open}
    <div class="finding-body">
      {#if f.description}<p class="finding-desc">{f.description}</p>{/if}
      <div class="chips">
        {#if f.cvss}<span class="pill">CVSS {f.cvss.toFixed(1)}</span>{/if}
        {#if f.epss}<span class="pill" title={tr("Вероятность эксплуатации в ближайшие 30 дней")}>EPSS {(f.epss * 100).toFixed(1)}%</span>{/if}
        {#if f.guide.cwe}<button class="pill link-pill" onclick={() => OpenURL(cweURL(f.guide.cwe))}>{f.guide.cwe} <Icon name="open" size={12} /></button>{/if}
        {#if f.guide.owasp}<span class="pill">OWASP {f.guide.owasp}</span>{/if}
        {#if f.url}<button class="pill link-pill" onclick={() => OpenURL(f.url!)}>{f.kind === "cve" ? "NVD" : "URL"} <Icon name="open" size={12} /></button>{/if}
      </div>
      {#if f.path && f.path.length > 1}
        <h3>{tr("Путь до уязвимости")}</h3>
        <PathTrail steps={f.path} />
      {/if}
      {#if f.evidence}
        <h3>{tr("Доказательство")}</h3>
        <pre class="evidence">{f.evidence}</pre>
      {/if}
      {#if f.guide.fix}
        <h3>{tr("Как исправить")}</h3>
        <p class="finding-desc">{f.guide.fix}</p>
      {/if}
      {#if f.note}
        <h3>{tr("Заметка")}</h3>
        <p class="finding-desc">{f.note}</p>
      {/if}
      <div class="finding-foot">
        <div class="seg" role="radiogroup" aria-label={tr("Статус находки")}>
          {#each ACTIONS as a}
            <button role="radio" aria-checked={current === a.key} class:on={current === a.key} disabled={saving} onclick={() => set(a.key)}>{a.label}</button>
          {/each}
        </div>
        <button class="ghost sm" onclick={() => showPath(f.id, (f.path ?? []).map((s) => s.id))}><Icon name="path" /> {tr("Путь на холсте")}</button>
        <button class="ghost sm" onclick={() => showNode(f.id)}><Icon name="graph" /> {tr("Узел и заметки")}</button>
      </div>
    </div>
  {/if}
</li>
