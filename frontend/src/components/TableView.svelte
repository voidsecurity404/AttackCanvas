<script lang="ts">
  import { tr } from "../lib/lang";
  import { app, errMsg } from "../lib/state.svelte";
  import { statusOf, statusClassOf } from "../lib/graph";
  import { NotesBulk, TAGS } from "../lib/api";
  import { showNode } from "../lib/actions";
  import { typeName, severityName } from "../lib/i18n";
  import { countKinds, filterNodes, kindOf, nextSort, sortNodes, type Sort, type SortKey } from "../lib/table";
  import Icon from "./Icon.svelte";
  import type { graph } from "../lib/models";

  let search = $state("");
  let kind = $state<string>("all");
  let sort = $state<Sort>({ key: "severity", dir: -1 });
  let picked = $state<string[]>([]);
  let saving = $state(false);

  // Recompute whenever the graph version changes.
  const nodes = $derived.by<graph.Node[]>(() => {
    app.version;
    return app.view ? app.view.allNodes() : [];
  });
  const kinds = $derived(Object.entries(countKinds(nodes)).sort((a, b) => typeName(a[0]).localeCompare(typeName(b[0]))));
  // The order of TAGS is the order of importance; more important = higher.
  const tagRank = (id: string) => Math.max(0, ...(app.notes[id]?.tags ?? []).map((t) => TAGS.length - TAGS.findIndex((x) => x.key === t)));
  const rows = $derived(sortNodes(filterNodes(nodes, search, kind), sort, tagRank));
  // Rendering tens of thousands of rows on every live update froze the tab on
  // big scans; show the first MAX_ROWS and ask to narrow the search.
  const MAX_ROWS = 1500;
  const shown = $derived(rows.length > MAX_ROWS ? rows.slice(0, MAX_ROWS) : rows);

  // Only what is still in the graph AND visible may be tagged: a selection
  // hidden by a changed filter must not be modified behind the user's back.
  const chosen = $derived.by(() => {
    const p = new Set(picked);
    return shown.filter((n) => p.has(n.id)).map((n) => n.id);
  });
  const pickedSet = $derived(new Set(picked));
  const allChosen = $derived(shown.length > 0 && chosen.length === shown.length);

  const COLS: { key: SortKey; label: string }[] = [
    { key: "severity", label: tr("Серьёзность") },
    { key: "type", label: tr("Тип") },
    { key: "name", label: tr("Имя") },
    { key: "status", label: "HTTP" },
    { key: "tag", label: tr("Тег") },
  ];
  const toggle = (id: string) => (picked = picked.includes(id) ? picked.filter((x) => x !== id) : [...picked, id]);

  async function tagAll(tag: string) {
    saving = true;
    try {
      const done = await NotesBulk(app.graphTarget, chosen, tag);
      app.notes = { ...app.notes, ...done };
      app.view?.setTags(app.notes);
      app.flash(tr("✅ Отмечено узлов: {0}", Object.keys(done).length));
      picked = [];
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    } finally {
      saving = false;
    }
  }
  const extra = (n: graph.Node) => n.props?.candidate ?? n.props?.version ?? n.props?.service ?? n.props?.cdn ?? "";
</script>

<div class="tableview">
  <div class="table-controls">
    <input class="tsearch" type="search" data-search aria-label={tr("Поиск")} placeholder={tr("Поиск (имя или id)…")} bind:value={search} />
    <select bind:value={kind} aria-label={tr("Тип")}>
      <option value="all">{tr("Все типы")} ({nodes.length})</option>
      {#each kinds as [k, n] (k)}<option value={k}>{typeName(k)} ({n})</option>{/each}
    </select>
    {#if chosen.length}
      <span class="bulk"><b>{tr("Выбрано: {0}", chosen.length)}</b>
        {#each TAGS as t}<button class="tag-btn" disabled={saving} onclick={() => tagAll(t.key)}><Icon name={t.icon} size={13} /> {t.label}</button>{/each}
        <button class="ghost sm" onclick={() => (picked = [])}>{tr("Снять выбор")}</button>
      </span>
    {:else}
      <span class="muted">{tr("найдено:")} {rows.length}{#if rows.length > shown.length} {tr("· показаны первые")} {shown.length} {tr("— уточните поиск или тип")}{/if}</span>
    {/if}
  </div>
  <div class="table-scroll">
    <table class="grid">
      <thead>
        <tr>
          <th class="pick"><input type="checkbox" aria-label={tr("Выбрать все")} checked={allChosen} indeterminate={chosen.length > 0 && !allChosen}
            onchange={() => (picked = allChosen ? [] : shown.map((n) => n.id))} /></th>
          {#each COLS as c}
            <th aria-sort={sort.key === c.key ? (sort.dir === 1 ? "ascending" : "descending") : "none"}>
              <button class="sort" class:on={sort.key === c.key} onclick={() => (sort = nextSort(sort, c.key))}>{c.label}
                {#if sort.key === c.key}<Icon name={sort.dir === 1 ? "asc" : "desc"} size={13} />{/if}</button>
            </th>
          {/each}
          <th>{tr("Дополнительно")}</th>
        </tr>
      </thead>
      <tbody>
        {#each shown as n (n.id)}
          <tr onclick={() => showNode(n.id)} class:picked={pickedSet.has(n.id)}>
            <td class="pick" onclick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={n.label} checked={pickedSet.has(n.id)} onchange={() => toggle(n.id)} /></td>
            <td>{#if n.props?.severity}<span class="sev {String(n.props.severity).toLowerCase()}">{severityName(n.props.severity)}</span>{#if n.props?.known_exploited}&nbsp;<span class="pill bad">KEV</span>{/if}{/if}</td>
            <td><span class="type-chip" data-type={kindOf(n)}>{typeName(kindOf(n))}</span></td>
            <td class="tname"><button class="linkbtn plain" onclick={(e) => { e.stopPropagation(); showNode(n.id); }}>{n.label}</button></td>
            <td>
              {#if statusOf(n) != null}<span class="code sc" style="--sc:{statusClassOf(statusOf(n))?.color}">{statusOf(n)}</span>{/if}
            </td>
            <td class="ttags">{#each TAGS.filter((t) => app.notes[n.id]?.tags?.includes(t.key)) as t}<span title={t.label}><Icon name={t.icon} size={14} /></span>{/each}</td>
            <td class="tmeta">{extra(n)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if rows.length === 0}<p class="muted center">{tr("Ничего не найдено.")}</p>{/if}
  </div>
</div>
