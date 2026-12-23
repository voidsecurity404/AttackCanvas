<script lang="ts">
  import { tr } from "../lib/lang";
  import { app } from "../lib/state.svelte";
  import { screenshotURL } from "../lib/api";
  import { showNode } from "../lib/actions";
  import type { graph } from "../lib/models";

  const shots = $derived.by<graph.Node[]>(() => {
    app.version;
    return (app.view ? app.view.allNodes() : []).filter((n) => typeof n.props?.screenshot === "string");
  });
  function open(n: graph.Node) {
    showNode(n.id);
  }
</script>

<div class="gallery">
  {#if shots.length === 0}
    <p class="muted center">{tr("Скриншотов нет. Они снимаются только при")} <b>{tr("активном")}</b> {tr("сканировании — нужны включённая настройка «Скриншоты живых веб-хостов» и установленный Chromium или Firefox.")}</p>
  {:else}
    <div class="shots-grid">
      {#each shots as n (n.id)}
        <button class="shot-card" onclick={() => open(n)}>
          <img src={screenshotURL(String(n.props!.screenshot))} alt={n.label} loading="lazy" />
          <div class="shot-label">{n.label}</div>
        </button>
      {/each}
    </div>
  {/if}
</div>
