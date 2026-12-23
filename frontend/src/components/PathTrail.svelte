<script lang="ts">
  import { app } from "../lib/state.svelte";
  import { typeName } from "../lib/i18n";
  import { kindColor } from "../lib/graph";
  import { showNode } from "../lib/actions";
  import type { Step } from "../lib/api";

  let { steps }: { steps: Step[] } = $props();
</script>

<ol class="trail">
  {#each steps as s (s.id)}
    <li>
      <button class="trail-step" title={typeName(s.type)} onclick={() => showNode(s.id)}>
        <span class="legend-dot" style="background:{kindColor(s.type)}"></span>{app.view?.rawOf(s.id)?.label ?? s.label}
      </button>
    </li>
  {/each}
</ol>
