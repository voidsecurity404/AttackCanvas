<script lang="ts">
  import { onMount } from "svelte";
  import type { Snippet } from "svelte";

  interface Props {
    value: number; // 0..100
    color: string; // the arc colour (a status colour)
    size?: number;
    children?: Snippet;
  }
  let { value, color, size = 136, children }: Props = $props();

  const R = 54;
  const C = 2 * Math.PI * R;
  const SPAN = 0.75; // a 270° gauge, open at the bottom
  const track = SPAN * C;

  // Animate the arc from empty to its value once, after mount.
  let on = $state(false);
  onMount(() => requestAnimationFrame(() => (on = true)));
  const pct = $derived(Math.max(0, Math.min(100, value || 0)) / 100);
  const filled = $derived((on ? pct : 0) * track);
</script>

<div class="gauge" style="width:{size}px;height:{size}px">
  <svg viewBox="0 0 128 128" aria-hidden="true">
    <g transform="rotate(135 64 64)">
      <circle class="g-track" cx="64" cy="64" r={R} stroke-dasharray="{track} {C}" />
      <circle
        class="g-val"
        cx="64"
        cy="64"
        r={R}
        style="color:{color}"
        stroke="currentColor"
        stroke-dasharray="{filled} {C}"
      />
    </g>
  </svg>
  <div class="gauge-mid">{@render children?.()}</div>
</div>

<style>
  .gauge {
    position: relative;
    display: grid;
    place-items: center;
  }
  .gauge svg {
    width: 100%;
    height: 100%;
    overflow: visible;
  }
  .g-track {
    fill: none;
    stroke: #1e293b;
    stroke-width: 9;
    stroke-linecap: round;
  }
  .g-val {
    fill: none;
    stroke-width: 9;
    stroke-linecap: round;
    filter: drop-shadow(0 0 5px currentColor);
    transition: stroke-dasharray 0.95s cubic-bezier(0.22, 1, 0.36, 1);
  }
  .gauge-mid {
    position: absolute;
    inset: 0;
    display: grid;
    place-items: center;
    text-align: center;
  }
  @media (prefers-reduced-motion: reduce) {
    .g-val {
      transition: none;
    }
  }
</style>
