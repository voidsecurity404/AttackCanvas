<script lang="ts">
  import { onMount } from "svelte";
  import { countUp } from "../lib/countup";

  interface Seg {
    label: string;
    value: number;
    color: string;
  }
  interface Props {
    segments: Seg[]; // already in display order; zero-value entries are ignored
    size?: number;
  }
  let { segments, size = 136 }: Props = $props();

  const R = 54;
  const C = 2 * Math.PI * R;
  const GAP = 5; // 2px+ surface gap between segments, in path units

  const shown = $derived(segments.filter((s) => s.value > 0));
  const total = $derived(shown.reduce((s, x) => s + x.value, 0));

  // Each segment is one stroked arc; dashoffset walks it around the ring.
  const arcs = $derived.by(() => {
    let acc = 0;
    return shown.map((s) => {
      const frac = total ? s.value / total : 0;
      const len = frac * C;
      const seg = { ...s, len: Math.max(0.5, len - GAP), off: acc };
      acc += len;
      return seg;
    });
  });

  let on = $state(false);
  onMount(() => requestAnimationFrame(() => (on = true)));
</script>

<div class="donut-wrap">
  <div class="donut" class:on style="width:{size}px;height:{size}px">
    <svg viewBox="0 0 128 128" aria-hidden="true">
      <g transform="rotate(-90 64 64)">
        <circle class="d-track" cx="64" cy="64" r={R} />
        {#each arcs as a (a.label)}
          <circle
            class="d-seg"
            cx="64"
            cy="64"
            r={R}
            style="color:{a.color}"
            stroke="currentColor"
            stroke-dasharray="{a.len} {C - a.len}"
            stroke-dashoffset={-a.off}
          />
        {/each}
      </g>
    </svg>
    <div class="donut-mid">
      <b use:countUp={total}></b>
    </div>
  </div>
  <ul class="donut-legend">
    {#each shown as s (s.label)}
      <li>
        <span class="sw" style="background:{s.color}"></span>
        <span class="lab">{s.label}</span>
        <b>{s.value}</b>
      </li>
    {/each}
  </ul>
</div>

<style>
  .donut-wrap {
    display: flex;
    align-items: center;
    gap: 18px;
    flex-wrap: wrap;
  }
  .donut {
    position: relative;
    flex: none;
    display: grid;
    place-items: center;
  }
  .donut svg {
    width: 100%;
    height: 100%;
  }
  .d-track {
    fill: none;
    stroke: #1e293b;
    stroke-width: 13;
  }
  .d-seg {
    fill: none;
    stroke-width: 13;
    stroke-linecap: butt;
    opacity: 0;
    transition:
      stroke-dasharray 0.7s cubic-bezier(0.22, 1, 0.36, 1),
      opacity 0.4s ease;
  }
  .donut.on .d-seg {
    opacity: 1;
  }
  .donut-mid {
    position: absolute;
    inset: 0;
    display: grid;
    place-items: center;
  }
  .donut-mid b {
    font-size: 30px;
    font-weight: 700;
    line-height: 1;
  }
  .donut-legend {
    list-style: none;
    margin: 0;
    padding: 0;
    flex: 1;
    min-width: 120px;
  }
  .donut-legend li {
    display: grid;
    grid-template-columns: 12px 1fr auto;
    align-items: center;
    gap: 8px;
    padding: 3px 0;
    font-size: 13px;
  }
  .donut-legend .sw {
    width: 12px;
    height: 12px;
    border-radius: 3px;
  }
  .donut-legend .lab {
    color: var(--muted);
  }
  .donut-legend b {
    text-align: right;
  }
  @media (prefers-reduced-motion: reduce) {
    .d-seg {
      transition: none;
    }
  }
</style>
