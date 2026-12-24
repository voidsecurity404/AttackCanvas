// countUp animates a node's text from its current value to `value` on mount
// and whenever `value` changes. It writes only textContent, so the node must
// hold nothing but the number. Honours prefers-reduced-motion (jumps straight
// to the final value).
export function countUp(node: HTMLElement, value: number) {
  const reduce =
    typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  let raf = 0;
  let shown = 0;

  function run(to: number) {
    const from = shown;
    if (reduce || to === from) {
      shown = to;
      node.textContent = String(to);
      return;
    }
    const dur = 700;
    const t0 = performance.now();
    cancelAnimationFrame(raf);
    const tick = (now: number) => {
      const p = Math.min(1, (now - t0) / dur);
      const e = 1 - Math.pow(1 - p, 3); // easeOutCubic
      shown = Math.round(from + (to - from) * e);
      node.textContent = String(shown);
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
  }

  run(value || 0);
  return {
    update(v: number) {
      run(v || 0);
    },
    destroy() {
      cancelAnimationFrame(raf);
    },
  };
}
