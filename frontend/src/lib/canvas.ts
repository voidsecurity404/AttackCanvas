// The canvas: readable cards in frames, one frame per host, like an Obsidian
// Canvas. canvasLayout.ts decides where things go; this file draws them, moves
// the viewport and handles the pointer. Only what is on screen is in the DOM.
import { COL_GAP, BUS_Y, FRAME_W, FEW, HEAD_H, MORE_STEP, layoutCanvas, type Card, type Frame, type Layout } from "./canvasLayout";
import { colorFor, kindColor, severityColor, statusClassOf, statusOf } from "./graph";
import { glyph } from "./glyphs";
import { relName, severityName, typeName } from "./i18n";
import { readStored, tr } from "./lang";
import type { graph } from "./models";
import { GraphStore, type Neighbor } from "./store";
import { kindOf } from "./table";

export type { Neighbor } from "./store";

const MIN_ZOOM = 0.05, MAX_ZOOM = 2.5;
/** Below this zoom card text is too small: frames show their name in large type. */
const FAR = 0.42;
const READABLE = 0.55;
const SVG = "http://www.w3.org/2000/svg";
/** Opening more hidden cards than this at once would flood the canvas. */
const MAX_REVEAL = 300;

type Point = { x: number; y: number };
type Rect = Point & { w: number; h: number };
type Lit = { ids: Set<string>; edges: graph.Edge[]; css: "focus" | "path" | "match"; labels?: boolean } | null;
interface Saved { frames?: Record<string, Point>; cards?: Record<string, Point> }

/** Short extra fact shown on the right of a card, or under a host name. */
export function factOf(g: GraphStore, n: graph.Node): string {
  const p = n.props ?? {};
  const s = (v: unknown) => (v == null ? "" : String(v));
  switch (n.type) {
    case "domain":
    case "subdomain": {
      const ips = g.edgesOf(n.id).filter((e) => e.label === "resolves_to" && e.source === n.id).map((e) => g.nodes.get(e.target)!.label);
      if (!ips.length) return p.root ? tr("цель сканирования") : typeName(kindOf(n));
      return "→ " + ips.sort().slice(0, 2).join(", ") + (ips.length > 2 ? ` +${ips.length - 2}` : "");
    }
    case "ip": return s(p.org || p.country) || (p.root ? tr("цель сканирования") : "");
    case "url": return s(p.title);
    case "port": return s(p.service || p.name);
    case "service": return s(p.version) && !n.label.includes(s(p.version)) ? s(p.version) : "";
    case "certificate": return s(p.expires);
    case "param": return s(p.candidate);
    case "cve": return p.score ? "CVSS " + s(p.score) : "";
  }
  return "";
}

export class CanvasView {
  private g = new GraphStore();
  private layout: Layout = layoutCanvas(this.g);
  private world: HTMLDivElement;
  private trunk: SVGPathElement;
  private overlay: SVGSVGElement;
  private z = 1;
  private tx = 0;
  private ty = 0;
  private frameEls = new Map<string, { el: HTMLElement; cards: Map<string, HTMLElement> }>();

  private tags = new Map<string, string>();
  private open = new Map<string, number>();
  private reveal = new Set<string>();
  private hidden = new Set<string>();
  private pinned = new Map<string, Point>();
  private nudged = new Map<string, Point>();
  private diff: { added: Set<string>; removed: Set<string> } | null = null;
  private lit: Lit = null;
  private selected: string | null = null;
  private matches: string[] = [];
  private matchAt = -1;

  private live = false; // a scan is streaming in: keep frames in place
  private entering = new Set<string>(); // node ids that just streamed in: animate once
  private userMoved = false; // the user chose the viewport: do not re-frame it
  private wantFit = false; // asked to fit while hidden
  private wantFocus: (() => void) | null = null;
  private dirty = false;
  private timer: number | undefined;
  private raf = 0;
  private key = "";
  private ro: ResizeObserver;

  /** Called on any click on the canvas (card or background). */
  onTap: (() => void) | null = null;

  constructor(private box: HTMLElement, private onSelect: (n: graph.Node | null) => void) {
    box.tabIndex = 0;
    this.world = div("cv-world");
    const lines = document.createElementNS(SVG, "svg");
    lines.setAttribute("class", "cv-lines");
    this.trunk = document.createElementNS(SVG, "path");
    lines.append(this.trunk);
    this.overlay = document.createElementNS(SVG, "svg");
    this.overlay.setAttribute("class", "cv-lines cv-over");
    this.world.append(lines, this.overlay);
    box.append(this.world);
    this.listen();
    // The canvas is display:none in the other views: whatever was asked of it
    // meanwhile is done as soon as it has a size.
    this.ro = new ResizeObserver(() => {
      if (!this.visible()) return;
      if (this.wantFocus) {
        const f = this.wantFocus;
        this.wantFocus = null;
        this.wantFit = false;
        f();
      } else if (this.wantFit || !this.userMoved) this.frameContent();
      else this.draw();
    });
    this.ro.observe(box);
  }

  // ------------------------------------------------------------------ data

  /** Name of the graph on screen; the user's arrangement is stored under it. */
  setKey(key: string) {
    if (key === this.key) return;
    this.key = key;
    this.pinned.clear();
    this.nudged.clear();
    try {
      const s: Saved = JSON.parse(readStored("canvas." + key) || "{}");
      const load = (from: unknown, to: Map<string, Point>) => {
        for (const [id, p] of Object.entries((from ?? {}) as Record<string, Point>))
          if (Number.isFinite(p?.x) && Number.isFinite(p?.y)) to.set(id, { x: p.x, y: p.y });
      };
      if (key) {
        load(s?.frames, this.pinned);
        load(s?.cards, this.nudged);
      }
    } catch { /* damaged or blocked storage: the automatic layout is fine */ }
    if (this.g.nodes.size) this.arrange();
  }

  private save() {
    if (!this.key) return;
    try {
      const k = "attackcanvas.canvas." + this.key;
      if (!this.pinned.size && !this.nudged.size) localStorage.removeItem(k);
      else localStorage.setItem(k, JSON.stringify({ frames: Object.fromEntries(this.pinned), cards: Object.fromEntries(this.nudged) } satisfies Saved));
    } catch { /* storage full or blocked */ }
  }

  /** Merge a delta of a running scan; drawing is throttled. */
  apply(delta: graph.Delta) {
    // Remember which nodes are genuinely new (not just updated) so they can
    // animate in once — a node already on screen must not re-animate.
    const fresh: string[] = [];
    for (const n of delta?.nodes ?? []) if (n?.id && !this.g.nodes.has(n.id)) fresh.push(n.id);
    if (!this.g.apply(delta)) return;
    // Animate in a bounded number at a time: a huge burst would be a flash, not
    // a reveal, so above the cap we simply stop queueing entrances.
    if (this.entering.size < 400) for (const id of fresh) this.entering.add(id);
    this.live = true;
    this.dirty = true;
    if (this.timer) return;
    const n = this.g.nodes.size;
    this.timer = window.setTimeout(() => this.settle(), n > 4000 ? 1500 : n > 1000 ? 600 : 150);
  }

  private settle() {
    clearTimeout(this.timer);
    this.timer = undefined;
    if (!this.dirty) return;
    this.arrange();
    if (!this.userMoved) this.frameContent();
  }

  /** The graph is complete: arrange it from scratch, the riskiest hosts first. */
  finalize() {
    this.dirty = true;
    this.live = this.userMoved; // someone is reading: do not shuffle the frames
    this.settle();
    this.live = false;
    // The scan is over: a final re-layout that brings many cards into view must
    // not animate them all at once.
    this.entering.clear();
  }

  sync(snap: graph.Delta) {
    this.g.sync(snap);
    this.dirty = true;
    this.settle();
  }

  reset(delta?: graph.Delta) {
    clearTimeout(this.timer);
    this.timer = undefined;
    this.g.clear();
    this.live = this.dirty = this.userMoved = false;
    this.entering.clear(); // a reset/snapshot load is not "newly discovered"
    this.wantFocus = null;
    this.open.clear();
    this.reveal.clear();
    this.diff = null;
    this.lit = null;
    this.selected = null;
    this.matches = [];
    if (delta) this.g.apply(delta);
    this.arrange(true);
    this.frameContent();
  }

  /** Put everything back where the program would place it (↻). */
  relayout() {
    this.pinned.clear();
    this.nudged.clear();
    this.save();
    this.open.clear();
    this.reveal.clear();
    this.arrange(true);
    this.fit();
  }

  private arrange(fresh = false) {
    this.dirty = false;
    // A phone is taller than wide; the exact window size must not matter, or
    // every resize would shuffle the frames.
    const narrow = this.box.clientWidth > 0 && this.box.clientWidth < 700;
    this.layout = layoutCanvas(this.g, {
      open: this.open, reveal: this.reveal, hiddenKinds: this.hidden, pinned: this.pinned, nudged: this.nudged,
      keep: this.live && !fresh ? this.layout : null, aspect: narrow ? 0.6 : 1.7,
    });
    this.draw();
  }

  /** Re-arrange but keep the card under the eyes where it is on screen. */
  private arrangeAround(id: string) {
    const before = this.place(id);
    // Lists opened by the user must not send the other frames elsewhere.
    this.layout = layoutCanvas(this.g, {
      open: this.open, reveal: this.reveal, hiddenKinds: this.hidden, pinned: this.pinned, nudged: this.nudged, keep: this.layout,
    });
    const after = this.place(id);
    if (before && after) {
      this.tx += (before.x - after.x) * this.z;
      this.ty += (before.y - after.y) * this.z;
    }
    this.draw();
  }

  // --------------------------------------------------------------- queries

  neighborsOf(id: string): Neighbor[] { return this.g.neighborsOf(id); }
  rawOf(id: string): graph.Node | null { return this.g.nodes.get(id) ?? null; }
  allNodes(): graph.Node[] { return [...this.g.nodes.values()]; }
  counts() { return { nodes: this.g.nodes.size, edges: this.g.edges.size }; }
  statusCounts(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const n of this.g.nodes.values()) {
      const k = statusClassOf(statusOf(n))?.key;
      if (k) out[k] = (out[k] ?? 0) + 1;
    }
    return out;
  }

  /** Read-only state for tests and the console. */
  debug() {
    return {
      zoom: this.z, x: this.tx, y: this.ty, frames: this.layout.frames, busy: this.dirty,
      lit: this.lit ? { css: this.lit.css, ids: [...this.lit.ids], edges: this.lit.edges.length } : null,
      selected: this.selected, matches: this.matches.length,
    };
  }

  // ------------------------------------------------------------ highlights

  setTags(notes: Record<string, { tags?: string[] }>) {
    const order = ["vuln", "interesting", "checked", "fp"];
    this.tags.clear();
    for (const [id, n] of Object.entries(notes)) {
      const t = order.find((o) => n.tags?.includes(o));
      if (t) this.tags.set(id, t);
    }
    this.draw();
  }

  /** Mark a history diff: new cards green, vanished ones red and dashed. */
  markDiff(added: string[], removed: string[]) {
    this.diff = { added: new Set(added), removed: new Set(removed) };
    this.show([...added, ...removed]);
    this.arrange(true);
    this.frameContent();
  }
  clearDiff() {
    this.diff = null;
    this.draw();
  }

  /** Drop every highlight (Esc). */
  clear() {
    this.lit = null;
    this.selected = null;
    this.draw();
  }

  /** Make cards visible even inside collapsed lists (only these, and the diff). */
  private show(ids: string[]) {
    this.reveal = new Set(this.diff ? [...this.diff.added, ...this.diff.removed].slice(0, MAX_REVEAL) : []);
    for (const id of ids.slice(0, MAX_REVEAL)) this.reveal.add(id);
  }

  private highlight(id: string) {
    const edges = this.g.edgesOf(id);
    this.lit = { ids: new Set([id, ...edges.flatMap((e) => [e.source, e.target])]), edges, css: "focus", labels: edges.length <= 30 };
    this.selected = id;
  }

  /** Find cards by name; returns how many match. Empty text ends the search. */
  search(q: string): number {
    q = q.trim().toLowerCase();
    this.matchAt = -1;
    if (!q) {
      this.matches = [];
      if (this.lit?.css === "match") this.lit = null;
      this.draw();
      return 0;
    }
    const found = [...this.g.nodes.values()].filter((n) => !this.hidden.has(kindOf(n)) && (n.label.toLowerCase().includes(q) || n.id.toLowerCase().includes(q))).map((n) => n.id);
    this.lit = { ids: new Set(found), edges: [], css: "match" };
    this.show(found);
    this.arrangeSticky();
    // In reading order: frame by frame, top to bottom.
    this.matches = this.layout.frames.flatMap((f) => f.cards.filter((c) => !c.more && this.lit!.ids.has(c.id)).map((c) => c.id));
    this.nextMatch();
    return found.length;
  }
  /** Go to the next (or previous) match; returns its number, from 1. */
  nextMatch(step = 1): number {
    if (!this.matches.length) return 0;
    this.matchAt = (Math.max(this.matchAt, step > 0 ? -1 : 0) + step + this.matches.length) % this.matches.length;
    this.centerOn([this.matches[this.matchAt]], 0.8);
    return this.matchAt + 1;
  }
  private arrangeSticky() {
    const anchor = this.layout.frames[0]?.cards[0]?.id;
    if (anchor) this.arrangeAround(anchor);
    else this.arrange();
  }

  highlightStatus(key: string | null) {
    if (!key) return this.clear();
    const ids = [...this.g.nodes.values()].filter((n) => statusClassOf(statusOf(n))?.key === key).map((n) => n.id);
    this.lit = { ids: new Set(ids), edges: [], css: "match" };
    this.selected = null;
    this.show(ids);
    this.arrangeSticky();
  }

  setHiddenKinds(kinds: string[]) {
    this.hidden = new Set(kinds);
    this.arrange(true);
    if (!this.userMoved) this.frameContent();
  }

  /** Select a node, open whatever hides it and bring it into view. */
  focusNode(id: string): graph.Node | null {
    const n = this.g.nodes.get(id);
    if (!n) return null;
    this.hidden.delete(kindOf(n)); // asked for by name: the filter must not hide it
    this.highlight(id);
    this.show([id]);
    this.arrangeSticky();
    this.centerOn([id], 0.85, true);
    return n;
  }

  /** Light up the way from the target to a finding. False: nothing to show. */
  showPath(ids: string[]): boolean {
    const way = ids.filter((id) => this.g.nodes.has(id));
    if (!way.length) return false;
    const edges = way.slice(1).map((id, i) => this.g.between(way[i], id)).filter((e) => !!e);
    for (const id of way) this.hidden.delete(kindOf(this.g.nodes.get(id)!));
    this.lit = { ids: new Set(way), edges, css: "path", labels: true };
    this.selected = null;
    this.show(way);
    this.arrangeSticky();
    this.centerOn(way, 1);
    return true;
  }

  /** Kinds hidden right now (focusNode and showPath may have shown some again). */
  hiddenKinds(): string[] { return [...this.hidden]; }

  // -------------------------------------------------------------- viewport

  private visible() { return this.box.clientWidth > 5 && this.box.clientHeight > 5; }

  /** World rectangle of a card, or of its frame when it is folded away. */
  private place(id: string): Rect | null {
    for (const f of this.layout.frames) {
      const c = f.cards.find((c) => c.id === id);
      if (c) return { x: f.x + c.x, y: f.y + c.y, w: c.w, h: c.h };
    }
    const f = this.layout.frameOf.get(id);
    return f ? { x: f.x, y: f.y, w: f.w, h: f.h } : null;
  }

  private centerOn(ids: string[], zoom: number, besidePanel = false) {
    if (!this.visible()) {
      this.wantFocus = () => this.centerOn(ids, zoom, besidePanel);
      return;
    }
    const rs = ids.map((id) => this.place(id)).filter((r) => !!r);
    if (!rs.length) return;
    const x1 = Math.min(...rs.map((r) => r.x)), y1 = Math.min(...rs.map((r) => r.y));
    const x2 = Math.max(...rs.map((r) => r.x + r.w)), y2 = Math.max(...rs.map((r) => r.y + r.h));
    const small = this.box.clientWidth < 720;
    const w = this.box.clientWidth - (besidePanel && !small ? 320 : 0);
    const h = besidePanel && small ? this.box.clientHeight * 0.3 : this.box.clientHeight;
    const pad = Math.min(60, h / 6);
    this.z = clamp(Math.min(ids.length > 1 ? zoom : Math.max(this.z, zoom), (w - 2 * pad) / (x2 - x1), (h - 2 * pad) / (y2 - y1)), MIN_ZOOM, MAX_ZOOM);
    this.tx = w / 2 - ((x1 + x2) / 2) * this.z;
    this.ty = h / 2 - ((y1 + y2) / 2) * this.z;
    this.userMoved = true;
    this.draw();
  }

  zoomBy(f: number) {
    this.zoomAt(this.box.clientWidth / 2, this.box.clientHeight / 2, f);
  }
  private zoomAt(px: number, py: number, f: number) {
    const z = clamp(this.z * f, MIN_ZOOM, MAX_ZOOM);
    this.tx = px - ((px - this.tx) / this.z) * z;
    this.ty = py - ((py - this.ty) / this.z) * z;
    this.z = z;
    this.userMoved = true;
    this.draw();
  }

  /** Show everything, however small it gets. */
  fit() {
    this.userMoved = false;
    this.frameContent(MIN_ZOOM);
  }

  /**
   * First look at a graph: all of it if that stays readable, otherwise its
   * beginning (the target and the riskiest hosts are at the top left).
   */
  frameContent(least = this.box.clientWidth < 700 ? 0.9 : READABLE) {
    if (!this.visible()) {
      this.wantFit = true;
      return;
    }
    this.wantFit = false;
    if (!this.layout.frames.length) return this.draw();
    const b = this.layout.bounds, W = this.box.clientWidth, H = this.box.clientHeight;
    const top = 56, side = 24; // the search box floats above
    const y1 = Math.min(b.y1, BUS_Y), w = b.x2 - b.x1, h = b.y2 - y1;
    const all = Math.min((W - 2 * side) / w, (H - top - side) / h, 1);
    const z = (this.z = clamp(Math.max(all, Math.min(least, (W - 2 * side) / FRAME_W)), MIN_ZOOM, 1));
    this.tx = w * z <= W - 2 * side ? (W - w * z) / 2 - b.x1 * z : side - b.x1 * z;
    this.ty = h * z <= H - top - side ? top + (H - top - side - h * z) / 2 - y1 * z : top - y1 * z;
    this.draw();
  }

  // --------------------------------------------------------------- drawing

  private draw() {
    if (this.raf) return;
    this.raf = requestAnimationFrame(() => {
      this.raf = 0;
      this.paint();
    });
  }

  private paint() {
    if (!this.visible()) return;
    const { z, tx, ty } = this;
    const far = z < FAR;
    this.world.style.transform = `translate(${tx}px, ${ty}px) scale(${z})`;
    this.box.style.setProperty("--cv-grid", `${28 * z * (z < 0.4 ? 4 : 1)}px`);
    this.box.style.setProperty("--cv-x", `${tx}px`);
    this.box.style.setProperty("--cv-y", `${ty}px`);
    this.box.classList.toggle("far", far);
    this.world.style.setProperty("--cv-title", `${clamp(13 / z, 30, 60)}px`);
    this.world.style.setProperty("--cv-line", `${clamp(1.5 / z, 1.5, 6)}`);
    // World rectangle on screen, with a margin.
    const m = 200 / z;
    const v = { x1: -tx / z - m, y1: -ty / z - m, x2: (this.box.clientWidth - tx) / z + m, y2: (this.box.clientHeight - ty) / z + m };

    const seen = new Set<string>();
    for (const f of this.layout.frames) {
      const cards = far ? [] : f.cards.filter((c) => f.x + c.x < v.x2 && f.x + c.x + c.w > v.x1 && f.y + c.y < v.y2 && f.y + c.y + c.h > v.y1);
      if (!cards.length && !(f.x < v.x2 && f.x + f.w > v.x1 && f.y < v.y2 && f.y + f.h > v.y1)) continue;
      seen.add(f.id);
      this.paintFrame(f, cards, far);
    }
    for (const [id, e] of this.frameEls)
      if (!seen.has(id)) {
        e.el.remove();
        this.frameEls.delete(id);
      }
    this.trunk.setAttribute("d", trunkPath(this.layout));
    this.paintLinks();
  }

  private paintFrame(f: Frame, cards: Card[], far: boolean) {
    let e = this.frameEls.get(f.id);
    if (!e) {
      const el = div("cv-frame");
      el.dataset.frame = f.id;
      const lines = document.createElementNS(SVG, "svg");
      lines.setAttribute("class", "cv-lines");
      lines.append(document.createElementNS(SVG, "path"));
      el.append(lines, div("cv-title"), div("cv-far"));
      this.world.append(el);
      this.frameEls.set(f.id, (e = { el, cards: new Map() }));
      // A brand-new host frame (holds a just-arrived node) fades in; frames
      // re-created by scrolling hold no entering members, so they do not.
      if (f.members.some((m) => this.entering.has(m))) fadeIn(el);
    }
    const { el } = e;
    const head = f.head ? this.g.nodes.get(f.head)! : null;
    const name = head ? head.label : groupName(f.title!);
    const dim = !!this.lit && !f.members.some((m) => this.lit!.ids.has(m));
    el.className = "cv-frame" + (dim ? " dim" : "") + (f.id === this.layout.root ? " root" : "") + (f.risk >= 4 ? " risky" : "");
    el.style.transform = `translate(${f.x}px, ${f.y}px)`;
    el.style.width = f.w + "px";
    el.style.height = f.h + "px";
    el.style.setProperty("--c", f.risk ? severityColor(RISK[f.risk]) : head ? colorFor(head) : kindColor(f.title!));
    const title = el.children[1] as HTMLElement, big = el.children[2] as HTMLElement;
    title.hidden = far || f.title === null;
    setText(title, `${name} · ${f.members.length - (head ? 1 : 0)}`);
    big.hidden = !far;
    if (far) {
      setText(big, name);
      big.title = f.risk ? `${name} — ${severityName(RISK[f.risk])}` : name;
    }
    (el.firstChild!.firstChild as SVGPathElement).setAttribute("d", far ? "" : innerLines(f));

    const seen = new Set<string>();
    for (const c of cards) {
      seen.add(c.id);
      let k = e.cards.get(c.id);
      if (!k) {
        k = c.more ? moreCard() : nodeCard();
        k.dataset.id = c.id;
        el.append(k);
        e.cards.set(c.id, k);
        // Animate a just-discovered card in once (not on scroll re-creation).
        if (this.entering.has(c.id)) {
          this.entering.delete(c.id);
          popIn(k);
        }
      }
      k.style.transform = `translate(${c.x}px, ${c.y}px)`;
      k.style.width = c.w + "px";
      k.style.height = c.h + "px";
      if (c.more) this.fillMore(k, c.more);
      else this.fillCard(k, this.g.nodes.get(c.id)!, c.h >= HEAD_H, f.id === this.layout.root && c.id === f.head);
    }
    for (const [id, k] of e.cards)
      if (!seen.has(id)) {
        k.remove();
        e.cards.delete(id);
      }
  }

  private fillMore(k: HTMLElement, more: NonNullable<Card["more"]>) {
    setText(k, more.hidden ? tr("Показать ещё {0} · {1}", more.hidden, typeName(more.kind)) : tr("Свернуть список"));
    const has = !!this.lit && more.ids.some((id) => this.lit!.ids.has(id));
    k.className = "cv-more" + (this.lit && !has ? " dim" : "") + (has ? " lit" : "");
  }

  private fillCard(k: HTMLElement, n: graph.Node, big: boolean, root: boolean) {
    const kind = kindOf(n), color = colorFor(n);
    const cls = ["cv-card", "k-" + kind];
    if (big) cls.push("big");
    const tag = this.tags.get(n.id);
    if (tag) cls.push("tag-" + tag);
    if (color === severityColor("critical")) cls.push("crit");
    if (n.props?.known_exploited) cls.push("kev");
    if (this.diff?.added.has(n.id)) cls.push("added");
    if (this.diff?.removed.has(n.id)) cls.push("removed");
    if (this.lit) cls.push(this.lit.ids.has(n.id) ? this.lit.css : "dim");
    if (this.selected === n.id) cls.push("on");
    k.className = cls.join(" ");
    const [dot, text, badge] = k.children as unknown as HTMLElement[];
    k.style.setProperty("--c", color);
    const icon = glyph(kind, root);
    dot.style.backgroundImage = icon ? `url("${icon}")` : "";
    const fact = factOf(this.g, n);
    setText(text.children[0] as HTMLElement, n.label);
    setText(text.children[1] as HTMLElement, fact);
    const b = badgeOf(n);
    setText(badge, b);
    badge.hidden = !b;
    k.title = `${typeName(kind)}: ${n.label}${fact ? "\n" + fact : ""}`;
  }

  /** Lines of the highlighted cards, drawn above everything else. */
  private paintLinks() {
    const svg = this.overlay;
    svg.replaceChildren();
    if (!this.lit?.edges.length) return;
    svg.setAttribute("class", "cv-lines cv-over " + this.lit.css);
    const done = new Set<string>();
    for (const e of this.lit.edges) {
      const a = this.place(e.source), b = this.place(e.target);
      if (!a || !b || (a.x === b.x && a.y === b.y)) continue;
      const fa = this.layout.frameOf.get(e.source)!;
      const elbow = fa === this.layout.frameOf.get(e.target) ? treeLine(fa, e.source, e.target) : "";
      const { d, mid } = elbow ? { d: elbow, mid: null } : route(a, b, this.layout.frameOf.get(e.source)!, this.layout.frameOf.get(e.target)!);
      if (done.has(d)) continue; // many cards folded into one frame
      done.add(d);
      const p = document.createElementNS(SVG, "path");
      p.setAttribute("d", d);
      svg.append(p);
      if (mid && this.lit.labels && this.z >= FAR) {
        const t = document.createElementNS(SVG, "text");
        t.setAttribute("x", String(mid.x));
        t.setAttribute("y", String(mid.y));
        t.textContent = relName(e.label);
        svg.append(t);
      }
    }
  }

  // --------------------------------------------------------------- pointer

  private listen() {
    const box = this.box;
    const pointers = new Map<number, Point>();
    let drag: { frame?: Frame; card?: string; pan?: boolean; start: Point; from: Point; moved: boolean; hit: HTMLElement | null } | null = null;
    const local = (e: { clientX: number; clientY: number }): Point => {
      const r = box.getBoundingClientRect();
      return { x: e.clientX - r.left, y: e.clientY - r.top };
    };
    const off = () => {
      drag = null;
      box.classList.remove("dragging", "panning");
    };

    box.addEventListener("pointerdown", (e) => {
      if (e.button > 1) return;
      const p = local(e);
      pointers.set(e.pointerId, p);
      if (pointers.size > 1) return off(); // two fingers: zoom, not drag
      const hit = (e.target as Element).closest<HTMLElement>(".cv-card, .cv-more, .cv-title, .cv-far");
      const frame = this.layout.frames.find((f) => f.id === hit?.closest<HTMLElement>(".cv-frame")?.dataset.frame);
      const id = hit?.dataset.id;
      drag = { start: p, from: { x: this.tx, y: this.ty }, moved: false, hit, pan: true };
      if (e.button === 0 && frame && !hit!.classList.contains("cv-more")) {
        if (id && id !== frame.head) drag = { ...drag, pan: false, card: id, from: this.nudged.get(id) ?? { x: 0, y: 0 } };
        else drag = { ...drag, pan: false, frame, from: { x: frame.x, y: frame.y } };
      }
      if (e.button === 1) e.preventDefault(); // no autoscroll
    });
    box.addEventListener("pointermove", (e) => {
      const old = pointers.get(e.pointerId);
      if (!old) return;
      const p = local(e);
      if (pointers.size === 2) {
        const other = [...pointers].find(([id]) => id !== e.pointerId)![1];
        const d0 = Math.hypot(old.x - other.x, old.y - other.y), d1 = Math.hypot(p.x - other.x, p.y - other.y);
        this.tx += (p.x - old.x) / 2;
        this.ty += (p.y - old.y) / 2;
        if (d0 > 10 && d1 > 10) this.zoomAt((p.x + other.x) / 2, (p.y + other.y) / 2, d1 / d0);
        pointers.set(e.pointerId, p);
        return;
      }
      pointers.set(e.pointerId, p);
      if (!drag) return;
      const dx = p.x - drag.start.x, dy = p.y - drag.start.y;
      if (!drag.moved) {
        if (Math.hypot(dx, dy) < 5) return;
        drag.moved = true;
        // Captured only now: an early capture would take the click away.
        try { box.setPointerCapture(e.pointerId); } catch { /* the pointer is gone */ }
        box.classList.add(drag.pan ? "panning" : "dragging");
      }
      if (drag.pan) {
        this.tx = drag.from.x + dx;
        this.ty = drag.from.y + dy;
        this.userMoved = true;
        this.draw();
        return;
      }
      const to = { x: Math.round(drag.from.x + dx / this.z), y: Math.round(drag.from.y + dy / this.z) };
      if (drag.frame) this.pinned.set(drag.frame.id, to);
      else this.nudged.set(drag.card!, to);
      this.userMoved = true;
      this.moveOnly();
    });
    const up = (e: PointerEvent) => {
      if (!pointers.delete(e.pointerId)) return;
      const d = drag;
      if (pointers.size === 0) off();
      if (!d || e.type === "pointercancel") return;
      if (d.moved) {
        if (!d.pan) this.save();
        return;
      }
      if (e.button === 0) this.click(d.hit);
    };
    box.addEventListener("pointerup", up);
    box.addEventListener("pointercancel", up);
    // A button released outside the canvas before a drag began.
    this.winUp = (e) => {
      if (!box.contains(e.target as Node)) {
        pointers.delete(e.pointerId);
        if (!pointers.size) off();
      }
    };
    window.addEventListener("pointerup", this.winUp);

    box.addEventListener("wheel", (e) => {
      e.preventDefault();
      const p = local(e);
      const dy = e.deltaMode === 1 ? e.deltaY * 32 : e.deltaMode === 2 ? e.deltaY * 400 : e.deltaY;
      this.zoomAt(p.x, p.y, Math.exp(-clamp(dy, -240, 240) * (e.ctrlKey ? 0.01 : 0.0018)));
    }, { passive: false });

    box.addEventListener("keydown", (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const step = 80;
      const pan: Record<string, [number, number]> = { ArrowLeft: [step, 0], ArrowRight: [-step, 0], ArrowUp: [0, step], ArrowDown: [0, -step] };
      if (pan[e.key]) {
        this.tx += pan[e.key][0];
        this.ty += pan[e.key][1];
        this.userMoved = true;
        this.draw();
      } else if (e.key === "+" || e.key === "=") this.zoomBy(1.25);
      else if (e.key === "-") this.zoomBy(0.8);
      else if (e.key === "0") this.fit();
      else return;
      e.preventDefault();
    });
  }
  private winUp: (e: PointerEvent) => void = () => {};

  /** While dragging: same columns, only the pinned things move. */
  private moveOnly() {
    this.layout = layoutCanvas(this.g, {
      open: this.open, reveal: this.reveal, hiddenKinds: this.hidden, pinned: this.pinned, nudged: this.nudged, keep: this.layout,
    });
    this.draw();
  }

  private click(hit: HTMLElement | null) {
    this.onTap?.();
    if (!hit) {
      this.clear();
      this.onSelect(null);
      return;
    }
    const f = this.layout.frames.find((f) => f.id === hit.closest<HTMLElement>(".cv-frame")?.dataset.frame);
    if (!f) return;
    if (hit.classList.contains("cv-more")) return this.toggleList(f, hit.dataset.id!);
    // Seen from afar a click means "take me there".
    if (hit.classList.contains("cv-far")) return this.centerOn([f.cards[0].id], 0.85);
    const id = hit.dataset.id;
    const n = id ? this.g.nodes.get(id) : undefined;
    if (!n) return;
    this.highlight(n.id);
    this.draw();
    this.onSelect(n);
  }

  private toggleList(f: Frame, moreId: string) {
    const c = f.cards.find((c) => c.id === moreId);
    if (!c?.more) return;
    const key = moreId.slice("more:".length);
    const few = f.head ? FEW : 2 * FEW;
    if (c.more.hidden) this.open.set(key, (this.open.get(key) ?? few) + MORE_STEP);
    else {
      this.open.delete(key);
      const inList = key.slice(0, key.lastIndexOf("|"));
      for (const x of f.cards) if ((x.parent ?? f.id) === inList) this.reveal.delete(x.id);
    }
    // Keep the head of the frame in place: the list grows downwards.
    this.arrangeAround(f.cards[0].id);
  }

  destroy() {
    this.ro.disconnect();
    clearTimeout(this.timer);
    cancelAnimationFrame(this.raf);
    window.removeEventListener("pointerup", this.winUp);
    this.world.remove();
  }
}

// ----------------------------------------------------------------- helpers

const RISK = ["", "info", "low", "medium", "high", "critical", "critical"];
const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));

function div(cls: string): HTMLDivElement {
  const e = document.createElement("div");
  e.className = cls;
  return e;
}

// reducedMotion: honour the OS "reduce motion" setting — no entrance animations.
const reducedMotion = () =>
  typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

// popIn animates a just-discovered card: a soft fade + scale-up from its own
// centre. It animates the independent `scale` property (not `transform`), so it
// composes with the inline `transform: translate(...)` the paint sets — if a
// live re-layout moves the card mid-animation, it scales in place and never
// jumps. `scale` is unsupported on a few old engines; there it simply fades.
function popIn(el: HTMLElement) {
  if (typeof el.animate !== "function" || reducedMotion()) return;
  el.animate(
    [
      { opacity: 0, scale: "0.82" },
      { opacity: 1, scale: "1" },
    ],
    { duration: 240, easing: "cubic-bezier(0.2, 0.8, 0.2, 1.08)" },
  );
}

// fadeIn softly reveals a brand-new host frame.
function fadeIn(el: HTMLElement) {
  if (typeof el.animate !== "function" || reducedMotion()) return;
  el.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 300, easing: "ease-out" });
}
function setText(e: HTMLElement, s: string) {
  if (e.textContent !== s) e.textContent = s;
}
function nodeCard(): HTMLElement {
  const k = div("cv-card"), text = div("cv-text");
  text.append(div("cv-name"), div("cv-fact"));
  k.append(div("cv-dot"), text, div("cv-badge"));
  return k;
}
const moreCard = () => div("cv-more");

const GROUPS: Record<string, string> = {
  subdomain: tr("Поддомены без находок"), domain: tr("Другие домены"), external: tr("Внешние хосты"), ip: tr("IP-адреса"), other: tr("Прочее"), "": "…",
};
const groupName = (k: string) => GROUPS[k] ?? typeName(k);

/** The one thing worth a badge: severity, else the HTTP status. */
function badgeOf(n: graph.Node): string {
  if (n.props?.known_exploited) return "KEV";
  if (n.type === "finding" || n.type === "cve") return severityName(n.props?.severity || "unknown");
  const st = statusOf(n);
  return st == null ? "" : String(st);
}

/** Elbow connectors inside a frame, as in a file tree. */
export function innerLines(f: Frame): string {
  const at = new Map(f.cards.map((c) => [c.id, c]));
  let d = "";
  for (const c of f.cards) {
    const p = c.parent ? at.get(c.parent) : undefined;
    if (p) d += elbow(p, c) || curve(p, c).d; // a curve: one of them was dragged away
  }
  return d;
}

/** From the bottom of a card to one listed under it; "" when it is not there. */
function elbow(p: Rect, c: Rect): string {
  const x = p.x + 9, y = p.y + p.h, ty = c.y + c.h / 2;
  return c.x > x && ty > y ? `M${x} ${y}V${ty - 6}Q${x} ${ty} ${x + 6} ${ty}H${c.x}` : "";
}

/** The line that already joins two cards of one frame, in canvas coordinates. */
function treeLine(f: Frame, a: string, b: string): string {
  const x = f.cards.find((c) => c.id === a), y = f.cards.find((c) => c.id === b);
  if (!x || !y) return "";
  const [p, c] = y.parent === a ? [x, y] : x.parent === b ? [y, x] : [];
  return p && c ? elbow({ ...p, x: p.x + f.x, y: p.y + f.y }, { ...c, x: c.x + f.x, y: c.y + f.y }) : "";
}

/**
 * Lines from the target to its hosts: up, along a bus above the columns and
 * down the gap beside each column — never across a card.
 */
export function trunkPath(l: Layout): string {
  const root = l.frames.find((f) => f.id === l.root);
  if (!root) return "";
  let d = "";
  const sx = root.x + root.w / 2;
  let bus = false;
  for (const f of l.frames) {
    if (!f.linked) continue;
    if (f.pinned || root.pinned) {
      d += curve(root, { x: f.x, y: f.y, w: f.w, h: Math.min(f.h, 70) }).d;
      continue;
    }
    const gx = f.x - COL_GAP / 2, y = f.y + 35;
    const dir = gx < sx ? -1 : 1;
    d += `M${sx} ${BUS_Y}H${gx - dir * 10}Q${gx} ${BUS_Y} ${gx} ${BUS_Y + 10}V${y - 10}Q${gx} ${y} ${gx + 10} ${y}H${f.x}`;
    bus = true;
  }
  return bus ? `M${sx} ${root.y}V${BUS_Y}` + d : d;
}

/**
 * A highlighted link. Between two columns it takes the gaps beside them and the
 * bus above, like the lines from the target, so it does not run over cards.
 */
export function route(a: Rect, b: Rect, fa: Frame, fb: Frame): { d: string; mid: Point } {
  const inside = (r: Rect, f: Frame) => r.x >= f.x && r.x + r.w <= f.x + f.w && r.y >= f.y && r.y + r.h <= f.y + f.h;
  if (fa === fb || fa.pinned || fb.pinned || !inside(a, fa) || !inside(b, fb)) return curve(a, b);
  if (fa.col > fb.col) [a, b, fa, fb] = [b, a, fb, fa]; // drawn left to right
  const ay = a.y + a.h / 2, by = b.y + b.h / 2;
  const g1 = fa.col === fb.col ? fa.x - COL_GAP / 2 : fa.x + fa.w + COL_GAP / 2, g2 = fb.x - COL_GAP / 2;
  const from = fa.col === fb.col ? a.x : a.x + a.w;
  const pts: Point[] = [{ x: from, y: ay }, { x: g1, y: ay }];
  if (g1 !== g2) pts.push({ x: g1, y: BUS_Y }, { x: g2, y: BUS_Y });
  pts.push({ x: g2, y: by }, { x: b.x, y: by });
  const mid = g1 === g2 ? { x: g1, y: (ay + by) / 2 } : { x: (g1 + g2) / 2, y: BUS_Y };
  return { d: rounded(pts), mid };
}

/** A line through right-angled points with rounded corners. */
function rounded(p: Point[], r = 10): string {
  let d = `M${p[0].x} ${p[0].y}`;
  for (let i = 1; i < p.length - 1; i++) {
    const a = p[i - 1], c = p[i], b = p[i + 1];
    const la = Math.hypot(a.x - c.x, a.y - c.y), lb = Math.hypot(b.x - c.x, b.y - c.y);
    const q = Math.min(r, la / 2, lb / 2);
    if (q < 0.5) {
      d += `L${c.x} ${c.y}`;
      continue;
    }
    d += `L${c.x + ((a.x - c.x) / la) * q} ${c.y + ((a.y - c.y) / la) * q}Q${c.x} ${c.y} ${c.x + ((b.x - c.x) / lb) * q} ${c.y + ((b.y - c.y) / lb) * q}`;
  }
  const e = p[p.length - 1];
  return d + `L${e.x} ${e.y}`;
}

/** A curve between the facing sides of two rectangles. */
function curve(a: Rect, b: Rect): { d: string; mid: Point } {
  const ay = a.y + a.h / 2, by = b.y + b.h / 2;
  let x1: number, x2: number, c1: number, c2: number;
  if (b.x >= a.x + a.w) [x1, x2] = [a.x + a.w, b.x];
  else if (a.x >= b.x + b.w) [x1, x2] = [a.x, b.x + b.w];
  else {
    // One above the other: bow out on the right side.
    x1 = a.x + a.w;
    x2 = b.x + b.w;
    c1 = c2 = Math.max(x1, x2) + 34;
    return { d: `M${x1} ${ay}C${c1} ${ay} ${c2} ${by} ${x2} ${by}`, mid: { x: (x1 + x2 + 3 * c1 + 3 * c2) / 8, y: (ay + by) / 2 } };
  }
  const k = Math.max(30, Math.abs(x2 - x1) / 2) * Math.sign(x2 - x1 || 1);
  c1 = x1 + k;
  c2 = x2 - k;
  return { d: `M${x1} ${ay}C${c1} ${ay} ${c2} ${by} ${x2} ${by}`, mid: { x: (x1 + x2) / 2, y: (ay + by) / 2 } };
}
