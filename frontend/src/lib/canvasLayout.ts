// Where every card of the canvas goes. Pure and deterministic: no DOM, no
// randomness, so the same scan always looks the same and it can be unit-tested.
//
// Every host gets a frame. Inside it, whatever was found on the host is an
// indented outline (IP → port → service → CVE), so the lines in a frame cannot
// cross. Frames stand in equal columns; the lines from the target run above the
// columns and down the gaps between them, never over a card.
import type { graph } from "./models";
import type { GraphStore } from "./store";
import { kindOf, severityRank } from "./table";

export const CARD_W = 330;
export const HEAD_H = 50;
export const ROW_H = 32;
const ROW_GAP = 4;
const INDENT = 18;
const MAX_INDENT = 5;
const PAD = 10;
const TITLE_H = 30;
export const COL_GAP = 56;
const FRAME_GAP = 30;
export const FRAME_W = CARD_W + 2 * PAD;
export const BUS_Y = -34;
/** Cards of one kind shown under one parent before "show more". */
export const FEW = 5;
export const MORE_STEP = 50;

export interface Card {
  /** Node id; for a "show more" row the key of its list. */
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
  /** Card the connector comes from. */
  parent: string | null;
  more?: { kind: string; hidden: number; ids: string[] };
}

export interface Frame {
  id: string;
  /** Heading of a frame that is not one host: the kind it collects. */
  title: string | null;
  /** The node the frame belongs to. */
  head: string | null;
  col: number;
  x: number;
  y: number;
  w: number;
  h: number;
  cards: Card[];
  /** Every node filed here, the collapsed ones too. */
  members: string[];
  /** Worst severity inside, 0–6. */
  risk: number;
  /** A direct edge joins the target and this frame. */
  linked: boolean;
  /** Dragged by the user: stays where it was put. */
  pinned: boolean;
}

export interface LayoutOptions {
  /** How many cards of a list ("parent|kind") are open. */
  open?: Map<string, number>;
  /** Cards that must be visible even inside a collapsed list. */
  reveal?: Set<string>;
  hiddenKinds?: Set<string>;
  /** Frame positions set by the user. */
  pinned?: Map<string, { x: number; y: number }>;
  /** Card offsets set by the user (the card and what hangs on it). */
  nudged?: Map<string, { x: number; y: number }>;
  /** Previous layout: during a scan frames keep their column and order. */
  keep?: Layout | null;
  aspect?: number;
}

export interface Layout {
  frames: Frame[];
  cols: number;
  /** Node id → frame it is in. */
  frameOf: Map<string, Frame>;
  root: string | null;
  bounds: { x1: number; y1: number; x2: number; y2: number };
}

const HOSTS = new Set(["domain", "subdomain", "external", "ip"]);
export const isHost = (n: graph.Node) => HOSTS.has(kindOf(n));

const KIND_ORDER = ["finding", "cve", "ip", "port", "service", "technology", "certificate", "url", "param", "bucket", "email", "domain", "subdomain", "external", "asn", "whois_org"];
const kindRank = (k: string) => (KIND_ORDER.indexOf(k) + 1 || KIND_ORDER.length + 1);
const names = new Intl.Collator("en", { numeric: true, sensitivity: "base" });

export function layoutCanvas(g: GraphStore, opt: LayoutOptions = {}): Layout {
  const root = [...g.nodes.values()].find((n) => n.props?.root)?.id ?? null;
  const { kids, tops } = spanningForest(g, root);

  const mineOfRoot = new Set(root ? kids.get(root) : []);

  // Which nodes get a frame of their own.
  const seeds = new Set<string>(root ? [root] : []);
  for (const n of g.nodes.values()) {
    if (n.id === root) continue;
    const mine = kids.get(n.id) ?? [];
    const k = kindOf(n);
    if (k === "ip") {
      // Shared by several names: under one of them it would look like its own.
      const named = g.edgesOf(n.id).filter((e) => e.label === "resolves_to" && e.target === n.id).length;
      if (named > 1 || (mine.length > 0 && mineOfRoot.has(n.id))) seeds.add(n.id);
    } else if (isHost(n) && mine.length > 0) seeds.add(n.id);
    else if (k === "port" && mine.length > 0 && mineOfRoot.has(n.id)) seeds.add(n.id);
  }
  rehang(g, kids, seeds);
  // A host whose only finds moved to frames of their own has nothing left to frame.
  for (const id of [...seeds]) {
    const n = g.nodes.get(id)!;
    if (id !== root && kindOf(n) !== "ip" && !(kids.get(id) ?? []).some((c) => !seeds.has(c))) seeds.delete(id);
  }

  const risk = new Map<string, number>();
  const worst = (id: string): number => {
    const known = risk.get(id);
    if (known !== undefined) return known;
    let r = severityRank(g.nodes.get(id)!);
    risk.set(id, r);
    for (const c of kids.get(id) ?? []) if (!seeds.has(c)) r = Math.max(r, worst(c));
    risk.set(id, r);
    return r;
  };
  const byWeight = (a: string, b: string) => {
    const x = g.nodes.get(a)!, y = g.nodes.get(b)!;
    return worst(b) - worst(a) || names.compare(x.label, y.label) || (a < b ? -1 : 1);
  };

  // Whatever a revealed card hangs on must be visible as well.
  const reveal = new Set(opt.reveal);
  if (reveal.size) {
    const up = new Map<string, string>();
    for (const [p, cs] of kids) for (const c of cs) up.set(c, p);
    for (const id of [...reveal]) for (let p = up.get(id); p && !reveal.has(p); p = up.get(p)) reveal.add(p);
  }

  const loose = new Map<string, string[]>(); // hosts with nothing on them, by kind
  const stray: string[] = []; // everything that hangs on no host at all
  const frames: Frame[] = [];
  const make = (id: string, head: string | null, title: string | null, lists: string[]) => {
    const f: Frame = { id, title, head, col: 0, x: 0, y: 0, w: FRAME_W, h: 0, cards: [], members: [], risk: 0, linked: false, pinned: false };
    outline(g, f, lists, kids, seeds, byWeight, reveal, opt);
    if (f.cards.length === 0) return;
    f.risk = Math.max(0, ...f.members.map((m) => severityRank(g.nodes.get(m)!)));
    f.linked = !!root && id !== root && f.members.some((m) => (m === head || !head) && !!g.between(root, m));
    frames.push(f);
  };
  const file = (id: string) => {
    const n = g.nodes.get(id)!;
    if (isHost(n)) loose.set(kindOf(n), [...(loose.get(kindOf(n)) ?? []), id]);
    else stray.push(id);
  };
  for (const id of root ? kids.get(root) ?? [] : []) if (!seeds.has(id) && isHost(g.nodes.get(id)!)) file(id);
  for (const id of tops) if (id !== root && !seeds.has(id)) file(id);

  for (const id of seeds) make(id, id, null, id === root ? (kids.get(id) ?? []).filter((c) => !isHost(g.nodes.get(c)!)) : kids.get(id) ?? []);
  for (const [kind, ids] of loose) make("group:" + kind, null, kind, ids);
  make("group:other", null, "other", stray);

  // The target first, the riskiest hosts next, plain lists last.
  frames.sort(
    (a, b) =>
      Number(b.id === root) - Number(a.id === root) || Number(!!b.head) - Number(!!a.head) || b.risk - a.risk ||
      b.members.length - a.members.length || (a.id < b.id ? -1 : 1),
  );
  const cols = place(frames, opt);

  const frameOf = new Map<string, Frame>();
  const bounds = { x1: 0, y1: 0, x2: 0, y2: 0 };
  for (const f of frames) {
    for (const m of f.members) frameOf.set(m, f);
    nudge(f, opt.nudged);
    bounds.x1 = Math.min(bounds.x1, f.x);
    bounds.y1 = Math.min(bounds.y1, f.y);
    bounds.x2 = Math.max(bounds.x2, f.x + f.w);
    bounds.y2 = Math.max(bounds.y2, f.y + f.h);
    for (const c of f.cards) {
      bounds.x1 = Math.min(bounds.x1, f.x + c.x);
      bounds.y1 = Math.min(bounds.y1, f.y + c.y);
      bounds.x2 = Math.max(bounds.x2, f.x + c.x + c.w);
      bounds.y2 = Math.max(bounds.y2, f.y + c.y + c.h);
    }
  }
  return { frames, cols, frameOf, root, bounds };
}

/**
 * Breadth-first tree from the target: every node hangs on the shortest way to
 * it. What the target does not reach gets trees of its own, hosts first.
 */
function spanningForest(g: GraphStore, root: string | null) {
  const kids = new Map<string, string[]>();
  const seen = new Set<string>();
  const tops: string[] = [];
  const near = (id: string) =>
    g
      .edgesOf(id)
      .map((e) => (e.source === id ? { to: e.target, back: 0 } : { to: e.source, back: 1 }))
      .sort((a, b) => a.back - b.back || (a.to < b.to ? -1 : 1));
  const grow = (top: string) => {
    if (seen.has(top)) return;
    seen.add(top);
    tops.push(top);
    const queue = [top];
    for (let i = 0; i < queue.length; i++) {
      for (const { to } of near(queue[i])) {
        if (seen.has(to)) continue;
        seen.add(to);
        const l = kids.get(queue[i]);
        if (l) l.push(to);
        else kids.set(queue[i], [to]);
        queue.push(to);
      }
    }
  };
  if (root) grow(root);
  if (seen.size < g.nodes.size) {
    const rest = [...g.nodes.values()].filter((n) => !seen.has(n.id)).sort((a, b) => Number(isHost(b)) - Number(isHost(a)) || (a.id < b.id ? -1 : 1));
    for (const n of rest) grow(n.id);
  }
  return { kids, tops };
}

/**
 * A page linked to the host alone goes under the site that served it when that
 * site is in another frame: "/app.js" of port 8080 belongs to port 8080.
 */
function rehang(g: GraphStore, kids: Map<string, string[]>, seeds: Set<string>) {
  const up = new Map<string, string>();
  for (const [p, cs] of kids) for (const c of cs) up.set(c, p);
  const frame = (id: string) => {
    while (!seeds.has(id) && up.has(id)) id = up.get(id)!;
    return id;
  };
  for (const host of seeds) {
    if (!isHost(g.nodes.get(host)!)) continue;
    const stay: string[] = [];
    for (const c of kids.get(host) ?? []) {
      const origin = /^url:https?:\/\/[^/?#]+/i.exec(c)?.[0];
      const site = origin && [origin, origin + "/"].find((o) => o !== c && g.nodes.has(o));
      // In another frame it cannot hang on this page, so no loop can appear.
      if (!site || seeds.has(c) || frame(site) === host) stay.push(c);
      else {
        kids.set(site, [...(kids.get(site) ?? []), c]);
        up.set(c, site);
      }
    }
    if (kids.has(host)) kids.set(host, stay);
  }
}

/** Fill a frame: the host card, then what hangs on it, indented by depth. */
function outline(
  g: GraphStore, f: Frame, first: string[], kids: Map<string, string[]>, seeds: Set<string>,
  byWeight: (a: string, b: string) => number, reveal: Set<string>, opt: LayoutOptions,
) {
  const hidden = opt.hiddenKinds ?? new Set<string>();
  let y = PAD;
  if (f.head) {
    f.members.push(f.head);
    if (!hidden.has(kindOf(g.nodes.get(f.head)!))) {
      f.cards.push({ id: f.head, x: PAD, y, w: CARD_W, h: HEAD_H, parent: null });
      y += HEAD_H + ROW_GAP + 2;
    } else {
      f.title = "";
      y += TITLE_H;
    }
  } else y += TITLE_H;

  const file = (id: string) => {
    f.members.push(id);
    for (const c of kids.get(id) ?? []) if (!seeds.has(c)) file(c);
  };
  type Item = { ids: string[]; depth: number; parent: string | null };
  const list = ({ ids, depth, parent }: Item) => {
    const byKind = new Map<string, string[]>();
    const add = (id: string) => {
      const n = g.nodes.get(id)!;
      const k = kindOf(n);
      if (hidden.has(k)) {
        // The kind is switched off, but not what hangs on it.
        for (const c of kids.get(id) ?? []) if (!seeds.has(c)) add(c);
        return;
      }
      const l = byKind.get(k);
      if (l) l.push(id);
      else byKind.set(k, [id]);
    };
    ids.forEach(add);
    const indent = Math.min(depth, MAX_INDENT) * INDENT;
    const put = (id: string, more?: Card["more"]) => {
      f.cards.push({ id, x: PAD + indent, y, w: CARD_W - indent, h: ROW_H, parent, more });
      y += ROW_H + ROW_GAP;
    };
    for (const [kind, all] of [...byKind].sort((a, b) => kindRank(a[0]) - kindRank(b[0]) || (a[0] < b[0] ? -1 : 1))) {
      all.sort(byWeight);
      const key = `${parent ?? f.id}|${kind}`;
      const few = f.head ? FEW : 2 * FEW;
      const open = opt.open?.get(key) ?? few;
      // One hidden card would take the same room as the row that hides it.
      const limit = all.length <= open + 1 ? all.length : open;
      const rest: string[] = [];
      all.forEach((id, i) => {
        if (i >= limit && !reveal.has(id)) {
          rest.push(id);
          return;
        }
        put(id);
        const below = (kids.get(id) ?? []).filter((c) => !seeds.has(c));
        if (below.length) list({ ids: below, depth: depth + 1, parent: id });
      });
      if (rest.length) put("more:" + key, { kind, hidden: rest.length, ids: rest });
      else if (all.length > few + 1 && open > few) put("more:" + key, { kind, hidden: 0, ids: [] });
    }
  };
  const top = first.filter((c) => !seeds.has(c));
  top.forEach(file);
  list({ ids: top, depth: f.head && f.title === null ? 1 : 0, parent: f.head && f.title === null ? f.head : null });
  f.h = Math.max(y - ROW_GAP + PAD, PAD * 2 + HEAD_H);
  if (f.cards.length === 0) f.h = 0;
}

/**
 * Put the frames into columns; returns how many there are. A frame the user
 * dragged away keeps its slot, so that the others stay where they were.
 */
function place(frames: Frame[], opt: LayoutOptions): number {
  if (!frames.length) return opt.keep?.cols ?? 1;
  const order = [...frames];
  const old = new Map((opt.keep?.frames ?? []).map((f, i) => [f.id, { col: f.col, i }]));
  if (old.size) order.sort((a, b) => (old.get(a.id)?.i ?? 1e9) - (old.get(b.id)?.i ?? 1e9));

  const step = FRAME_W + COL_GAP;
  const run = (cols: number) => {
    const bottom = new Array<number>(cols).fill(0);
    for (const f of order) {
      const was = old.get(f.id)?.col ?? cols;
      f.col = was < cols ? was : bottom.indexOf(Math.min(...bottom));
      f.x = f.col * step;
      f.y = bottom[f.col];
      bottom[f.col] = f.y + f.h + FRAME_GAP;
    }
    return Math.max(...bottom) - FRAME_GAP;
  };
  const want = opt.aspect ?? 1.6;
  const least = Math.max(1, opt.keep?.cols ?? 1);
  let best = least, bestOff = Infinity;
  for (let c = least; c <= Math.min(Math.max(order.length, least), 60); c++) {
    const off = Math.abs(Math.log((c * step) / run(c) / want));
    if (off >= bestOff) break; // it only gets wider from here
    [best, bestOff] = [c, off];
  }
  run(best);
  for (const f of order) {
    const p = opt.pinned?.get(f.id);
    if (p) [f.x, f.y, f.pinned] = [p.x, p.y, true];
  }
  frames.splice(0, frames.length, ...order); // the next "keep" goes by this order
  return best;
}

/** Apply the user's own card moves; what hangs on a card moves with it. */
function nudge(f: Frame, nudged?: Map<string, { x: number; y: number }>) {
  if (!nudged?.size) return;
  const total = new Map<string, { x: number; y: number }>();
  for (const c of f.cards) {
    const own = c.more ? undefined : nudged.get(c.id);
    const up = c.parent ? total.get(c.parent) : undefined;
    if (!own && !up) continue;
    const d = { x: (own?.x ?? 0) + (up?.x ?? 0), y: (own?.y ?? 0) + (up?.y ?? 0) };
    total.set(c.id, d);
    c.x += d.x;
    c.y += d.y;
  }
}
