// The graph itself, without any drawing: nodes, edges and who is next to whom.
import type { graph } from "./models";

/** A connection summary surfaced to the detail panel. */
export interface Neighbor {
  id: string;
  type: string;
  label: string;
  rel: string;
  dir: "out" | "in";
}

export class GraphStore {
  readonly nodes = new Map<string, graph.Node>();
  readonly edges = new Map<string, graph.Edge>();
  /** Edge ids touching a node. */
  private touch = new Map<string, Set<string>>();
  /** Edges whose endpoint has not arrived yet; retried on every apply(). */
  private waiting = new Map<string, graph.Edge>();

  /** Merge a delta. Never throws: a malformed element is skipped, not the rest. */
  apply(delta: graph.Delta | null | undefined): boolean {
    let changed = false;
    for (const n of delta?.nodes ?? []) {
      if (!n?.id) continue;
      const old = this.nodes.get(n.id);
      this.nodes.set(n.id, { ...n, label: n.label || old?.label || n.id });
      changed = true;
    }
    for (const e of delta?.edges ?? []) {
      if (e?.id && e.source && e.target && e.source !== e.target && !this.edges.has(e.id)) this.waiting.set(e.id, e);
    }
    for (const [id, e] of this.waiting) {
      if (!this.nodes.has(e.source) || !this.nodes.has(e.target)) continue;
      this.waiting.delete(id);
      this.edges.set(id, e);
      this.link(e.source, id);
      this.link(e.target, id);
      changed = true;
    }
    return changed;
  }

  private link(node: string, edge: string) {
    const s = this.touch.get(node);
    if (s) s.add(edge);
    else this.touch.set(node, new Set([edge]));
  }

  /** Make the store equal to a full server snapshot. */
  sync(snap: graph.Delta | null | undefined) {
    this.clear();
    this.apply(snap);
  }

  clear() {
    this.nodes.clear();
    this.edges.clear();
    this.touch.clear();
    this.waiting.clear();
  }

  edgesOf(id: string): graph.Edge[] {
    return [...(this.touch.get(id) ?? [])].map((e) => this.edges.get(e)!);
  }

  /** The edge between two nodes, in either direction. */
  between(a: string, b: string): graph.Edge | undefined {
    return this.edgesOf(a).find((e) => e.source === b || e.target === b);
  }

  neighborsOf(id: string): Neighbor[] {
    const out = this.edgesOf(id).map((e): Neighbor => {
      const isOut = e.source === id;
      const other = this.nodes.get(isOut ? e.target : e.source)!;
      return { id: other.id, type: other.type, label: other.label, rel: e.label, dir: isOut ? "out" : "in" };
    });
    return out.sort((a, b) => a.rel.localeCompare(b.rel) || a.label.localeCompare(b.label));
  }
}
