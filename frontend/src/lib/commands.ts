// Matching for the command palette (Ctrl+K). Pure, so it is unit-tested.
export interface Command { id: string; title: string; hint?: string; keywords?: string; run: () => void }

/** Lower is better; null = no match. Every word of the query must occur. */
export function matchScore(query: string, c: Pick<Command, "title" | "keywords">): number | null {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return 0;
  const title = c.title.toLowerCase();
  const rest = (c.keywords ?? "").toLowerCase();
  let score = 0;
  for (const w of words) {
    const at = title.indexOf(w);
    if (at === 0) score += 0;
    else if (at > 0) score += /[\s./:-]/.test(title[at - 1]) ? 1 : 2;
    else if (rest.includes(w)) score += 3;
    else return null;
  }
  return score;
}

export function rankCommands<T extends Pick<Command, "title" | "keywords">>(query: string, items: T[], limit = 40): T[] {
  return items
    .map((c, i) => ({ c, i, s: matchScore(query, c) }))
    .filter((x): x is { c: T; i: number; s: number } => x.s !== null)
    .sort((a, b) => a.s - b.s || a.i - b.i)
    .slice(0, limit)
    .map((x) => x.c);
}

/** A key pressed while typing in a field must not trigger a shortcut. */
export function isTyping(t: EventTarget | null): boolean {
  const el = t as HTMLElement | null;
  if (!el || typeof el.tagName !== "string") return false;
  if (el.tagName === "INPUT") return !["checkbox", "radio", "button"].includes((el as HTMLInputElement).type);
  return el.tagName === "TEXTAREA" || el.tagName === "SELECT" || !!el.isContentEditable;
}
