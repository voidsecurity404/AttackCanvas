// Remembers the last target the user scanned, so reopening the tool prefills
// the input instead of making them retype it. Mirrors the persistence pattern
// in theme.ts / lang.ts (localStorage, tolerant of private mode).
const KEY = "ac.lastTarget";

export function rememberTarget(target: string): void {
  const t = target.trim();
  if (!t) return;
  try {
    localStorage.setItem(KEY, t);
  } catch {
    // private mode / storage disabled — the choice just won't persist.
  }
}

export function lastTarget(): string {
  try {
    return localStorage.getItem(KEY) ?? "";
  } catch {
    return "";
  }
}
