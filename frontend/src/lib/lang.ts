// UI language. Source strings are Russian and double as dictionary keys
// (gettext style): tr("Холст") → "Canvas" in English, unchanged in Russian.
//
// The language is fixed for the life of the page — switching reloads it — so
// module-level constants may call tr() too.
import { EN } from "./en";

export type Lang = "ru" | "en";
export const LANGS: Lang[] = ["en", "ru"];
/** Each language in its own words, whatever the UI language is. */
export const LANG_NAME: Record<Lang, string> = { en: "English", ru: "Русский" };
const KEY = "lang";

/** What this browser stored. The program was called osint-forge before: a value
 *  saved under that name moves to the new one. May throw when storage is off. */
export function readStored(key: string): string | null {
  const now = "attackcanvas." + key, before = "osint-forge." + key;
  const old = localStorage.getItem(before);
  if (old !== null) {
    if (localStorage.getItem(now) === null) localStorage.setItem(now, old);
    localStorage.removeItem(before);
  }
  return localStorage.getItem(now);
}

/** Stored choice, else the browser's language (Russian only for ru-*). */
export function detectLang(stored: string | null, browser: string | undefined): Lang {
  if (stored === "ru" || stored === "en") return stored;
  return (browser ?? "").toLowerCase().startsWith("ru") ? "ru" : "en";
}

function read(): Lang {
  try {
    return detectLang(readStored(KEY), navigator.language);
  } catch {
    return "ru"; // no browser (unit tests) or storage disabled
  }
}

export let lang: Lang = typeof localStorage === "undefined" ? "ru" : read();

/** For tests; the app switches with storeLang() and a reload. */
export function setLang(l: Lang) {
  lang = l;
}

export function storeLang(l: Lang) {
  try {
    localStorage.setItem("attackcanvas." + KEY, l);
  } catch {
    /* private mode: the choice lasts until the reload */
  }
}

/** Translate a source string and fill {0}, {1}… */
export function tr(key: string, ...args: unknown[]): string {
  const s = lang === "en" ? (EN[key] ?? key) : key;
  // One pass over the template: an argument containing "{1}" is not re-expanded.
  return args.length ? s.replace(/\{(\d+)\}/g, (m, i) => (Number(i) < args.length ? String(args[Number(i)]) : m)) : s;
}
