/// <reference types="vite/client" />
import { afterEach, describe, expect, it } from "vitest";
import { EN } from "../en";
import { detectLang, setLang, tr } from "../lang";

const CYR = /[А-Яа-яЁё]/;
const all = import.meta.glob("../../**/*.{ts,svelte}", { query: "?raw", import: "default", eager: true }) as Record<string, string>;

const stripComments = (s: string) =>
  s.replace(/<!--[\s\S]*?-->/g, "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[\s;{}])\/\/.*$/gm, "$1");

const CALL = /\btr\(\s*("(?:[^"\\]|\\.)*")/g;

describe("translations", () => {
  const files = Object.entries(all)
    .filter(([p]) => !p.includes("__tests__") && !p.startsWith("./") && !/\/(en|lang)\.ts$/.test(p))
    .map(([p, s]) => ({ p, s: stripComments(s) }));

  it("sees the sources", () => expect(files.length).toBeGreaterThan(15));

  it("every tr() key has an English text", () => {
    const missing = files.flatMap(({ p, s }) =>
      [...s.matchAll(CALL)].map((m) => JSON.parse(m[1]) as string).filter((k) => CYR.test(k) && !(k in EN)).map((k) => `${p}: ${k}`));
    expect(missing).toEqual([]);
  });

  it("no user-visible Russian text bypasses tr()", () => {
    const raw = files.flatMap(({ p, s }) =>
      s.replace(CALL, "").split("\n").filter((l) => CYR.test(l)).map((l) => `${p}: ${l.trim().slice(0, 120)}`));
    expect(raw).toEqual([]);
  });

  it("no English text is left in Russian and placeholders match", () => {
    const ph = (s: string) => (s.match(/\{\d+\}/g) ?? []).sort().join();
    const bad = Object.entries(EN).filter(([k, v]) => CYR.test(v) || !v.trim() || ph(k) !== ph(v)).map(([k]) => k);
    expect(bad).toEqual([]);
  });
});

describe("tr", () => {
  afterEach(() => setLang("ru"));
  it("translates, fills placeholders once, falls back to the key", () => {
    expect(tr("{0} скачан", "a{0}b")).toBe("a{0}b скачан");
    setLang("en");
    expect(tr("{0} скачан", "x.pdf")).toBe("x.pdf downloaded");
    expect(tr("нет такого ключа")).toBe("нет такого ключа");
  });
  it("detects the language", () => {
    expect(detectLang("ru", "en-US")).toBe("ru");
    expect(detectLang(null, "ru-RU")).toBe("ru");
    expect(detectLang("xx", "uz-UZ")).toBe("en");
    expect(detectLang(null, undefined)).toBe("en");
  });
});
