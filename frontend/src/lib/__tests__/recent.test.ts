import { afterEach, expect, it, vi } from "vitest";
import { lastTarget, rememberTarget } from "../recent";

function stubStorage(initial: Record<string, string> = {}) {
  const m = new Map<string, string>(Object.entries(initial));
  vi.stubGlobal("localStorage", {
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => m.set(k, v),
    removeItem: (k: string) => m.delete(k),
  });
  return m;
}

afterEach(() => vi.unstubAllGlobals());

it("remembers the last target and reads it back", () => {
  stubStorage();
  rememberTarget("example.com");
  expect(lastTarget()).toBe("example.com");
});

it("trims whitespace and ignores an empty target", () => {
  stubStorage({ "ac.lastTarget": "kept.example" });
  rememberTarget("  spaced.example  ");
  expect(lastTarget()).toBe("spaced.example");
  rememberTarget("   ");
  expect(lastTarget()).toBe("spaced.example"); // blank never overwrites
});

it("returns empty string when nothing was stored", () => {
  stubStorage();
  expect(lastTarget()).toBe("");
});

it("never throws when storage is unavailable (private mode)", () => {
  vi.stubGlobal("localStorage", {
    getItem: () => {
      throw new Error("denied");
    },
    setItem: () => {
      throw new Error("denied");
    },
  });
  expect(() => rememberTarget("x.example")).not.toThrow();
  expect(lastTarget()).toBe("");
});
