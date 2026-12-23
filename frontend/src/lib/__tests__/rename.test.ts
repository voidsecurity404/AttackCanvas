import { expect, it, vi } from "vitest";
import { readStored } from "../lang";

it("moves what was stored under the old name of the program", () => {
  const m = new Map<string, string>([["osint-forge.lang", "ru"], ["osint-forge.x", "old"], ["attackcanvas.x", "new"]]);
  vi.stubGlobal("localStorage", {
    getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => m.set(k, v), removeItem: (k: string) => m.delete(k),
  });
  expect([readStored("lang"), readStored("lang"), readStored("x"), readStored("y")]).toEqual(["ru", "ru", "new", null]);
  expect([...m.keys()].sort()).toEqual(["attackcanvas.lang", "attackcanvas.x"]);
});
