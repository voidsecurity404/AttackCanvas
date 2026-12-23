// The browser client: requests, errors and the event stream.
import { beforeEach, describe, expect, it, vi } from "vitest";

class FakeStream {
  static last: FakeStream;
  onopen: (() => void) | null = null;
  on: Record<string, ((e: { data: string }) => void)[]> = {};
  constructor(readonly url: string) { FakeStream.last = this; }
  addEventListener(n: string, f: (e: { data: string }) => void) { (this.on[n] ??= []).push(f); }
  send(n: string, data: string) { this.on[n]?.forEach((f) => f({ data })); }
}
vi.stubGlobal("EventSource", FakeStream);

import { ApiError, EventsOn, HistoryDelete, NotesLoad, OnReconnect, SaveConfig, StartScan } from "../api";

let answer: () => Response;
const calls: [string, RequestInit][] = [];
beforeEach(() => {
  calls.length = 0;
  vi.stubGlobal("fetch", async (u: string, o: RequestInit) => (calls.push([u, o]), answer()));
});

describe("requests", () => {
  it("sends JSON and escapes what goes into the address", async () => {
    answer = () => new Response('{"ok":true}');
    await StartScan("a.test", true, "quick");
    expect(JSON.parse(String(calls[0][1].body))).toMatchObject({ target: "a.test", consent: true, profile: "quick" });
    await NotesLoad("a&b=c d");
    await HistoryDelete("2001:db8::1/x", "1");
    expect(calls.slice(1).map((c) => c[0])).toEqual(["/api/notes?target=a%26b%3Dc%20d", "/api/history/2001%3Adb8%3A%3A1%2Fx/1"]);
    expect(calls[1][1].body).toBeUndefined();
  });

  it("reports the server's reason and status", async () => {
    answer = () => new Response('{"error":"busy"}', { status: 409 });
    await expect(SaveConfig({} as any)).rejects.toMatchObject({ message: "busy", status: 409 });
    answer = () => new Response("<h1>Bad gateway</h1>", { status: 502 });
    await expect(SaveConfig({} as any)).rejects.toBeInstanceOf(ApiError);
    answer = () => new Response("", { status: 500, statusText: "Internal" });
    await expect(SaveConfig({} as any)).rejects.toThrow("Internal");
    answer = () => new Response("");
    expect(await SaveConfig({} as any)).toBeNull();
  });
});

it("one broken event stops nothing; a reconnect asks for a resync", () => {
  const got: unknown[] = [];
  const quiet = vi.spyOn(console, "error").mockImplementation(() => {});
  const off = EventsOn("scan:log", (d) => got.push(d));
  EventsOn("scan:delta", (d) => got.push(d));
  const s = FakeStream.last;
  s.send("scan:log", "{broken");
  s.send("scan:log", "1");
  s.send("scan:delta", "2");
  off();
  s.send("scan:log", "3");
  expect(got).toEqual([1, 2]);
  expect(quiet).toHaveBeenCalledTimes(1);
  const again = vi.fn();
  OnReconnect(again);
  s.onopen!();
  expect(again).not.toHaveBeenCalled();
  s.onopen!();
  expect(again).toHaveBeenCalledTimes(1);
});
