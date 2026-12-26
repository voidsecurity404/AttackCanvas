// Starting and stopping a scan.
import { tr } from "./lang";
import { app, errMsg } from "./state.svelte";
import { CancelScan, StartScan, Status } from "./api";
import { rememberTarget } from "./recent";

// The graph on screen is only cleared once the server ACCEPTED the scan: its
// scan:start event does the reset (it always precedes the scan's deltas).
// Resetting here first wiped the open graph when the target was rejected
// ("foo", "!!!") — while the server still held it for exports and notes.
export async function startScan(consent: boolean) {
  const target = app.target.trim();
  if (app.running || !target) return;
  app.error = "";
  app.running = true; // blocks a second click while the request is in flight
  app.cancelling = false;
  try {
    await StartScan(target, consent, app.profile);
    rememberTarget(target); // accepted target: prefill it next time the tool opens
    if (app.mode === "overview" && app.liveCounts.nodes === 0) app.mode = "graph"; // watch it grow
  } catch (e) {
    app.error = errMsg(e);
    // Another tab or the monitor may have started a scan meanwhile.
    app.running = await Status().then((s) => s.running).catch(() => false);
  }
}

// Cancelling is asynchronous: sources stop at their next check. The UI stays
// in "stopping" until the server's final progress event (or, as a fallback,
// /api/status) says the scan is over — flipping to idle immediately let the
// user start a new scan that the server rejected as "already running".
export async function cancelScan() {
  if (app.cancelling) return;
  app.cancelling = true;
  try {
    await CancelScan();
  } catch (e) {
    app.flash(tr("❌ Не удалось остановить: {0}", errMsg(e)));
  }
  // The end normally arrives as an event; this covers a lost connection. The
  // button must not offer "stop" again while the server is still stopping.
  const until = Date.now() + 120_000;
  while (app.cancelling && Date.now() < until) {
    await new Promise((r) => setTimeout(r, 1000));
    try {
      if (!(await Status()).running) {
        app.running = false;
        app.cancelling = false;
      }
    } catch {
      /* server unreachable: keep waiting until the deadline */
    }
  }
  app.cancelling = false;
}
