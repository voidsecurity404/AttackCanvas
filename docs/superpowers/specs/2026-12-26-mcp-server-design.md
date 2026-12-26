# AttackCanvas MCP server — design

**Date:** 2026-12-26
**Status:** awaiting approval
**Module:** `attackcanvas`

## Intent and why

AttackCanvas already has three ways in: the GUI, the headless `reconcli`, and
the HTTP API the GUI speaks to. None of them lets an AI coding agent drive a
scan directly. The goal is a fourth front-end — a **Model Context Protocol
(MCP) server** — so agents such as Claude Code, Codex and OpenCode can start a
scan, watch it, and pull structured findings and reports as MCP tool calls,
without a human in the GUI.

Why it matters: it turns AttackCanvas into something an agent can *use* during
an engagement ("scan this host I'm authorized to test and summarize the
high-severity findings"), and it is a strong, visible portfolio piece — an
agent-native security tool.

## Goals

- An MCP server, spoken over **stdio**, that any MCP client can spawn.
- **Async** scanning: `start_scan` returns a `scan_id` at once; the agent polls
  status and pulls results when ready (scans take minutes).
- Reuse the *exact* scan engine the GUI and `reconcli` use
  (`sources.Build` → `core.Pipeline` → `graph.Delta`), so a finding looks the
  same everywhere and no detection logic is duplicated.
- Reuse the existing report formats (`report.{JSON,Markdown,CSV,SARIF,HTML}`),
  history/diff (`history.{Save,DiffAgainstPrevious}`), config, profiles, risk
  ranking, and the CI gate.
- Keep the safety model: active probing only when the caller explicitly
  asserts authorization; the scope guard always applies.

## Non-goals

- No new transports in v1 (no HTTP/SSE MCP). stdio only.
- No new detection capabilities — this is a front-end over the existing engine.
- No change to the GUI, the HTTP API, or `reconcli` behaviour (only a
  refactor that lifts shared code out of `reconcli`).
- Not a hosted/multi-tenant server; one local process per agent.

## Anti-goals (would make this a failure even if it "works")

- An agent silently running an **active** scan the user never authorized.
- Duplicating scan, report or gate logic so the MCP path can drift from the
  GUI/CLI path.
- Blocking the agent for minutes on a single tool call.
- Bloating the MCP binary with the embedded Svelte UI (it needs none of it).

## Constraints

- Go 1.26 module `attackcanvas`. One new dependency allowed:
  `github.com/modelcontextprotocol/go-sdk` (v1.9.1, stable).
- `scan.ConfigureThrottle` and the shared `baseTransport` are process-global:
  two scans with different rate limits would race. → scans run **one at a
  time** (see Concurrency).
- Config, history and the CVE store live in the shared app data dir
  (`config.Dir()`), so the MCP server, GUI and `reconcli` all see the same
  saved scans and settings.

## Approaches considered

1. **In-process stdio server driving the pipeline directly (chosen).**
   A new binary that builds `sources.Build(...)` and runs `core.Pipeline`
   itself, with its own `Emitter` feeding a scan registry. Official go-sdk for
   the protocol. Full structured data, true async, no GUI coupling, one
   maintained dependency.
2. **Thin MCP wrapper that shells out to `reconcli` (rejected).**
   Simplest to start, but it would parse `reconcli`'s human/stderr output,
   duplicate its flag logic, and can't expose live progress or structured
   findings cleanly. Fragile and a dead end.
3. **MCP server over HTTP talking to the already-running GUI server on :8081
   (rejected).** Couples the MCP server to a running GUI instance and its
   SSE/event model, which is delta-streaming, not request/response tool calls.
   Agents expect to spawn a stdio process, not depend on a separate service.

**Chosen:** approach 1, with the official SDK (decided with the user).

## Architecture

### New binary: `cmd/mcp` → `attackcanvas-mcp`

A separate binary under `cmd/`, mirroring `cmd/reconcli`. Rationale: it needs
none of the embedded frontend (`main.go`'s `//go:embed frontend/dist`), so a
separate binary stays small and has no UI build dependency. *(Builder's call —
flagged for confirmation; the alternative is an `attackcanvas mcp` subcommand
of the main binary.)*

`make mcp` builds it; a Makefile target and a `build/bin/attackcanvas-mcp`
output, parallel to `cli`.

### Scan registry

A `registry` struct (its own small package, `internal/mcpscan`, or inside
`cmd/mcp`) holding `scan_id → *scanState`:

```
type scanState struct {
    id        string          // short random id
    target    string          // normalized label (domain or IP)
    active    bool            // active vs passive
    status    string          // "queued" | "running" | "done" | "error" | "cancelled"
    started   time.Time
    progress  core.Progress   // latest progress event
    graph     *graph.Graph    // live graph, snapshotted on read
    err       string
    cancel    context.CancelFunc
}
```

The registry implements `core.Emitter` per scan (delta/log/progress callbacks
just update `scanState`). Results are snapshotted (`graph.Snapshot()`) on
demand for `get_findings`/`report`.

### Running a scan

A `runner` mirrors the body of `app.startScan` / `reconcli`'s loop, minus the
GUI event publishing:

1. `core.ParseTarget`, validate, reject the demo target.
2. `cfg.WithProfile(profile)`; `ctx = scan.WithOrigin(ctx, cfg.OriginIPs)`;
   apply `cfg.ScanTimeoutMin` budget.
3. `sources.Build(cfg, authorized, cveStore)` — `authorized` gates active.
4. `core.NewPipeline(emitter, g, sources...)`, `SetScope(core.NewScope(...))`,
   `pipe.Run(ctx, t)` in a goroutine.
5. On completion: `history.DiffAgainstPrevious` then `history.Save` (partial
   scans marked, never a diff baseline) — same rule as the GUI/CLI.

The runner takes an **injectable source-builder** (like `app.buildSources`) so
tests swap in instant stub sources.

### Concurrency

One scan runs at a time (the throttle/transport are global). `start_scan`
enqueues; if one is already running the new scan's status is `queued` and it
starts when the current one finishes. `scan_status` reports `queued`/`running`.
A simple FIFO queue inside the registry. This matches the GUI's "one running
scan" rule and the existing project-queue concept.

### Shared gate package

Lift `evaluateGate`, `gateHit`, `severityRank`, `describeHit` from
`cmd/reconcli/gate.go` into **`internal/gate`**. `reconcli` imports it (no
behaviour change; its tests move or re-point). The MCP `gate` tool calls the
same function.

## MCP tools

All tool outputs are structured JSON (plus a short human summary in the text
content). Output language follows `ATTACKCANVAS_LANG`/locale like the CLI.

| Tool | Args | Returns |
|------|------|---------|
| `start_scan` | `target` (string), `profile` (quick\|standard\|full, default standard), `authorized` (bool, default false), `extra_scope` (string[], optional) | `scan_id`, `status`, `target`, `active` |
| `scan_status` | `scan_id` | `status`, `phase`, `done`/`total`, live `nodes`/`edges`/`findings` counts, `elapsed` |
| `get_findings` | `scan_id` | structured findings (`insight.Finding`: severity, title, host, evidence, references) + risk ranking (`risk.Rank`) + node/edge totals |
| `report` | `scan_id`, `format` (json\|md\|sarif\|csv\|html) | report document as text |
| `gate` | `scan_id`, `fail_on` (low\|medium\|high\|critical), `new_only` (bool) | `passed` (bool), list of hits ≥ threshold (KEV always critical) |
| `diff` | `target` | added/removed nodes vs the last saved scan (`history.DiffAgainstPrevious`) |
| `list_scans` | — | in-memory scans (id/target/status) + saved history targets |
| `cancel_scan` | `scan_id` | `status` after cancel |

### Authorization model (the safety-critical decision)

`start_scan` with `authorized: false` (the default) runs **passive OSINT only**
— it never touches the target with active probes. Active probing
(nmap/port-scan/HTTP/fuzz/injection/…) runs **only** when the caller passes
`authorized: true`, which maps to the pipeline's `consent` flag.

Decided: `start_scan` without `authorized: true` always runs a **passive**
scan. There is also an explicit `active` arg (default false). If the caller
asks for active work (`active: true`) **without** `authorized: true`, the
server **returns an error** telling the agent that active scanning requires
`authorized: true` — an autonomous agent can never launch active probes by
accident, matching the GUI's consent gate. The scope guard (`cfg.ScopeStrict`)
applies in all cases.

## Config for the three clients

Ship copy-paste config + a README section:

- **Claude Code** — `.mcp.json` / `claude mcp add`:
  `{ "mcpServers": { "attackcanvas": { "command": "attackcanvas-mcp" } } }`
- **Codex** — `~/.codex/config.toml` `[mcp_servers.attackcanvas]` with
  `command = "attackcanvas-mcp"`.
- **OpenCode** — `opencode.json` `mcp` block, `type: "local"`,
  `command: ["attackcanvas-mcp"]`.

## Testing

- **Unit:** each tool handler with a fake registry/runner using instant stub
  sources (reuse the `buildSources` injection pattern). Assert arg validation,
  the authorized→active mapping, status transitions, and that passive never
  includes active sources.
- **Integration:** drive the real server through the go-sdk's **in-memory
  transport**: `start_scan` (stub sources) → poll `scan_status` to `done` →
  `get_findings`/`report`/`gate` and assert the structured output.
- **Refactor safety:** `internal/gate` keeps `reconcli`'s existing gate tests
  (moved/re-pointed), proving no behaviour change.
- Full gate as today: `go vet ./...`, `go test ./...`, frontend build + tests.

## Left to the builder

- Exact JSON schemas / enum validation for each tool's args.
- Precise `status`/`phase` enums and the shape of the live-counts object.
- Report size handling (truncation or a note when an HTML report is large).
- Whether the registry lives in `internal/mcpscan` or stays in `cmd/mcp`
  (builder's call based on what the tests need to import).

## Rollout

New binary + new `internal/gate` package + Makefile target + README section.
No change to GUI/API/`reconcli` behaviour. Lands on a feature branch with its
own PR, gate green, same as PR #8.
