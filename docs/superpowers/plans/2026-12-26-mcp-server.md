# AttackCanvas MCP server — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `attackcanvas-mcp`, a stdio MCP server that lets AI coding agents (Claude Code, Codex, OpenCode) run AttackCanvas scans asynchronously and pull structured findings and reports.

**Architecture:** A new `cmd/mcp` binary builds `sources.Build → core.Pipeline` directly (like `reconcli`), feeding an in-process scan **registry** that tracks `scan_id → state+graph` and runs scans one at a time. The official Go MCP SDK exposes eight typed tools over stdio. The CI-gate logic moves from `cmd/reconcli` into a shared `internal/gate` package reused by both.

**Tech Stack:** Go 1.26; `github.com/modelcontextprotocol/go-sdk/mcp` (pin **v1.9.1**); existing `internal/{core,graph,config,sources,insight,risk,report,history,cve}`.

**Spec:** `docs/superpowers/specs/2026-12-26-mcp-server-design.md`

## Global Constraints

- Module `attackcanvas`, Go 1.26. One new dependency only: `github.com/modelcontextprotocol/go-sdk` at **v1.9.1** (exact pin in go.mod).
- No behaviour change to the GUI, HTTP API, or `reconcli`. The only `reconcli` change is importing the lifted `internal/gate`.
- Active probing runs **only** when the caller passes `authorized: true`. `active: true` without `authorized: true` is an error. Scope guard (`cfg.ScopeStrict`) always applies.
- Scans run **one at a time** (global throttle/transport); extra `start_scan` calls queue.
- Attribution on commits: `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.
- Full gate must stay green: `go vet ./...`, `go test ./...`, `cd frontend && npm run build && npm test`.

## Review Focus

- **Active without authorization** → `start_scan` must error, never start active probes. (Task 3)
- **Unknown `scan_id`** on status/findings/report/gate/cancel → clear error, no panic/nil-deref. (Tasks 3–5)
- **Invalid or empty target** → `start_scan` returns the same validation error `reconcli` gives, no crash. (Task 3)
- **Unsupported `report` format** → error naming the valid formats (json/md/sarif/csv/html). (Task 4)
- **Invalid `gate` `fail_on`** → error naming valid severities (low/medium/high/critical). (Task 5)

---

### Task 1: Lift the CI gate into `internal/gate`

**Files:**
- Create: `internal/gate/gate.go`
- Create: `internal/gate/gate_test.go` (move/re-point from `cmd/reconcli/gate_test.go`)
- Modify: `cmd/reconcli/gate.go` (remove lifted funcs, call `gate.*`), `cmd/reconcli/main.go` (use `gate.SeverityRank` for `-fail-on` validation)

**Interfaces:**
- Produces:
  - `type Hit struct { Target, Severity, Label string; KEV bool }`
  - `func SeverityRank(sev string) int` (info=1…critical=5; unknown=0)
  - `func Evaluate(target string, d graph.Delta, threshold string, onlyIDs map[string]bool) []Hit`
  - `func Describe(h Hit) string`

- [ ] **Step 1: Write failing tests** in `internal/gate/gate_test.go`: port the existing gate tests. Assert `Evaluate` returns a Hit for a `high` finding node when threshold is `medium`; returns none when threshold is `critical`; a KEV CVE node counts as critical regardless of its own severity; `onlyIDs` non-nil filters to those ids; `SeverityRank("bogus")==0` and `SeverityRank("critical")==5`.
- [ ] **Step 2: Run** `go test ./internal/gate/` — expect FAIL (package/functions missing).
- [ ] **Step 3: Implement** `internal/gate/gate.go` by moving `gateHit`→`Hit`, `severityRank`→`SeverityRank` (as a func over an unexported map), `evaluateGate`→`Evaluate`, `describeHit`→`Describe` verbatim from `cmd/reconcli/gate.go`.
- [ ] **Step 4: Re-point `reconcli`** — in `cmd/reconcli/gate.go` delete the moved symbols (keep `outPath`); replace uses with `gate.Evaluate`/`gate.Describe`; in `main.go` replace `severityRank[...]` with `gate.SeverityRank(...)` and `[]gateHit`/`evaluateGate` with `[]gate.Hit`/`gate.Evaluate`. Delete `cmd/reconcli/gate_test.go` (its cases now live in `internal/gate`).
- [ ] **Step 5: Run** `go test ./... && go vet ./...` — expect PASS (reconcli unchanged in behaviour).
- [ ] **Step 6: Commit** `refactor: lift the CI gate into a shared internal/gate package`.

---

### Task 2: Scan registry and runner (`internal/mcpscan`)

**Files:**
- Create: `internal/mcpscan/registry.go`
- Create: `internal/mcpscan/registry_test.go`

**Interfaces:**
- Consumes: `config.Config`, `*cve.Store`, `sources.Build`, `core.NewPipeline`, `core.NewScope`, `core.ParseTarget`, `graph.New/Snapshot`, `scan.WithOrigin`, `history.{DiffAgainstPrevious,Save}`.
- Produces:
  - `type Status string` with consts `Queued, Running, Done, Errored, Cancelled` ("queued"/"running"/"done"/"error"/"cancelled")
  - `type State struct { ID, Target string; Active bool; Status Status; Err string; Progress core.Progress; StartedAt time.Time }`
  - `type BuildFunc func(cfg config.Config, active bool, store *cve.Store) []core.Source`
  - `func New(cfg config.Config, store *cve.Store, build BuildFunc) *Registry` (nil `build` ⇒ `sources.Build`)
  - `func (r *Registry) Start(target, profile string, active bool, extraScope []string) (id string, err error)`
  - `func (r *Registry) Status(id string) (State, bool)`
  - `func (r *Registry) Snapshot(id string) (graph.Delta, bool)`
  - `func (r *Registry) Cancel(id string) (State, bool)`
  - `func (r *Registry) List() []State`
  - `func (r *Registry) Close()` (stops the worker)

Design notes for the implementer: one background worker goroutine consumes a FIFO channel of ids so scans run serially; `Start` validates the target (reuse `reconcli`'s message for an invalid/empty target and reject `demo.Target`), applies `cfg.WithProfile`, creates `State{Status:Queued}`, enqueues, returns the id. The per-scan graph is held in an unexported field of the scan record (not in `State`). A per-scan emitter implements `core.Emitter` (EmitDelta/EmitLog no-ops) and `core.ProgressEmitter` (EmitProgress updates `State.Progress`; `Finished` flips status to Done). On completion run `history.DiffAgainstPrevious` then `history.Save` (mark partial when `ctx.Err()!=nil`). `Snapshot` returns `g.Snapshot()` for the record. Guard all shared maps with a mutex.

- [ ] **Step 1: Write failing tests** in `registry_test.go` using a stub `BuildFunc` returning instant stub sources (a stub `core.Source`: `Name()` returns a unique string; `Run` optionally calls `c.Finding("high","stub-1","Stub finding","",c.HostID(target))` + `c.Flush()`):
  - `TestStartReturnsIDAndReachesDone`: `Start("example.com","standard",false,nil)` returns a non-empty id; poll `Status` until `Done` (short timeout); `Snapshot` is non-empty when the stub emits a finding.
  - `TestInvalidTargetRejected`: `Start("", ...)` returns an error and no id.
  - `TestScansRunSerially`: two `Start` calls; at no observed moment are two records `Running` at once (stub source blocks on a channel the test releases).
  - `TestUnknownIDReturnsFalse`: `Status`/`Snapshot`/`Cancel` on a bogus id return `ok==false`.
  - `TestCancelStopsScan`: a blocking stub; `Cancel` moves the record to `Cancelled`.
- [ ] **Step 2: Run** `go test ./internal/mcpscan/` — expect FAIL.
- [ ] **Step 3: Implement** `registry.go` per the interface and design notes.
- [ ] **Step 4: Run** `go test ./internal/mcpscan/ -race` — expect PASS.
- [ ] **Step 5: Commit** `feat: add the MCP scan registry and serial runner`.

---

### Task 3: MCP server + scan-control tools (`start_scan`, `scan_status`, `cancel_scan`)

**Files:**
- Create: `cmd/mcp/main.go`, `cmd/mcp/server.go`, `cmd/mcp/tools_scan.go`
- Create: `cmd/mcp/server_test.go`
- Modify: `go.mod`/`go.sum` (add the SDK)

**Interfaces:**
- Consumes: `internal/mcpscan`, `github.com/modelcontextprotocol/go-sdk/mcp`.
- Produces:
  - `func newServer(reg *mcpscan.Registry) *mcp.Server` — registers all tools (this task: the three below).
  - Arg/result structs (json + jsonschema tags):
    - `StartScanInput{ Target string; Profile string; Active bool; Authorized bool; ExtraScope []string }`
    - `StartScanOutput{ ScanID, Status, Target string; Active bool }`
    - `StatusInput{ ScanID string }`
    - `StatusOutput{ Status, Phase string; Done, Total, Nodes, Edges int; ElapsedSec float64 }`
    - `CancelInput{ ScanID string }` / `CancelOutput{ Status string }`

Handler signature (SDK v1.9.1): `func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error)`. Register with `mcp.AddTool(s, &mcp.Tool{Name:..., Description:...}, handler)`. Return a short human line in `Content: []mcp.Content{&mcp.TextContent{Text: ...}}` plus the typed `Out`. `main.go`: `cfg,_ := config.Load()`; open the CVE store best-effort (`cve.Open(cve.DefaultPath())`); `reg := mcpscan.New(cfg, store, nil)`; `newServer(reg).Run(ctx, &mcp.StdioTransport{})`.

- [ ] **Step 1: Write failing tests** in `server_test.go` driving `newServer` over `mcp.NewInMemoryTransports()` with a registry built from stub sources (reuse Task 2's stub):
  - `TestStartScanPassive`: call `start_scan` `{target:"example.com"}`; output has a `ScanID`, `Status` in {queued,running,done}, `Active==false`.
  - `TestActiveWithoutAuthorizationErrors`: `start_scan` `{target,active:true}` (no `authorized`) → tool returns an error whose text mentions `authorized`. (Review Focus)
  - `TestActiveWithAuthorization`: `{target,active:true,authorized:true}` → `Active==true`, no error.
  - `TestInvalidTargetErrors`: `{target:""}` → error. (Review Focus)
  - `TestScanStatusReachesDone`: start, then poll `scan_status` to `done`.
  - `TestStatusUnknownIDErrors` / `TestCancelUnknownIDErrors`: bogus id → error, no panic. (Review Focus)
- [ ] **Step 2: Run** `go test ./cmd/mcp/` — expect FAIL (compile/undefined).
- [ ] **Step 3: Add the dependency** — `go get github.com/modelcontextprotocol/go-sdk@v1.9.1 && go mod tidy`.
- [ ] **Step 4: Implement** `server.go` (`newServer` + registration), `tools_scan.go` (the three handlers; `start_scan` enforces the active/authorized rule before `reg.Start`), and `main.go`.
- [ ] **Step 5: Run** `go test ./cmd/mcp/ && go vet ./...` — expect PASS.
- [ ] **Step 6: Commit** `feat: MCP server with start_scan, scan_status and cancel_scan`.

---

### Task 4: Result tools (`get_findings`, `report`)

**Files:**
- Create: `cmd/mcp/tools_result.go`
- Modify: `cmd/mcp/server.go` (register the two), `cmd/mcp/server_test.go`

**Interfaces:**
- Consumes: `registry.Snapshot`, `insight.Findings`, `insight.Summarize`, `risk.Rank`, `report.{JSON,Markdown,SARIF,CSV,HTML}`.
- Produces:
  - `FindingsInput{ ScanID string }`
  - `FindingsOutput{ Findings []insight.Finding; Risk []risk.HostRisk; Nodes, Edges int; Complete bool }`
  - `ReportInput{ ScanID, Format string }` / `ReportOutput{ Format, Report string }`

Notes: `get_findings` on a still-running scan returns the current partial snapshot with `Complete:false` (not an error). `report` maps `format` → the matching `report.*` call (`JSON`→string(bytes); `md`/`html` take `(d, target, lang)`; `csv`/`sarif` return bytes+err); an unknown format is an error naming the valid set. `lang` from `i18n.FromEnv()`.

- [ ] **Step 1: Write failing tests** (stub source emits one `high` finding):
  - `TestGetFindingsReturnsFinding`: after a scan reaches `done`, `get_findings` returns ≥1 finding with `Severity=="high"` and `Complete==true`.
  - `TestGetFindingsUnknownIDErrors`. (Review Focus)
  - `TestReportJSONAndSARIF`: `report {format:"json"}` and `{format:"sarif"}` return non-empty text that parses as JSON.
  - `TestReportUnknownFormatErrors`: `{format:"pdf"}` → error naming valid formats. (Review Focus)
- [ ] **Step 2: Run** `go test ./cmd/mcp/` — expect FAIL.
- [ ] **Step 3: Implement** `tools_result.go` and register both.
- [ ] **Step 4: Run** `go test ./cmd/mcp/` — expect PASS.
- [ ] **Step 5: Commit** `feat: MCP get_findings and report tools`.

---

### Task 5: History & CI tools (`gate`, `diff`, `list_scans`)

**Files:**
- Create: `cmd/mcp/tools_history.go`
- Modify: `cmd/mcp/server.go` (register the three), `cmd/mcp/server_test.go`

**Interfaces:**
- Consumes: `internal/gate` (Task 1), `history.{DiffAgainstPrevious,Targets}`, `registry.{Snapshot,List}`, `gate.SeverityRank`.
- Produces:
  - `GateInput{ ScanID, FailOn string; NewOnly bool }` / `GateOutput{ Passed bool; Hits []gate.Hit }`
  - `DiffInput{ Target string }` / `DiffOutput{ HasPrevious bool; Added, Removed []NodeBrief }` where `NodeBrief{ Type, Label string }`
  - `ListScansOutput{ Active []mcpscan.State; History []history.TargetSummary }`

Notes: `gate` validates `fail_on` with `gate.SeverityRank` (0 ⇒ error naming valid severities); `new_only` builds `onlyIDs` from `history.DiffAgainstPrevious(target, snapshot).Added`; `Passed = len(Hits)==0`. `diff` maps `history.Diff.{Added,Removed}` into `NodeBrief`. `list_scans` combines `reg.List()` and `history.Targets()`.

- [ ] **Step 1: Write failing tests:**
  - `TestGateFailsOnHighFinding`: scan with a `high` finding, `gate {fail_on:"medium"}` → `Passed==false`, one Hit; `{fail_on:"critical"}` → `Passed==true`.
  - `TestGateInvalidSeverityErrors`: `{fail_on:"bogus"}` → error. (Review Focus)
  - `TestDiffNoPrevious`: `diff` for a never-scanned target → `HasPrevious==false`.
  - `TestListScansIncludesActive`: after a `start_scan`, `list_scans` lists that scan's id.
- [ ] **Step 2: Run** `go test ./cmd/mcp/` — expect FAIL.
- [ ] **Step 3: Implement** `tools_history.go` and register the three.
- [ ] **Step 4: Run** `go test ./... -race && go vet ./...` — expect PASS.
- [ ] **Step 5: Commit** `feat: MCP gate, diff and list_scans tools`.

---

### Task 6: Build target, docs, and client configs

**Files:**
- Modify: `Makefile` (add `mcp` target + include in `build`)
- Modify: `README.md` (new "MCP server" section), `README.ru.md` (same, RU)
- Create: `docs/mcp/claude-code.json`, `docs/mcp/codex.toml`, `docs/mcp/opencode.json` (copy-paste client configs)

**Interfaces:** none (build + docs only).

- [ ] **Step 1: Makefile** — add `mcp:` building `./cmd/mcp` to `build/bin/attackcanvas-mcp`, and add `mcp` to the `build` target. Run `make mcp` — expect the binary to build.
- [ ] **Step 2: Smoke-check** the binary speaks MCP: a short test or a manual `initialize`+`tools/list` over stdio lists all eight tools. (A `cmd/mcp` test using `StdioTransport` against the built binary, or reuse the in-memory server test as the proof.)
- [ ] **Step 3: Write docs** — README section covering what the server is, the authorization model, each tool one line, and the three client configs (the `docs/mcp/*` files): Claude Code `.mcp.json` / `claude mcp add`, Codex `~/.codex/config.toml` `[mcp_servers.attackcanvas]`, OpenCode `opencode.json` `mcp` block — all pointing `command` at `attackcanvas-mcp`. Mirror into `README.ru.md`.
- [ ] **Step 4: Full gate** — `go vet ./... && go test ./... && (cd frontend && npm run build && npm test)` — expect PASS.
- [ ] **Step 5: Commit** `docs: build target and client setup for the MCP server`.

---

## Execution Handoff

After Task 6, push the feature branch and open a PR like #8 (gate green), ending the PR body with the Claude Code attribution line.
