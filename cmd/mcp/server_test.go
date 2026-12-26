package main

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/cve"
	"attackcanvas/internal/graph"
	"attackcanvas/internal/mcpscan"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// --- test harness: a stub source and an in-memory client/server pair ---

type stubSource struct {
	name    string
	finding bool
	extra   string // when set, add a subdomain node with this label (to differ between scans)
}

func (s *stubSource) Name() string                { return s.name }
func (s *stubSource) Stage() core.Stage           { return core.StageDiscovery }
func (s *stubSource) Applicable(core.Target) bool { return true }
func (s *stubSource) Run(_ context.Context, c *core.Collector) error {
	if s.finding {
		c.Finding("high", "stub-1", "Stub finding", "", "")
	}
	if s.extra != "" {
		c.Node(graph.NodeSubdomain, s.extra, s.extra, nil)
	}
	c.Flush()
	return nil
}

func stubBuild(finding bool) mcpscan.BuildFunc {
	return func(_ config.Config, _ bool, _ *cve.Store) []core.Source {
		return []core.Source{&stubSource{name: "stub", finding: finding}}
	}
}

// newTestClient wires newServer(reg) to a client over in-memory transports.
func newTestClient(t *testing.T, reg *mcpscan.Registry) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	srv := newServer(reg)
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func callOut[T any](t *testing.T, cs *mcp.ClientSession, name string, args any) (T, *mcp.CallToolResult) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool %s transport error: %v", name, err)
	}
	var out T
	if res.StructuredContent != nil {
		b, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(b, &out)
	}
	return out, res
}

func pollStatus(t *testing.T, cs *mcp.ClientSession, id, want string) StatusOutput {
	t.Helper()
	for i := 0; i < 200; i++ {
		out, res := callOut[StatusOutput](t, cs, "scan_status", map[string]any{"scan_id": id})
		if res.IsError {
			t.Fatalf("scan_status error")
		}
		if out.Status == want {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("scan %s never reached %q", id, want)
	return StatusOutput{}
}

func newReg(t *testing.T, finding bool) *mcpscan.Registry {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	reg := mcpscan.New(config.Default(), nil, stubBuild(finding))
	t.Cleanup(reg.Close)
	return reg
}

// --- tests ---

func TestServerListsEightTools(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	res, err := cs.ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	want := map[string]bool{
		"start_scan": true, "scan_status": true, "cancel_scan": true,
		"get_findings": true, "report": true,
		"gate": true, "diff": true, "list_scans": true,
	}
	got := map[string]bool{}
	for _, tool := range res.Tools {
		got[tool.Name] = true
	}
	for name := range want {
		if !got[name] {
			t.Errorf("tool %q not registered", name)
		}
	}
	if len(res.Tools) != len(want) {
		t.Errorf("got %d tools, want %d: %v", len(res.Tools), len(want), got)
	}
}

func TestStartScanPassive(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	out, res := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	if res.IsError {
		t.Fatal("start_scan passive errored")
	}
	if out.ScanID == "" || out.Active {
		t.Fatalf("passive start = %+v", out)
	}
}

func TestActiveWithoutAuthorizationErrors(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	_, res := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com", "active": true})
	if !res.IsError {
		t.Fatal("active without authorized must error")
	}
}

func TestActiveWithAuthorization(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	out, res := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com", "active": true, "authorized": true})
	if res.IsError {
		t.Fatal("active+authorized must not error")
	}
	if !out.Active {
		t.Fatalf("expected Active=true, got %+v", out)
	}
}

func TestInvalidTargetErrors(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	_, res := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": ""})
	if !res.IsError {
		t.Fatal("empty target must error")
	}
}

func TestScanStatusReachesDone(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	out, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, out.ScanID, "done")
}

func TestStatusUnknownIDErrors(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	_, res := callOut[StatusOutput](t, cs, "scan_status", map[string]any{"scan_id": "nope"})
	if !res.IsError {
		t.Fatal("unknown scan_id must error")
	}
}

func TestCancelUnknownIDErrors(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	_, res := callOut[CancelOutput](t, cs, "cancel_scan", map[string]any{"scan_id": "nope"})
	if !res.IsError {
		t.Fatal("cancel unknown scan_id must error")
	}
}

func TestGetFindingsReturnsFinding(t *testing.T) {
	cs := newTestClient(t, newReg(t, true)) // stub emits a high finding
	start, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, start.ScanID, "done")

	out, res := callOut[FindingsOutput](t, cs, "get_findings", map[string]any{"scan_id": start.ScanID})
	if res.IsError {
		t.Fatal("get_findings errored")
	}
	if !out.Complete {
		t.Error("expected Complete=true after done")
	}
	var high int
	for _, f := range out.Findings {
		if f.Severity == "high" {
			high++
		}
	}
	if high == 0 {
		t.Fatalf("expected a high finding, got %+v", out.Findings)
	}
}

func TestGetFindingsUnknownIDErrors(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	_, res := callOut[FindingsOutput](t, cs, "get_findings", map[string]any{"scan_id": "nope"})
	if !res.IsError {
		t.Fatal("unknown scan_id must error")
	}
}

func TestReportJSONAndSARIF(t *testing.T) {
	cs := newTestClient(t, newReg(t, true))
	start, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, start.ScanID, "done")

	for _, format := range []string{"json", "sarif"} {
		out, res := callOut[ReportOutput](t, cs, "report", map[string]any{"scan_id": start.ScanID, "format": format})
		if res.IsError {
			t.Fatalf("report %s errored", format)
		}
		if len(out.Report) == 0 {
			t.Fatalf("report %s empty", format)
		}
		var any2 any
		if err := json.Unmarshal([]byte(out.Report), &any2); err != nil {
			t.Fatalf("report %s is not valid JSON: %v", format, err)
		}
	}
}

func TestReportUnknownFormatErrors(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	start, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, start.ScanID, "done")
	_, res := callOut[ReportOutput](t, cs, "report", map[string]any{"scan_id": start.ScanID, "format": "pdf"})
	if !res.IsError {
		t.Fatal("unknown format must error")
	}
}

func TestGateFailsOnHighFinding(t *testing.T) {
	cs := newTestClient(t, newReg(t, true))
	start, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, start.ScanID, "done")

	fail, res := callOut[GateOutput](t, cs, "gate", map[string]any{"scan_id": start.ScanID, "fail_on": "medium"})
	if res.IsError {
		t.Fatal("gate errored")
	}
	if fail.Passed || len(fail.Hits) == 0 {
		t.Fatalf("medium gate on a high finding should fail: %+v", fail)
	}
	pass, _ := callOut[GateOutput](t, cs, "gate", map[string]any{"scan_id": start.ScanID, "fail_on": "critical"})
	if !pass.Passed {
		t.Fatalf("critical gate on a high finding should pass: %+v", pass)
	}
}

func TestGateNewOnlyFirstScanCountsFindings(t *testing.T) {
	cs := newTestClient(t, newReg(t, true)) // stub emits a high finding
	start, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, start.ScanID, "done")

	// On a target's first scan, every finding is new, so new_only must not
	// silently pass a high finding.
	out, res := callOut[GateOutput](t, cs, "gate", map[string]any{"scan_id": start.ScanID, "fail_on": "high", "new_only": true})
	if res.IsError {
		t.Fatal("gate errored")
	}
	if out.Passed || len(out.Hits) == 0 {
		t.Fatalf("new_only on a first scan must count the new high finding: %+v", out)
	}
}

func TestGateNewOnlyIgnoresKnownFinding(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	// Both scans carry the same high finding; the second adds an extra node so
	// the two saved scans differ (Save collapses byte-identical scans) and a
	// real diff exists. The finding is in both, so it is not "new".
	var n int32
	build := func(_ config.Config, _ bool, _ *cve.Store) []core.Source {
		extra := ""
		if atomic.AddInt32(&n, 1) >= 2 {
			extra = "later.example.com"
		}
		return []core.Source{&stubSource{name: "stub", finding: true, extra: extra}}
	}
	reg := mcpscan.New(config.Default(), nil, build)
	t.Cleanup(reg.Close)
	cs := newTestClient(t, reg)

	first, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, first.ScanID, "done")
	second, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, second.ScanID, "done")

	// The finding existed in the previous scan, so new_only sees nothing new.
	out, _ := callOut[GateOutput](t, cs, "gate", map[string]any{"scan_id": second.ScanID, "fail_on": "high", "new_only": true})
	if !out.Passed || len(out.Hits) != 0 {
		t.Fatalf("new_only must ignore a finding already present last scan: %+v", out)
	}
}

func TestGateInvalidSeverityErrors(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	start, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	pollStatus(t, cs, start.ScanID, "done")
	_, res := callOut[GateOutput](t, cs, "gate", map[string]any{"scan_id": start.ScanID, "fail_on": "bogus"})
	if !res.IsError {
		t.Fatal("invalid fail_on must error")
	}
}

func TestDiffNoPrevious(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	out, res := callOut[DiffOutput](t, cs, "diff", map[string]any{"target": "never-scanned.example"})
	if res.IsError {
		t.Fatal("diff errored")
	}
	if out.HasPrevious {
		t.Fatal("a never-scanned target has no previous scan")
	}
}

func TestListScansIncludesActive(t *testing.T) {
	cs := newTestClient(t, newReg(t, false))
	start, _ := callOut[StartScanOutput](t, cs, "start_scan", map[string]any{"target": "example.com"})
	out, res := callOut[ListScansOutput](t, cs, "list_scans", map[string]any{})
	if res.IsError {
		t.Fatal("list_scans errored")
	}
	var found bool
	for _, s := range out.Active {
		if s.ID == start.ScanID {
			found = true
		}
	}
	if !found {
		t.Fatalf("list_scans missing scan %s: %+v", start.ScanID, out.Active)
	}
}
