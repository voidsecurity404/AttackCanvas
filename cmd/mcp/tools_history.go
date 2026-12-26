package main

import (
	"context"
	"fmt"

	"attackcanvas/internal/gate"
	"attackcanvas/internal/graph"
	"attackcanvas/internal/history"
	"attackcanvas/internal/mcpscan"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// GateInput runs a CI-style severity gate over a scan.
type GateInput struct {
	ScanID  string `json:"scan_id" jsonschema:"the scan id to evaluate"`
	FailOn  string `json:"fail_on" jsonschema:"minimum severity that fails the gate: low, medium, high or critical"`
	NewOnly bool   `json:"new_only,omitempty" jsonschema:"only count findings new since the previous scan of this target"`
}

// GateOutput is the gate verdict.
type GateOutput struct {
	Passed bool       `json:"passed"`
	Hits   []gate.Hit `json:"hits"`
}

// DiffInput selects a target to diff against its previous saved scan.
type DiffInput struct {
	Target string `json:"target" jsonschema:"the target (domain or IP) to compare against its previous saved scan"`
}

// NodeBrief is a compact node for diff output.
type NodeBrief struct {
	Type  string `json:"type"`
	Label string `json:"label"`
}

// DiffOutput reports what changed since the previous saved scan.
type DiffOutput struct {
	HasPrevious bool        `json:"has_previous"`
	Added       []NodeBrief `json:"added"`
	Removed     []NodeBrief `json:"removed"`
}

// ListScansOutput lists in-memory scans and saved history targets.
type ListScansOutput struct {
	Active  []mcpscan.State         `json:"active"`
	History []history.TargetSummary `json:"history"`
}

func registerHistoryTools(s *mcp.Server, reg *mcpscan.Registry) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "gate",
		Description: "Evaluate a scan against a CI severity threshold. Returns passed=false and the offending findings/CVEs when any is at or above fail_on (a CISA-KEV CVE always counts as critical).",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in GateInput) (*mcp.CallToolResult, GateOutput, error) {
		if gate.SeverityRank(in.FailOn) == 0 {
			return nil, GateOutput{}, fmt.Errorf("invalid fail_on %q: use low, medium, high or critical", in.FailOn)
		}
		snap, ok := reg.Snapshot(in.ScanID)
		if !ok {
			return nil, GateOutput{}, fmt.Errorf("unknown scan_id %q", in.ScanID)
		}
		st, _ := reg.Status(in.ScanID)
		var onlyIDs map[string]bool
		if in.NewOnly {
			// The finished scan is already saved by the time the agent polls it
			// to done, so compare the two newest saved scans — not this scan
			// against itself (DiffAgainstPrevious(target, snap) would diff the
			// scan with its own saved copy and find nothing new). With no
			// previous scan, onlyIDs stays nil so every finding counts as new,
			// exactly as reconcli's -new-only behaves on a first run.
			if diff, err := history.DiffLastTwo(st.Target); err == nil && diff.HasPrevious {
				onlyIDs = map[string]bool{}
				for _, n := range diff.Added {
					onlyIDs[n.ID] = true
				}
			}
		}
		hits := gate.Evaluate(st.Target, snap, in.FailOn, onlyIDs)
		out := GateOutput{Passed: len(hits) == 0, Hits: hits}
		verdict := "passed"
		if !out.Passed {
			verdict = fmt.Sprintf("FAILED (%d ≥ %s)", len(hits), in.FailOn)
		}
		return text(fmt.Sprintf("gate for scan %s: %s", in.ScanID, verdict)), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "diff",
		Description: "Compare a target against its previous saved scan: what was added and removed.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in DiffInput) (*mcp.CallToolResult, DiffOutput, error) {
		diff, err := history.DiffLastTwo(in.Target)
		if err != nil {
			return nil, DiffOutput{}, err
		}
		out := DiffOutput{HasPrevious: diff.HasPrevious, Added: brief(diff.Added), Removed: brief(diff.Removed)}
		return text(fmt.Sprintf("diff for %s: +%d -%d", in.Target, len(out.Added), len(out.Removed))), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_scans",
		Description: "List this session's scans (with status) and the targets with saved scan history.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, ListScansOutput, error) {
		out := ListScansOutput{Active: reg.List()}
		if ts, err := history.Targets(); err == nil {
			out.History = ts
		}
		return text(fmt.Sprintf("%d scans this session, %d targets with history", len(out.Active), len(out.History))), out, nil
	})
}

func brief(nodes []*graph.Node) []NodeBrief {
	out := make([]NodeBrief, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, NodeBrief{Type: string(n.Type), Label: n.Label})
	}
	return out
}
