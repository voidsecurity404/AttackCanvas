package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"attackcanvas/internal/mcpscan"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// StartScanInput are the arguments to start_scan.
type StartScanInput struct {
	Target     string   `json:"target" jsonschema:"the IP address or domain to scan (e.g. example.com or 1.1.1.1)"`
	Profile    string   `json:"profile,omitempty" jsonschema:"scan profile: quick, standard (default) or full"`
	Active     bool     `json:"active,omitempty" jsonschema:"run active probing (port scan, HTTP, fuzzing); requires authorized=true"`
	Authorized bool     `json:"authorized,omitempty" jsonschema:"assert you are authorized to actively scan this target; required for active scans"`
	ExtraScope []string `json:"extra_scope,omitempty" jsonschema:"extra in-scope domains or CIDRs you are authorized to scan"`
}

// StartScanOutput is the result of start_scan.
type StartScanOutput struct {
	ScanID string `json:"scan_id"`
	Status string `json:"status"`
	Target string `json:"target"`
	Active bool   `json:"active"`
}

// StatusInput identifies a scan.
type StatusInput struct {
	ScanID string `json:"scan_id" jsonschema:"the scan id returned by start_scan"`
}

// StatusOutput reports a scan's live progress.
type StatusOutput struct {
	Status     string  `json:"status"`
	Phase      string  `json:"phase"`
	Done       int     `json:"done"`
	Total      int     `json:"total"`
	Nodes      int     `json:"nodes"`
	Edges      int     `json:"edges"`
	ElapsedSec float64 `json:"elapsed_sec"`
}

// CancelInput identifies a scan to cancel.
type CancelInput struct {
	ScanID string `json:"scan_id" jsonschema:"the scan id to cancel"`
}

// CancelOutput reports a scan's status after cancelling.
type CancelOutput struct {
	Status string `json:"status"`
}

func registerScanTools(s *mcp.Server, reg *mcpscan.Registry) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "start_scan",
		Description: "Start an AttackCanvas scan of a target. Returns a scan_id immediately; poll scan_status and then get_findings. Passive OSINT by default; active probing requires authorized=true.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in StartScanInput) (*mcp.CallToolResult, StartScanOutput, error) {
		if in.Active && !in.Authorized {
			return nil, StartScanOutput{}, errors.New("active scanning requires authorized=true: confirm you are authorized to actively probe this target")
		}
		id, err := reg.Start(in.Target, in.Profile, in.Active, in.ExtraScope)
		if err != nil {
			return nil, StartScanOutput{}, err
		}
		st, _ := reg.Status(id)
		out := StartScanOutput{ScanID: id, Status: string(st.Status), Target: st.Target, Active: in.Active}
		return text(fmt.Sprintf("scan %s started for %s (%s)", id, out.Target, out.Status)), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "scan_status",
		Description: "Report a scan's status and live progress (queued, running, done, error, cancelled).",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in StatusInput) (*mcp.CallToolResult, StatusOutput, error) {
		st, ok := reg.Status(in.ScanID)
		if !ok {
			return nil, StatusOutput{}, fmt.Errorf("unknown scan_id %q", in.ScanID)
		}
		out := StatusOutput{
			Status: string(st.Status), Phase: st.Progress.Phase,
			Done: st.Progress.Done, Total: st.Progress.Total,
			Nodes: st.Progress.Nodes, Edges: st.Progress.Edges,
		}
		if !st.StartedAt.IsZero() {
			out.ElapsedSec = time.Since(st.StartedAt).Seconds()
		}
		return text(fmt.Sprintf("scan %s: %s (%d/%d, %d nodes)", in.ScanID, out.Status, out.Done, out.Total, out.Nodes)), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "cancel_scan",
		Description: "Cancel a queued or running scan.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in CancelInput) (*mcp.CallToolResult, CancelOutput, error) {
		st, ok := reg.Cancel(in.ScanID)
		if !ok {
			return nil, CancelOutput{}, fmt.Errorf("unknown scan_id %q", in.ScanID)
		}
		return text(fmt.Sprintf("scan %s: %s", in.ScanID, st.Status)), CancelOutput{Status: string(st.Status)}, nil
	})
}

// text wraps a one-line human summary as tool content alongside the typed output.
func text(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
