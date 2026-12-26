package main

import (
	"context"
	"fmt"
	"strings"

	"attackcanvas/internal/i18n"
	"attackcanvas/internal/insight"
	"attackcanvas/internal/mcpscan"
	"attackcanvas/internal/report"
	"attackcanvas/internal/risk"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// FindingsInput identifies a scan.
type FindingsInput struct {
	ScanID string `json:"scan_id" jsonschema:"the scan id returned by start_scan"`
}

// FindingsOutput is the structured result of get_findings.
type FindingsOutput struct {
	Findings []insight.Finding `json:"findings"`
	Risk     []risk.HostRisk   `json:"risk"`
	Nodes    int               `json:"nodes"`
	Edges    int               `json:"edges"`
	Complete bool              `json:"complete"`
}

// ReportInput selects a scan and a report format.
type ReportInput struct {
	ScanID string `json:"scan_id" jsonschema:"the scan id returned by start_scan"`
	Format string `json:"format" jsonschema:"report format: json, md, sarif, csv or html"`
}

// ReportOutput carries the rendered report.
type ReportOutput struct {
	Format string `json:"format"`
	Report string `json:"report"`
}

func registerResultTools(s *mcp.Server, reg *mcpscan.Registry) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_findings",
		Description: "Return the structured findings and host risk ranking for a scan. Works while a scan is still running (complete=false) and after it finishes.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in FindingsInput) (*mcp.CallToolResult, FindingsOutput, error) {
		snap, ok := reg.Snapshot(in.ScanID)
		if !ok {
			return nil, FindingsOutput{}, fmt.Errorf("unknown scan_id %q", in.ScanID)
		}
		st, _ := reg.Status(in.ScanID)
		out := FindingsOutput{
			Findings: insight.Findings(snap),
			Risk:     risk.Rank(snap),
			Nodes:    len(snap.Nodes),
			Edges:    len(snap.Edges),
			Complete: st.Status == mcpscan.Done,
		}
		return text(fmt.Sprintf("scan %s: %d findings, %d hosts ranked", in.ScanID, len(out.Findings), len(out.Risk))), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "report",
		Description: "Render a scan report in a given format: json, md, sarif, csv or html.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in ReportInput) (*mcp.CallToolResult, ReportOutput, error) {
		snap, ok := reg.Snapshot(in.ScanID)
		if !ok {
			return nil, ReportOutput{}, fmt.Errorf("unknown scan_id %q", in.ScanID)
		}
		st, _ := reg.Status(in.ScanID)
		target := st.Target
		lang := i18n.FromEnv()

		var doc string
		switch strings.ToLower(strings.TrimSpace(in.Format)) {
		case "json":
			b, err := report.JSON(snap)
			if err != nil {
				return nil, ReportOutput{}, err
			}
			doc = string(b)
		case "md", "markdown":
			doc = report.Markdown(snap, target, lang)
		case "sarif":
			b, err := report.SARIF(snap, target)
			if err != nil {
				return nil, ReportOutput{}, err
			}
			doc = string(b)
		case "csv":
			b, err := report.CSV(snap, lang)
			if err != nil {
				return nil, ReportOutput{}, err
			}
			doc = string(b)
		case "html":
			doc = report.HTML(snap, target, lang)
		default:
			return nil, ReportOutput{}, fmt.Errorf("unknown format %q: use json, md, sarif, csv or html", in.Format)
		}
		return text(fmt.Sprintf("scan %s: %s report (%d bytes)", in.ScanID, in.Format, len(doc))), ReportOutput{Format: in.Format, Report: doc}, nil
	})
}
