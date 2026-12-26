package gate

import (
	"testing"

	"attackcanvas/internal/graph"
)

func TestEvaluate(t *testing.T) {
	d := graph.Delta{Nodes: []*graph.Node{
		{ID: "finding:a", Type: graph.NodeFinding, Label: "a", Props: map[string]any{"severity": "medium"}},
		{ID: "finding:b", Type: graph.NodeFinding, Label: "b", Props: map[string]any{"severity": "high"}},
		{ID: "cve:c", Type: graph.NodeCVE, Label: "c", Props: map[string]any{"severity": "LOW", "known_exploited": true}},
		{ID: "subdomain:x", Type: graph.NodeSubdomain, Label: "x"},
	}}
	if got := Evaluate("t", d, "high", nil); len(got) != 2 {
		t.Fatalf("high: %v (KEV CVE must count as critical)", got)
	}
	if got := Evaluate("t", d, "critical", nil); len(got) != 1 || !got[0].KEV {
		t.Fatalf("critical: %v", got)
	}
	if got := Evaluate("t", d, "", nil); got != nil {
		t.Fatalf("no threshold → no gate: %v", got)
	}
	if got := Evaluate("t", d, "medium", map[string]bool{"finding:a": true}); len(got) != 1 || got[0].Label != "a" {
		t.Fatalf("new-only: %v", got)
	}
}

func TestSeverityRank(t *testing.T) {
	if SeverityRank("bogus") != 0 {
		t.Errorf("unknown severity must rank 0")
	}
	if SeverityRank("critical") != 5 {
		t.Errorf("critical must rank 5")
	}
	if SeverityRank("HIGH") <= SeverityRank("low") {
		t.Errorf("rank must be case-insensitive and ordered")
	}
}

func TestDescribe(t *testing.T) {
	if got := Describe(Hit{Target: "t", Severity: "high", Label: "x"}); got != "t: [high] x" {
		t.Errorf("Describe = %q", got)
	}
	if got := Describe(Hit{Target: "t", Severity: "low", Label: "x", KEV: true}); got != "t: [low] x [CISA KEV]" {
		t.Errorf("Describe KEV = %q", got)
	}
}
