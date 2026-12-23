package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"attackcanvas/internal/graph"
)

// A report of a stored scan carries the date of the scan, not of the export.
func TestReportsUseTheScanDate(t *testing.T) {
	when := time.Date(2024, 3, 5, 10, 20, 0, 0, time.Local)
	d := graph.Delta{ScannedAt: when.UnixMilli(), Nodes: []*graph.Node{{ID: "ip:1.1.1.1", Type: graph.NodeIP, Label: "1.1.1.1"}}}
	if md := Markdown(d, "example.com", "ru"); !strings.Contains(md, "2024-03-05 10:20") {
		t.Errorf("markdown date: %s", md[:120])
	}
	b, err := SARIF(d, "example.com")
	if err != nil || !strings.Contains(string(b), when.UTC().Format(time.RFC3339)) {
		t.Errorf("sarif date: %v %s", err, b)
	}
}

// "results": null is not valid SARIF: GitHub rejects the upload.
func TestSARIFWithoutFindings(t *testing.T) {
	b, err := SARIF(graph.Delta{}, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Fatalf("null in SARIF: %s", b)
	}
}

// A finding the user closed must not come back as an open alert in CI.
func TestSARIFSuppressesClosedFindings(t *testing.T) {
	node := func(id string, props map[string]any) *graph.Node {
		props["severity"] = "high"
		return &graph.Node{ID: "finding:" + id, Type: graph.NodeFinding, Label: id, Props: props}
	}
	d := graph.Delta{Nodes: []*graph.Node{
		node("open", map[string]any{}),
		node("confirmed", map[string]any{"pentester_status": "confirmed"}),
		node("fixed", map[string]any{"pentester_status": "fixed"}),
		node("accepted", map[string]any{"pentester_status": "accepted"}),
		node("fp", map[string]any{"pentester_tags": "fp"}),
	}}
	b, err := SARIF(d, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Suppressions []struct {
					Kind string `json:"kind"`
				} `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc.Runs[0].Results {
		want := r.RuleID == "fixed" || r.RuleID == "accepted" || r.RuleID == "fp"
		if got := len(r.Suppressions) == 1 && r.Suppressions[0].Kind == "external"; got != want {
			t.Errorf("%s suppressed = %v, want %v", r.RuleID, got, want)
		}
	}
}

func TestMarkdownCellsStayOnOneLine(t *testing.T) {
	if got := mdCell("a\r\nb|c\rd"); strings.ContainsAny(got, "\r\n") {
		t.Errorf("mdCell = %q", got)
	}
}
