package report

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"attackcanvas/internal/graph"
	"attackcanvas/internal/i18n"
)

func sampleDelta() graph.Delta {
	return graph.Delta{Nodes: []*graph.Node{
		{ID: "finding:env", Type: graph.NodeFinding, Label: ".env exposed",
			Props: map[string]any{"severity": "critical", "description": "secrets leaked"}},
		{ID: "cve:CVE-2021-1", Type: graph.NodeCVE, Label: "CVE-2021-1",
			Props: map[string]any{"severity": "HIGH", "score": 7.5, "summary": "nginx overflow", "epss": 0.42, "known_exploited": true}},
		{ID: "subdomain:a.example.com", Type: graph.NodeSubdomain, Label: "a.example.com"},
		{ID: "ip:1.1.1.1", Type: graph.NodeIP, Label: "1.1.1.1"},
	}}
}

func TestMarkdown(t *testing.T) {
	md := Markdown(sampleDelta(), "example.com", "ru")
	for _, want := range []string{"# Отчёт AttackCanvas", "CVE-2021-1", ".env exposed", "a.example.com"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

func TestCSV(t *testing.T) {
	data, err := CSV(sampleDelta(), "ru")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, "type,severity,id") || !strings.Contains(s, "CVE-2021-1") {
		t.Errorf("unexpected CSV:\n%s", s)
	}
}

func TestSARIFValid(t *testing.T) {
	data, err := SARIF(sampleDelta(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("SARIF is not valid JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("expected SARIF 2.1.0, got %v", doc["version"])
	}
	runs, ok := doc["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("expected one run, got %v", doc["runs"])
	}
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 2 {
		t.Errorf("expected 2 results (finding + cve), got %d", len(results))
	}
}

// A CVE reported by Shodan has no CVSS score: reports printed "<nil>".
func TestNoNilScores(t *testing.T) {
	d := sampleDelta()
	d.Nodes = append(d.Nodes, &graph.Node{ID: "cve:CVE-2020-9", Type: graph.NodeCVE, Label: "CVE-2020-9",
		Props: map[string]any{"source": "shodan"}})
	md := Markdown(d, "example.com", "ru")
	csv, _ := CSV(d, "ru")
	for name, out := range map[string]string{"markdown": md, "csv": string(csv)} {
		if strings.Contains(out, "<nil>") {
			t.Errorf("%s contains <nil>:\n%s", name, out)
		}
	}
}

// GitHub code scanning rejects SARIF results without a location.
func TestSARIFResultsHaveLocations(t *testing.T) {
	d := sampleDelta()
	d.Nodes = append(d.Nodes, &graph.Node{ID: "url:https://a.example.com", Type: graph.NodeURL, Label: "https://a.example.com"})
	d.Edges = append(d.Edges, &graph.Edge{ID: "x", Source: "url:https://a.example.com", Target: "finding:env", Label: "finding"})
	data, err := SARIF(d, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc.Runs[0].Results {
		if len(r.Locations) == 0 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Fatalf("result %s has no location", r.RuleID)
		}
		if r.RuleID == "env" && r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "https://a.example.com" {
			t.Errorf("finding location = %q, want the affected URL", r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
	}
}

func TestHTMLNeverLinksNonHTTP(t *testing.T) {
	d := graph.Delta{Nodes: []*graph.Node{{ID: "url:javascript:alert(1)", Type: graph.NodeURL, Label: "x"}}}
	if out := HTML(d, "example.com", "ru"); strings.Contains(out, `href="javascript:`) {
		t.Fatal("HTML report links a javascript: URL")
	}
}

func TestReportsListRiskiestHosts(t *testing.T) {
	d := sampleDelta()
	d.Edges = []*graph.Edge{
		{ID: "e1", Source: "subdomain:a.example.com", Target: "finding:env"},
		{ID: "e2", Source: "ip:1.1.1.1", Target: "cve:CVE-2021-1"},
	}
	for name, out := range map[string]string{"html": HTML(d, "example.com", "ru"), "md": Markdown(d, "example.com", "ru")} {
		if !strings.Contains(out, "самые рискованные хосты") || !strings.Contains(out, "a.example.com") {
			t.Errorf("%s: risk section missing", name)
		}
	}
	// No issues → no empty section.
	if strings.Contains(Markdown(graph.Delta{}, "x", "ru"), "рискованные") {
		t.Error("empty graph must not render the risk section")
	}
}

func TestURLList(t *testing.T) {
	d := graph.Delta{Nodes: []*graph.Node{
		{ID: "url:https://a.example.com/x", Type: graph.NodeURL, Props: map[string]any{"status": 200}},
		{ID: "url:https://a.example.com/archived", Type: graph.NodeURL},
		{ID: "url:javascript:alert(1)", Type: graph.NodeURL, Props: map[string]any{"status": 200}},
		{ID: "subdomain:a.example.com", Type: graph.NodeSubdomain},
	}}
	if got := URLList(d, true); len(got) != 1 || got[0] != "https://a.example.com/x" {
		t.Errorf("live = %v", got)
	}
	if got := URLList(d, false); len(got) != 2 {
		t.Errorf("all = %v", got)
	}
}

func TestExternalHostsAreListedSeparately(t *testing.T) {
	d := graph.Delta{Nodes: []*graph.Node{
		{ID: "subdomain:www.example.com", Type: graph.NodeSubdomain, Label: "www.example.com"},
		{ID: "subdomain:ns1.other.net", Type: graph.NodeSubdomain, Label: "ns1.other.net", Props: map[string]any{"external": true}},
	}}
	md, page := Markdown(d, "example.com", "ru"), HTML(d, "example.com", "ru")
	for name, out := range map[string]string{"md": md, "html": page} {
		i := strings.Index(out, "Внешние хосты")
		if i < 0 || !strings.Contains(out[i:], "ns1.other.net") {
			t.Errorf("%s: external host not in its own section", name)
		}
	}
	if !strings.Contains(md, "| Поддомены | 1 |") {
		t.Errorf("external host counted as a subdomain:\n%s", md)
	}
}

func TestFindingDetailsAndLanguage(t *testing.T) {
	d := sampleDelta()
	d.Nodes = append(d.Nodes, &graph.Node{ID: "domain:example.com", Type: graph.NodeDomain, Label: "example.com", Props: map[string]any{"root": true}},
		&graph.Node{ID: "finding:env-exposed:https://a.example.com", Type: graph.NodeFinding, Label: "Открыт файл .env", Props: map[string]any{
			"severity": "critical", "description": "https://a.example.com/.env открыт — могут быть раскрыты секретные ключи и пароли.",
			"evidence": "GET /.env\n```\nKEY=***<script>", "pentester_status": "confirmed"}})
	d.Edges = append(d.Edges, &graph.Edge{ID: "p", Source: "domain:example.com", Target: "finding:env-exposed:https://a.example.com", Label: "finding"})

	ru, en := HTML(d, "example.com", "ru"), HTML(i18n.Delta("en", d), "example.com", "en")
	for _, want := range []string{"Как исправить", "Подтверждена", "example.com → Открыт файл .env", "CWE-", "KEY=***&lt;script&gt;"} {
		if !strings.Contains(ru, want) {
			t.Errorf("ru HTML: missing %q", want)
		}
	}
	mdEN := Markdown(i18n.Delta("en", d), "example.com", "en")
	csvEN, _ := CSV(i18n.Delta("en", d), "en")
	for name, out := range map[string]string{"html": en, "md": mdEN, "csv": string(csvEN)} {
		if m := regexp.MustCompile(`[а-яА-ЯёЁ][^<|\n]*`).FindString(out); m != "" {
			t.Errorf("%s: Russian text in the English report: %q", name, m)
		}
	}
	if !strings.Contains(mdEN, "````\nGET /.env") {
		t.Errorf("evidence can close its own code block:\n%s", mdEN)
	}
}

// Titles come from scanned hosts: a spreadsheet must not run them.
func TestCSVFormulaInjection(t *testing.T) {
	d := graph.Delta{Nodes: []*graph.Node{{ID: "finding:x:y", Type: graph.NodeFinding, Label: `=HYPERLINK("http://evil")`, Props: map[string]any{"severity": "low"}}}}
	out, _ := CSV(d, "en")
	if strings.Contains(string(out), `,"=HYPERLINK`) || !strings.Contains(string(out), `'=HYPERLINK`) {
		t.Errorf("formula not defused:\n%s", out)
	}
}
