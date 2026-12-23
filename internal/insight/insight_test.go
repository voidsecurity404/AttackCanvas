package insight

import (
	"strings"
	"testing"

	"attackcanvas/internal/graph"
)

func node(id string, t graph.NodeType, props map[string]any) *graph.Node {
	_, label, _ := strings.Cut(id, ":")
	return &graph.Node{ID: id, Type: t, Label: label, Props: props}
}

func edge(s, t, l string) *graph.Edge {
	return &graph.Edge{ID: s + "->" + t, Source: s, Target: t, Label: l}
}

func sample() graph.Delta {
	return graph.Delta{
		Nodes: []*graph.Node{
			node("domain:a.com", graph.NodeDomain, map[string]any{"root": true}),
			node("subdomain:www.a.com", graph.NodeSubdomain, nil),
			node("subdomain:ns.x.net", graph.NodeSubdomain, map[string]any{"external": true}),
			node("ip:1.1.1.1", graph.NodeIP, nil),
			node("ip:2.2.2.2", graph.NodeIP, nil),
			node("asn:AS1", graph.NodeASN, nil),
			node("port:1.1.1.1:443", graph.NodePort, nil),
			node("service:s", graph.NodeService, nil),
			node("cve:CVE-1", graph.NodeCVE, map[string]any{"severity": "MEDIUM", "known_exploited": true, "epss": 0.9, "score": 6.5, "summary": "sum"}),
			node("finding:env-exposed:x", graph.NodeFinding, map[string]any{"severity": "critical", "description": "d", "evidence": "GET /.env"}),
			node("finding:spf-missing:a.com", graph.NodeFinding, map[string]any{"severity": "medium"}),
			node("finding:orphan:x", graph.NodeFinding, map[string]any{"severity": "low"}),
		},
		Edges: []*graph.Edge{
			edge("domain:a.com", "subdomain:www.a.com", "subdomain"),
			edge("subdomain:www.a.com", "ip:1.1.1.1", "resolves_to"),
			edge("ip:1.1.1.1", "asn:AS1", "belongs_to_asn"),
			edge("ip:2.2.2.2", "asn:AS1", "belongs_to_asn"),
			edge("ip:1.1.1.1", "port:1.1.1.1:443", "has_port"),
			edge("port:1.1.1.1:443", "service:s", "runs_service"),
			edge("service:s", "cve:CVE-1", "has_cve"),
			edge("ip:2.2.2.2", "finding:env-exposed:x", "finding"),
			edge("domain:a.com", "finding:spf-missing:a.com", "finding"),
		},
	}
}

func ids(steps []Step) string {
	var l []string
	for _, s := range steps {
		l = append(l, s.ID)
	}
	return strings.Join(l, " > ")
}

func TestPath(t *testing.T) {
	d := sample()
	want := "domain:a.com > subdomain:www.a.com > ip:1.1.1.1 > port:1.1.1.1:443 > service:s > cve:CVE-1"
	got := Path(d, "cve:CVE-1")
	if ids(got) != want {
		t.Errorf("path = %s\nwant   %s", ids(got), want)
	}
	if got[0].Rel != "" || got[1].Rel != "subdomain" || got[5].Rel != "has_cve" {
		t.Errorf("relations wrong: %+v", got)
	}
	// 2.2.2.2 only shares an ASN with the target: that is not a route to it.
	if p := Path(d, "finding:env-exposed:x"); len(p) != 0 {
		t.Errorf("path leads through an ASN: %s", ids(p))
	}
	if p := Path(d, "nope"); p == nil || len(p) != 0 {
		t.Errorf("unknown node: %v", p)
	}
}

func TestPathFollowsBackwardEdgesAndSurvivesCycles(t *testing.T) {
	d := graph.Delta{
		Nodes: []*graph.Node{node("ip:1.1.1.1", graph.NodeIP, map[string]any{"root": true}), node("subdomain:h", graph.NodeSubdomain, nil), node("url:u", graph.NodeURL, nil), nil},
		Edges: []*graph.Edge{edge("subdomain:h", "ip:1.1.1.1", "resolves_to"), edge("subdomain:h", "url:u", "http"), edge("url:u", "subdomain:h", "x"), nil},
	}
	if got := ids(Path(d, "url:u")); got != "ip:1.1.1.1 > subdomain:h > url:u" {
		t.Errorf("path = %s", got)
	}
	d.Nodes[0].Props = nil // no root (a damaged file)
	if p := Path(d, "url:u"); len(p) != 0 {
		t.Errorf("no root, but path = %s", ids(p))
	}
}

func TestFindingsOrderAndStatus(t *testing.T) {
	d := sample()
	d.Nodes[9].Props["pentester_status"] = "fixed"
	fs := Findings(d)
	if len(fs) != 4 {
		t.Fatalf("got %d findings", len(fs))
	}
	if fs[0].ID != "cve:CVE-1" || !fs[0].KEV || fs[0].Severity != "medium" || fs[0].Description != "sum" || fs[0].Guide.Fix == "" {
		t.Errorf("KEV must come first, complete: %+v", fs[0])
	}
	last := fs[len(fs)-1]
	if last.ID != "finding:env-exposed:x" || last.Status != "fixed" || last.Open() {
		t.Errorf("fixed findings go last: %+v", last)
	}
	if fs[1].Status != "new" {
		t.Errorf("default status = %q", fs[1].Status)
	}
}

func TestSummarize(t *testing.T) {
	d := sample()
	s := Summarize(d)
	if s.Open != 4 || s.Closed != 0 || s.KEV != 1 || s.Severities["critical"] != 1 {
		t.Errorf("counts wrong: %+v", s)
	}
	if s.Kinds["subdomain"] != 1 || s.Kinds["external"] != 1 {
		t.Errorf("external hosts must not count as subdomains: %v", s.Kinds)
	}
	if s.Score == 0 || s.Level == "none" || len(s.Hosts) == 0 {
		t.Errorf("no score: %+v", s)
	}
	before := s.Score
	for _, n := range d.Nodes {
		n.Props = map[string]any{"root": n.ID == "domain:a.com", "severity": n.Props["severity"], "pentester_status": "accepted"}
	}
	if s = Summarize(d); s.Open != 0 || s.Closed != 4 || s.Score != 0 || before == 0 {
		t.Errorf("accepted findings still count: %+v", s)
	}
	if e := Summarize(graph.Delta{}); e.Level != "none" || e.Top == nil || e.Hosts == nil {
		t.Errorf("empty graph: %+v", e)
	}
}
