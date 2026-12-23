// Package insight turns a scan graph into answers: what is wrong and what to do
// about it (Findings), how an attacker gets there (Path) and the one-screen
// summary (Summarize). It only reads the snapshot, so every view, report and
// the static demo compute the same numbers.
package insight

import (
	"sort"
	"strings"

	"attackcanvas/internal/graph"
	"attackcanvas/internal/kb"
	"attackcanvas/internal/risk"
)

// Step is one hop of an attack path; Rel is how it was reached.
type Step struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
	Rel   string `json:"rel,omitempty"`
}

// Finding is one problem with everything needed to act on it.
type Finding struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Kind        string   `json:"kind"` // finding | cve
	Severity    string   `json:"severity"`
	Description string   `json:"description,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	URL         string   `json:"url,omitempty"`
	CVSS        float64  `json:"cvss,omitempty"`
	KEV         bool     `json:"kev,omitempty"`
	EPSS        float64  `json:"epss,omitempty"`
	Status      string   `json:"status"` // new | confirmed | fixed | accepted | reopened | fp
	Note        string   `json:"note,omitempty"`
	Guide       kb.Entry `json:"guide"`
	Path        []Step   `json:"path"`
}

// Open reports whether the finding still needs work.
func (f Finding) Open() bool {
	return f.Status != "fixed" && f.Status != "accepted" && f.Status != "fp"
}

func (f Finding) rank() int {
	if f.KEV {
		return 6
	}
	return map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}[f.Severity]
}

// deadEnds never lead anywhere on an attack path: half of the internet shares
// an ASN or a registrar, so a route through them would be meaningless.
var deadEnds = map[graph.NodeType]bool{
	graph.NodeASN: true, graph.NodeWhois: true, graph.NodeTech: true, graph.NodeEmail: true,
	graph.NodeParam: true, graph.NodeFinding: true, graph.NodeCVE: true,
}

// paths is a shortest-path tree from the scan target over the whole graph.
type paths struct {
	nodes map[string]*graph.Node
	from  map[string]hop
	root  string
}

type hop struct{ prev, rel string }

func newPaths(d graph.Delta) *paths {
	p := &paths{nodes: make(map[string]*graph.Node, len(d.Nodes)), from: map[string]hop{}}
	for _, n := range d.Nodes {
		if n == nil {
			continue
		}
		p.nodes[n.ID] = n
		if r, _ := n.Props["root"].(bool); r && p.root == "" {
			p.root = n.ID
		}
	}
	if p.root == "" {
		return p
	}
	type link struct{ to, rel string }
	out, in := map[string][]link{}, map[string][]link{}
	for _, e := range d.Edges {
		if e == nil || p.nodes[e.Source] == nil || p.nodes[e.Target] == nil {
			continue
		}
		out[e.Source] = append(out[e.Source], link{e.Target, e.Label})
		in[e.Target] = append(in[e.Target], link{e.Source, e.Label})
	}
	sorted := func(l []link) []link {
		sort.Slice(l, func(i, j int) bool { return l[i].to < l[j].to })
		return l
	}
	seen := map[string]bool{p.root: true}
	walk := func(queue []string, adj map[string][]link) (visited []string) {
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			visited = append(visited, id)
			if id != p.root && deadEnds[p.nodes[id].Type] {
				continue
			}
			for _, l := range sorted(adj[id]) {
				if !seen[l.to] {
					seen[l.to] = true
					p.from[l.to] = hop{id, l.rel}
					queue = append(queue, l.to)
				}
			}
		}
		return visited
	}
	// Edges point away from the target ("domain → ip → port → service"), so a
	// forward walk gives the natural route. What only hangs on by a backward
	// edge (an IP found through someone else's record) is added afterwards.
	reached := walk([]string{p.root}, out)
	for {
		var next []string
		for _, id := range reached {
			if id != p.root && deadEnds[p.nodes[id].Type] {
				continue
			}
			for _, l := range sorted(in[id]) {
				if !seen[l.to] {
					seen[l.to] = true
					p.from[l.to] = hop{id, l.rel}
					next = append(next, l.to)
				}
			}
		}
		if len(next) == 0 {
			return p
		}
		reached = walk(next, out)
	}
}

func (p *paths) to(id string) []Step {
	if p.nodes[id] == nil {
		return []Step{}
	}
	var rev []Step
	for cur := id; ; {
		n := p.nodes[cur]
		h, ok := p.from[cur]
		rev = append(rev, Step{ID: n.ID, Type: string(n.Kind()), Label: n.Label, Rel: h.rel})
		if !ok {
			break
		}
		cur = h.prev
	}
	if rev[len(rev)-1].ID != p.root {
		return []Step{} // not connected to the target: no route to show
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// Path returns the shortest route from the scan target to a node, both ends
// included; empty when there is none.
func Path(d graph.Delta, id string) []Step { return newPaths(d).to(id) }

// Findings lists every finding and CVE, open ones first, then by severity.
// d must be annotated (notes.Annotate) for statuses and tags to count.
func Findings(d graph.Delta) []Finding {
	p := newPaths(d)
	out := []Finding{}
	for _, n := range d.Nodes {
		if n == nil || n.Type != graph.NodeFinding && n.Type != graph.NodeCVE {
			continue
		}
		str := func(k string) string { s, _ := n.Props[k].(string); return s }
		f := Finding{
			ID: n.ID, Label: n.Label, Kind: string(n.Type),
			Severity: strings.ToLower(str("severity")), Description: str("description"),
			Evidence: str("evidence"), URL: str("url"), Note: str("pentester_note"),
			Status: str("pentester_status"), Guide: kb.Lookup(n.ID), Path: p.to(n.ID),
		}
		if n.Type == graph.NodeCVE {
			f.Description = str("summary")
			f.KEV, _ = n.Props["known_exploited"].(bool)
			f.EPSS, _ = n.Props["epss"].(float64)
			f.CVSS, _ = n.Props["score"].(float64)
		}
		if f.Severity == "" || f.Severity == "none" {
			f.Severity = "unknown"
		}
		switch {
		case risk.FalsePositive(n):
			f.Status = "fp"
		case f.Status == "":
			f.Status = "new"
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Open() != b.Open() {
			return a.Open()
		}
		if a.rank() != b.rank() {
			return a.rank() > b.rank()
		}
		if a.EPSS != b.EPSS {
			return a.EPSS > b.EPSS
		}
		return a.ID < b.ID
	})
	return out
}

// Summary is the one-screen overview of a scan.
type Summary struct {
	Score      int            `json:"score"` // risk of the worst host, 0–100
	Level      string         `json:"level"` // critical | high | medium | low | none
	Severities map[string]int `json:"severities"`
	KEV        int            `json:"kev"`
	Open       int            `json:"open"`
	Closed     int            `json:"closed"`
	Kinds      map[string]int `json:"kinds"` // node kind → count
	Top        []Finding      `json:"top"`   // the first things to fix
	Hosts      []HostScore    `json:"hosts"` // the riskiest hosts
	Partial    bool           `json:"partial"`
	ScannedAt  int64          `json:"scannedAt"`
}

// HostScore is one row of the host ranking.
type HostScore struct {
	ID    string `json:"id"`
	Host  string `json:"host"`
	Score int    `json:"score"`
	Level string `json:"level"`
}

const topN = 5

// Summarize computes the overview. d must be annotated.
func Summarize(d graph.Delta) Summary {
	s := Summary{
		Level: "none", Severities: map[string]int{}, Kinds: map[string]int{},
		Top: []Finding{}, Hosts: []HostScore{}, Partial: d.Partial, ScannedAt: d.ScannedAt,
	}
	for _, n := range d.Nodes {
		if n != nil {
			s.Kinds[string(n.Kind())]++
		}
	}
	for _, f := range Findings(d) {
		if !f.Open() {
			s.Closed++
			continue
		}
		s.Open++
		s.Severities[f.Severity]++
		if f.KEV {
			s.KEV++
		}
		if len(s.Top) < topN {
			s.Top = append(s.Top, f)
		}
	}
	for i, h := range risk.Rank(d) {
		if i == 0 {
			s.Score, s.Level = h.Score, h.Level
		}
		if i < topN {
			s.Hosts = append(s.Hosts, HostScore{ID: h.ID, Host: h.Host, Score: h.Score, Level: h.Level})
		}
	}
	return s
}
