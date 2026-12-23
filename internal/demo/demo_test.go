package demo

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
	"attackcanvas/internal/insight"
)

func TestDemoIsConsistent(t *testing.T) {
	d, tm := Scan()
	if again, _ := Scan(); !reflect.DeepEqual(d, again) {
		t.Error("the demo must be deterministic")
	}
	if len(tm) == 0 || !core.ParseTarget(Target).Valid {
		t.Error("no timings or invalid target")
	}
	linked := map[string]bool{}
	for _, e := range d.Edges {
		linked[e.Source], linked[e.Target] = true, true
	}
	for _, n := range d.Nodes {
		if !linked[n.ID] {
			t.Errorf("%s floats without any connection", n.ID)
		}
		if n.Label == "" {
			t.Errorf("%s has no label", n.ID)
		}
	}
	s := insight.Summarize(d)
	if s.Level != "critical" || s.KEV != 2 || len(s.Top) != 5 {
		t.Errorf("the demo should show the interesting case: %+v", s)
	}
	for _, f := range insight.Findings(d) {
		if len(f.Path) < 2 {
			t.Errorf("%s: no attack path", f.ID)
		}
		if f.Guide.Fix == "" {
			t.Errorf("%s: no fix", f.ID)
		}
	}
}

// The demo must never point at a real host or address.
func TestDemoUsesReservedNamesOnly(t *testing.T) {
	var nets []*net.IPNet
	for _, c := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		_, n, _ := net.ParseCIDR(c)
		nets = append(nets, n)
	}
	d, _ := Scan()
	for _, n := range d.Nodes {
		switch n.Type {
		case graph.NodeDomain, graph.NodeSubdomain:
			if !strings.HasSuffix(n.Label, ".example") {
				t.Errorf("real host name in the demo: %s", n.Label)
			}
		case graph.NodeIP:
			ip, ok := net.ParseIP(n.Label), false
			for _, r := range nets {
				ok = ok || r.Contains(ip)
			}
			if !ok {
				t.Errorf("real address in the demo: %s", n.Label)
			}
		}
	}
}
