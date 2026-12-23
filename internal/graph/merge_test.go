package graph

import "testing"

// nmap finds "nginx 1.18.0", then Shodan reports the same port without a
// version: the empty value erased the known one and its CVEs with it.
func TestEmptyValueNeverErasesAKnownOne(t *testing.T) {
	g := New()
	g.AddNode(&Node{ID: "service:1", Props: map[string]any{"version": "1.18.0", "cpe": "x", "n": 1}})
	n, _ := g.AddNode(&Node{ID: "service:1", Props: map[string]any{"version": "", "cpe": nil, "n": 2, "new": ""}})
	if n.Props["version"] != "1.18.0" || n.Props["cpe"] != "x" || n.Props["n"] != 2 {
		t.Fatalf("%v", n.Props)
	}
}
