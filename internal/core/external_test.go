package core

import (
	"testing"

	"attackcanvas/internal/graph"
)

// The NS/MX servers of a domain belong to other organisations. They used to be
// shown as "subdomains" of the target (hera.ns.cloudflare.com under example.com).
func TestForeignHostsAreMarkedExternal(t *testing.T) {
	tgt := ParseTarget("example.co.uk")
	c := NewCollector(tgt, graph.New(), nil)
	c.SetScope(NewScope(tgt, true, []string{"example.net", "!secret.example.co.uk"}))
	for host, want := range map[string]bool{
		"www.example.co.uk":      false,
		"secret.example.co.uk":   false, // excluded from probing, still the target's own name
		"api.example.net":        false, // extra scope: the user says it is theirs
		"hera.ns.cloudflare.com": true,
		"evilexample.co.uk":      true, // no dot boundary
	} {
		c.Node(graph.NodeSubdomain, host, host, nil)
		n, ok := c.GetNode(graph.NodeSubdomain, host)
		if !ok {
			t.Fatalf("%s: node missing (its id must stay subdomain:…)", host)
		}
		if got := n.IsExternal(); got != want {
			t.Errorf("%s: external = %v, want %v", host, got, want)
		}
	}
}

// With an IP target there is no "own" domain to compare with.
func TestIPTargetHasNoExternalHosts(t *testing.T) {
	c := NewCollector(ParseTarget("1.1.1.1"), graph.New(), nil)
	c.Node(graph.NodeSubdomain, "one.one.one.one", "one.one.one.one", nil)
	n, _ := c.GetNode(graph.NodeSubdomain, "one.one.one.one")
	if n.IsExternal() {
		t.Error("PTR name of an IP target marked external")
	}
}

// Marking must not write into the props map the caller passed in.
func TestExternalDoesNotMutateCallerProps(t *testing.T) {
	c := NewCollector(ParseTarget("example.com"), graph.New(), nil)
	props := map[string]any{"via": "ns"}
	c.Node(graph.NodeSubdomain, "ns1.other.net", "ns1.other.net", props)
	if _, ok := props["external"]; ok {
		t.Error("caller's map was modified")
	}
}
