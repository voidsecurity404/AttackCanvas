package core

import (
	"testing"

	"attackcanvas/internal/graph"
)

// "localhost.example.com → 127.0.0.1" is a common record. Resolving it made the
// user's own computer (or a router in their network) a target of the scan.
func TestLocalAddressesOfAPublicTargetAreNotScanned(t *testing.T) {
	col := func(extra ...string) *Collector {
		tg := ParseTarget("example.com")
		c := NewCollector(tg, graph.New(), nil)
		c.SetScope(NewScope(tg, true, extra))
		return c
	}
	c := col()
	c.MarkResolved("example.com", "93.184.216.34")
	c.MarkResolved("www.example.com", "93.184.216.35")
	for host, ip := range map[string]string{
		"localhost.example.com": "127.0.0.1", "v6.example.com": "::1", "router.example.com": "192.168.1.1",
		"lan.example.com": "10.0.0.5", "meta.example.com": "169.254.169.254", "zero.example.com": "0.0.0.0",
	} {
		c.MarkResolved(host, ip)
		if c.InScope(ip) || c.InScope(host) {
			t.Errorf("%s → %s may be scanned", host, ip)
		}
	}
	if !c.InScope("93.184.216.35") || !c.InScope("www.example.com") {
		t.Error("a public host was refused")
	}

	// An internal target: its own address is local, so the others are expected.
	in := col()
	in.MarkResolved("db.example.com", "10.0.0.7")
	in.MarkResolved("example.com", "10.0.0.5")
	if !in.InScope("10.0.0.5") || !in.InScope("db.example.com") || !in.InScope("10.0.0.7") {
		t.Error("an internal target must stay scannable")
	}

	// Named explicitly in the scope.
	ex := col("10.0.0.0/8")
	ex.MarkResolved("db.example.com", "10.0.0.7")
	if !ex.InScope("10.0.0.7") || !ex.InScope("db.example.com") {
		t.Error("an address listed in the scope was refused")
	}
}
