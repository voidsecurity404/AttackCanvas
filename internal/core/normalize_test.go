package core

import (
	"testing"

	"attackcanvas/internal/graph"
)

func TestParseTargetNormalises(t *testing.T) {
	cases := map[string]string{
		"HTTPS://Example.com/a":            "example.com",
		"https://user:pw@example.com:8443": "example.com",
		"ftp://example.com":                "example.com",
		"пример.рф":                        "xn--e1afmkfd.xn--p1ai",
		"https://Bücher.example/":          "xn--bcher-kva.example",
	}
	for in, want := range cases {
		if got := ParseTarget(in); got.Domain != want || !got.Valid {
			t.Errorf("ParseTarget(%q) = %+v, want domain %q", in, got, want)
		}
	}
	// One address, one spelling: history and notes are keyed by it.
	for _, in := range []string{"2606:4700:0:0:0:0:0:1111", "[2606:4700::1111]:443", "2606:4700::1111"} {
		if got := ParseTarget(in); got.IP != "2606:4700::1111" || !got.Valid {
			t.Errorf("ParseTarget(%q) = %+v", in, got)
		}
	}
}

// The extra scope is a written permission: naming one host of a partner does
// not permit the partner's whole domain.
func TestExtraScopeIsNotWidened(t *testing.T) {
	s := NewScope(ParseTarget("example.com"), true, []string{"api.partner.org", "*.lab.other.net", "203.0.113.7", "2001:db8::5"})
	for h, want := range map[string]bool{
		"api.partner.org": true, "v2.api.partner.org": true, "partner.org": false, "www.partner.org": false,
		"lab.other.net": true, "x.lab.other.net": true, "other.net": false,
		"203.0.113.7": true, "203.0.113.8": false, "2001:db8:0:0::5": true, "2001:db8::6": false,
		"www.example.com": true,
	} {
		if got := s.Allows(h); got != want {
			t.Errorf("Allows(%q) = %v, want %v", h, got, want)
		}
	}
}

// DNS answers come in any letter case; one host is one node.
func TestHostNamesAreCaseInsensitive(t *testing.T) {
	g := graph.New()
	c := NewCollector(ParseTarget("example.com"), g, nil)
	a := c.Node(graph.NodeSubdomain, "Mail.Example.COM.", "Mail.Example.COM.", nil)
	b := c.Node(graph.NodeSubdomain, "mail.example.com", "mail.example.com", nil)
	if a != b || c.HostID("MAIL.example.com") != b {
		t.Fatalf("ids %q, %q, HostID %q", a, b, c.HostID("MAIL.example.com"))
	}
	if n, _ := g.Counts(); n != 1 {
		t.Fatalf("%d nodes for one host", n)
	}
	if n, _ := g.Copy(a); n.Label != "mail.example.com" {
		t.Fatalf("label %q", n.Label)
	}
}
