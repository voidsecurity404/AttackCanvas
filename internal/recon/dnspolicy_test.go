package recon

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"testing"

	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

func dkimRecord(t *testing.T, bits int) string {
	t.Helper()
	t.Setenv("GODEBUG", "rsa1024min=0")
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

func TestDKIMKeyBits(t *testing.T) {
	if b, ok := dkimKeyBits(dkimRecord(t, 1024)); !ok || b != 1024 {
		t.Errorf("1024: %d %v", b, ok)
	}
	if b, ok := dkimKeyBits("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="); !ok || b != 0 {
		t.Errorf("ed25519: %d %v", b, ok)
	}
	for _, r := range []string{"v=DKIM1; p=", "v=spf1 -all", "", "v=DKIM1; p=!!!", "v=other; p=AAAA"} {
		if _, ok := dkimKeyBits(r); ok {
			t.Errorf("accepted %q", r)
		}
	}
}

var errNX = &net.DNSError{Err: "no such host", IsNotFound: true}

func runPolicy(t *testing.T, target string, s DNSPolicySource) *graph.Graph {
	t.Helper()
	g := graph.New()
	tgt := core.ParseTarget(target)
	c := core.NewCollector(tgt, g, nil)
	c.Node(graph.NodeDomain, tgt.Domain, tgt.Domain, map[string]any{"root": true})
	if err := s.Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return g
}

func has(g *graph.Graph, id string) bool { _, ok := g.Get(id); return ok }

func TestDNSPolicyFindings(t *testing.T) {
	weak := dkimRecord(t, 1024)
	g := runPolicy(t, "example.com", DNSPolicySource{
		txt: func(_ context.Context, name string) ([]string, error) {
			if name == "google._domainkey.example.com" {
				return []string{weak}, nil
			}
			return nil, errNX
		},
		mx:  func(context.Context, string) (bool, error) { return true, nil },
		caa: func(context.Context, string) ([]string, error) { return nil, nil },
	})
	for _, id := range []string{"finding:dkim-weak:google.example.com", "finding:mta-sts-missing:example.com", "finding:caa-missing:example.com"} {
		if !has(g, id) {
			t.Errorf("%s missing", id)
		}
	}
}

// A DNS failure means "unknown": it must never be reported as "missing".
func TestDNSPolicyFailuresAreNotFindings(t *testing.T) {
	boom := errors.New("SERVFAIL")
	g := runPolicy(t, "example.com", DNSPolicySource{
		txt: func(context.Context, string) ([]string, error) { return nil, boom },
		mx:  func(context.Context, string) (bool, error) { return true, nil },
		caa: func(context.Context, string) ([]string, error) { return nil, boom },
	})
	if n, _ := g.Counts(); n != 1 {
		t.Errorf("lookup failures produced findings: %v", g.ListByType(graph.NodeFinding))
	}
}

func TestDNSPolicyGoodDomainAndWildcard(t *testing.T) {
	weak := dkimRecord(t, 1024)
	g := runPolicy(t, "mail.example.co.uk", DNSPolicySource{
		txt: func(_ context.Context, name string) ([]string, error) {
			if name == "_mta-sts.mail.example.co.uk" {
				return []string{"v=STSv1; id=1"}, nil
			}
			return []string{weak}, nil // wildcard: answers for every selector
		},
		mx: func(context.Context, string) (bool, error) { return true, nil },
		caa: func(_ context.Context, name string) ([]string, error) {
			if name == "example.co.uk" { // inherited from the parent
				return []string{"issue letsencrypt.org"}, nil
			}
			if name == "co.uk" {
				t.Error("walked above the organisational domain")
			}
			return nil, nil
		},
	})
	if l := g.ListByType(graph.NodeFinding); len(l) != 0 {
		t.Errorf("unexpected findings: %v", l)
	}
	n, _ := g.Get("domain:mail.example.co.uk")
	if n.Props["mta_sts"] != true || n.Props["caa"] == nil || n.Props["dkim_selectors"] != nil {
		t.Errorf("props: %v", n.Props)
	}
}
