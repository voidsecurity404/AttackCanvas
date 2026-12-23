package recon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// Past the cap, a random subset was kept: the monitor then reported "new" and
// "gone" URLs on every run.
func TestURLScanKeepsTheSameURLs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var rs []string
		for i := 0; i < urlscanMaxURLs*2; i++ {
			rs = append(rs, fmt.Sprintf(`{"page":{"domain":"example.com","url":"https://example.com/p%d"}}`, i))
		}
		fmt.Fprint(w, `{"results":[`+strings.Join(rs, ",")+`]}`)
	}))
	defer srv.Close()
	run := func() string {
		g := graph.New()
		tg := core.ParseTarget("example.com")
		c := core.NewCollector(tg, g, nil)
		c.Node(graph.NodeDomain, tg.Domain, tg.Domain, nil)
		if err := (URLScanSource{Cfg: config.Config{}, Base: srv.URL}).Run(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		urls := g.ListByType(graph.NodeURL)
		if len(urls) != urlscanMaxURLs {
			t.Fatalf("%d URLs", len(urls))
		}
		m := map[string]bool{}
		for _, u := range urls {
			m[u] = true
		}
		return fmt.Sprint(m) // maps print sorted
	}
	if first, second := run(), run(); first != second {
		t.Fatal("two identical answers gave different URL sets")
	}
}

// A zone may answer every name below one subdomain only ("*.dev.example.com").
func TestPermutationsSkipWildcardParentZones(t *testing.T) {
	g := graph.New()
	tg := core.ParseTarget("example.com")
	c := core.NewCollector(tg, g, nil)
	c.Node(graph.NodeDomain, tg.Domain, tg.Domain, nil)
	c.Node(graph.NodeSubdomain, "api.dev.example.com", "api.dev.example.com", nil)
	src := PermutationSource{Lookup: func(_ context.Context, host string, _ int) []string {
		if strings.HasSuffix(host, ".dev.example.com") {
			return []string{"192.0.2.9"}
		}
		return nil
	}}
	if err := src.Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if n := len(g.ListByType(graph.NodeSubdomain)); n != 1 {
		t.Fatalf("%d subdomains, the wildcard zone was taken for real hosts", n)
	}
}

// One name server that never answers must not hold up every other name.
func TestResolveRunsInParallelWithTimeouts(t *testing.T) {
	old, oldT := lookupIPs, resolveTimeout
	defer func() { lookupIPs, resolveTimeout = old, oldT }()
	resolveTimeout = 200 * time.Millisecond
	var calls atomic.Int32
	lookupIPs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		calls.Add(1)
		if strings.HasPrefix(host, "dead") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []net.IPAddr{{IP: net.IPv4(192, 0, 2, 1)}}, nil
	}
	g := graph.New()
	c := core.NewCollector(core.ParseTarget("example.com"), g, nil)
	for i := 0; i < 20; i++ {
		for _, p := range []string{"dead", "ok"} {
			h := fmt.Sprintf("%s%d.example.com", p, i)
			c.Node(graph.NodeSubdomain, h, h, nil)
		}
	}
	start := time.Now()
	if err := (ResolveSource{}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("took %v for 40 names", d)
	}
	if _, edges := g.Counts(); edges != 20 || calls.Load() != 40 {
		t.Errorf("%d edges after %d lookups", edges, calls.Load())
	}
}
