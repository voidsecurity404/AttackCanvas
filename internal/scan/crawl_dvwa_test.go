package scan

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// TestDVWACrawlLive proves the end-to-end discovery path against a live DVWA:
// seed ONLY the site root (as a real scan has after the HTTP probe), let the
// crawler follow links to find the vulnerable pages by itself, then let the
// injection scanner find vulnerabilities on those crawler-discovered pages.
// Skipped unless DVWA_URL is set; the DVWA runner script also sets DVWA_COOKIE.
//
//	DVWA_URL=http://127.0.0.1:8080 DVWA_COOKIE="PHPSESSID=…; security=low" \
//	    go test ./internal/scan/ -run TestDVWACrawlLive -v
func TestDVWACrawlLive(t *testing.T) {
	base := os.Getenv("DVWA_URL")
	if base == "" {
		t.Skip("set DVWA_URL (and DVWA_COOKIE) to crawl a live DVWA")
	}
	base = strings.TrimRight(base, "/")

	defer func(u time.Duration) { sleepUnit = u }(sleepUnit)
	sleepUnit = time.Second // real SLEEP() payloads take real seconds

	g := graph.New()
	tg := core.ParseTarget("127.0.0.1")
	logs := &[]string{}
	c := core.NewCollector(tg, g, newLogSink(logs))
	c.SetScope(core.NewScope(tg, true, nil))
	c.Node(graph.NodeIP, tg.IP, tg.IP, map[string]any{"root": true})

	// The whole scan starts from nothing but the live root — no seeded pages.
	c.Node(graph.NodeURL, base, base, map[string]any{"status": 200, "source": "probe"})

	cfg := config.Default()
	cfg.RateLimitPerHost = 50
	cfg.Crawl = true
	cfg.CrawlDepth = 3
	cfg.CrawlMaxURLs = 400
	if cookie := os.Getenv("DVWA_COOKIE"); cookie != "" {
		cfg.RequestHeaders = []string{"Cookie: " + cookie}
	}

	// 1. Crawl: the scanner must reach the vulnerability pages on its own.
	if err := (CrawlSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	var vulnPages int
	for _, u := range c.ListByType(graph.NodeURL) {
		if strings.Contains(u, "/vulnerabilities/") {
			vulnPages++
		}
	}
	t.Logf("crawler discovered %d /vulnerabilities/ URLs", vulnPages)
	if vulnPages == 0 {
		t.Fatal("crawler reached no vulnerability pages — check DVWA_COOKIE (login + security=low)")
	}

	// 2. Inject: findings must come from the crawler-discovered pages.
	if err := (InjectionSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, id := range c.ListByType(graph.NodeFinding) {
		kind := strings.SplitN(strings.TrimPrefix(id, "finding:"), ":", 2)[0]
		kinds[kind] = true
		if n, ok := c.GetNode(graph.NodeFinding, id); ok {
			t.Log("✔ " + kind + ": " + n.Label)
		}
	}
	for _, want := range []string{"sqli", "xss", "lfi", "cmdi"} {
		if !kinds[want] {
			t.Errorf("end-to-end: %s not detected via crawled pages", want)
		}
	}
}
