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

// TestDVWALoginLive proves the automatic login flow end-to-end: with only a
// username and password (NO hand-captured session cookie), the scanner logs in
// to DVWA by itself, then the crawler and injector scan the authenticated area.
// DVWA's "security" level is a testing artefact, so it is still supplied as a
// plain cookie; the session (PHPSESSID) is obtained by LoginSource.
//
//	DVWA_URL=http://127.0.0.1:8080 go test ./internal/scan/ -run TestDVWALoginLive -v
func TestDVWALoginLive(t *testing.T) {
	base := os.Getenv("DVWA_URL")
	if base == "" {
		t.Skip("set DVWA_URL to exercise the live login flow")
	}
	base = strings.TrimRight(base, "/")

	defer func(u time.Duration) { sleepUnit = u }(sleepUnit)
	sleepUnit = time.Second

	g := graph.New()
	tg := core.ParseTarget("127.0.0.1")
	c := core.NewCollector(tg, g, newLogSink(&[]string{}))
	c.SetScope(core.NewScope(tg, true, nil))
	c.Node(graph.NodeIP, tg.IP, tg.IP, map[string]any{"root": true})
	c.Node(graph.NodeURL, base, base, map[string]any{"status": 200, "source": "probe"})

	cfg := config.Default()
	cfg.RateLimitPerHost = 50
	cfg.Crawl = true
	cfg.CrawlDepth = 3
	cfg.CrawlMaxURLs = 400
	// No DVWA_COOKIE: the login flow must obtain the session itself.
	cfg.LoginURL = base + "/login.php"
	cfg.LoginUsername = "admin"
	cfg.LoginPassword = "password"
	cfg.RequestHeaders = []string{"Cookie: security=low"} // DVWA security level only

	// 1. Log in — this is the feature under test.
	if err := (LoginSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.AuthCookie(), "PHPSESSID") {
		t.Fatalf("auto-login did not obtain a session cookie, got %q", c.AuthCookie())
	}
	t.Logf("auto-login session cookie: %s", c.AuthCookie())

	// 2. Crawl the authenticated area.
	if err := (CrawlSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	var vuln int
	for _, u := range c.ListByType(graph.NodeURL) {
		if strings.Contains(u, "/vulnerabilities/") {
			vuln++
		}
	}
	if vuln == 0 {
		t.Fatal("after auto-login the crawler reached no vulnerability pages")
	}
	t.Logf("crawler (auto-logged-in) discovered %d /vulnerabilities/ URLs", vuln)

	// 3. Inject on the discovered pages.
	if err := (InjectionSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, id := range c.ListByType(graph.NodeFinding) {
		kinds[strings.SplitN(strings.TrimPrefix(id, "finding:"), ":", 2)[0]] = true
	}
	for _, want := range []string{"sqli", "xss", "lfi", "cmdi"} {
		if !kinds[want] {
			t.Errorf("auto-login end-to-end: %s not detected", want)
		}
	}
}
