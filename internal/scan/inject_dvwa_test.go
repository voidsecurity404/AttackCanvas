package scan

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// TestDVWALive runs the real active scanner against a live DVWA (Damn Vulnerable
// Web Application). It is skipped unless DVWA_URL is set, so ordinary `go test`
// never needs a container; the DVWA runner script sets DVWA_URL and DVWA_COOKIE
// (an authenticated PHPSESSID plus security=low).
//
//	DVWA_URL=http://127.0.0.1:4280 DVWA_COOKIE="PHPSESSID=…; security=low" \
//	    go test ./internal/scan/ -run TestDVWALive -v
func TestDVWALive(t *testing.T) {
	base := os.Getenv("DVWA_URL")
	if base == "" {
		t.Skip("set DVWA_URL (and DVWA_COOKIE) to scan a live DVWA")
	}
	base = strings.TrimRight(base, "/")

	// DVWA is a real server whose SLEEP() payloads take real seconds, so use the
	// production timing unit (not the shrunken one the local-server tests set):
	// realistic thresholds are what keep a non-delaying payload from being
	// misread as time-based under network jitter.
	defer func(u time.Duration) { sleepUnit = u }(sleepUnit)
	sleepUnit = time.Second

	g := graph.New()
	tg := core.ParseTarget("127.0.0.1")
	logs := &[]string{}
	c := core.NewCollector(tg, g, newLogSink(logs))
	c.SetScope(core.NewScope(tg, true, nil))
	c.Node(graph.NodeIP, tg.IP, tg.IP, map[string]any{"root": true})

	// DVWA's vulnerable endpoints at security=low. The GET ones carry their
	// Submit field; the command-injection page is a POST form found by the
	// scanner itself.
	for _, u := range []string{
		base + "/vulnerabilities/sqli/?id=1&Submit=Submit",
		base + "/vulnerabilities/sqli_blind/?id=1&Submit=Submit",
		base + "/vulnerabilities/xss_r/?name=hello",
		base + "/vulnerabilities/xss_s/",
		base + "/vulnerabilities/fi/?page=include.php",
		base + "/vulnerabilities/exec/",
		base + "/vulnerabilities/open_redirect/?redirect=info.php",
	} {
		c.Node(graph.NodeURL, u, u, map[string]any{"status": 200, "source": "seed"})
	}

	cfg := config.Default()
	cfg.RateLimitPerHost = 50
	if cookie := os.Getenv("DVWA_COOKIE"); cookie != "" {
		cfg.RequestHeaders = []string{"Cookie: " + cookie}
	}

	if err := (InjectionSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}

	kinds := map[string]bool{}
	var found []string
	for _, id := range c.ListByType(graph.NodeFinding) {
		kind := strings.SplitN(strings.TrimPrefix(id, "finding:"), ":", 2)[0]
		kinds[kind] = true
		if n, ok := c.GetNode(graph.NodeFinding, id); ok {
			found = append(found, kind+": "+n.Label)
		}
	}
	sort.Strings(found)
	for _, f := range found {
		t.Log("✔ " + f)
	}
	for _, line := range *logs {
		if strings.Contains(line, "уязвим") {
			t.Log(line)
		}
	}

	// DVWA at low security is vulnerable to all of these; each must be confirmed.
	for _, want := range []string{"sqli", "xss", "lfi", "cmdi"} {
		if !kinds[want] {
			t.Errorf("DVWA: %s was not detected", want)
		}
	}
	if len(found) == 0 {
		t.Fatal("no findings at all — check DVWA_COOKIE (login + security=low)")
	}
}
