package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
	"attackcanvas/internal/history"
)

// After opening a stored scan of another target, requests sent to the proxy
// were checked against the scope of the PREVIOUS scan, and after a restart
// against no scope at all.
func TestProxyReplayUsesTheScopeOfTheOpenScan(t *testing.T) {
	a, _ := queueApp(t)
	got := make(chan string, 8)
	proxy := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.URL.Host }))
	defer proxy.Close()
	a.cfg.ProxyURL = proxy.URL
	a.cfg.ScopeStrict = true
	d := graph.Delta{}
	for _, u := range []string{"http://www.new.example/a", "http://stranger.test/b"} {
		d.Nodes = append(d.Nodes, &graph.Node{ID: "url:" + u, Type: graph.NodeURL, Label: u, Props: map[string]any{"status": 200}})
	}
	if _, err := history.Save("new.example", d); err != nil {
		t.Fatal(err)
	}
	l, _ := history.List("new.example")
	a.scope, a.scopeSet = core.NewScope(core.ParseTarget("old.example"), true, nil), true
	for _, name := range []string{"after another scan", "after a restart"} {
		if _, err := a.OpenScan("new.example", l[0].ID); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		a.handleProxyReplay(w, httptest.NewRequest("POST", "/", nil))
		close(got)
		var hosts []string
		for h := range got {
			hosts = append(hosts, h)
		}
		if len(hosts) != 1 || hosts[0] != "www.new.example" {
			t.Errorf("%s: requests went to %v (%s)", name, hosts, strings.TrimSpace(w.Body.String()))
		}
		got = make(chan string, 8)
		a.scope, a.scopeSet = core.Scope{}, false
	}
}

// Ctrl+C: the running scan is stored (as partial), and open browser tabs do not
// hold the program for five seconds.
func TestStopSavesTheScanAndClosesStreams(t *testing.T) {
	a, g := queueApp(t)
	srv := httptest.NewServer(newRouter(a, fstest.MapFS{"index.html": {Data: []byte("x")}}, accessOpts{}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := a.startScan(ScanRequest{Target: "a.com"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the scan to run", func() bool { g.mu.Lock(); defer g.mu.Unlock(); return len(*g.seen) == 1 })

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	start := time.Now()
	a.stop(ctx)
	if err := srv.Config.Shutdown(ctx); err != nil || time.Since(start) > 2*time.Second {
		t.Errorf("shutdown took %v: %v", time.Since(start), err)
	}
	if l, _ := history.List("a.com"); len(l) != 1 || !l[0].Partial {
		t.Errorf("stored scans: %+v", l)
	}
}

// The report is about the graph on screen; a request without (or with a stale)
// target name must not print another name on it.
func TestExportNamesTheOpenTarget(t *testing.T) {
	a := &App{cfg: config.Default(), g: graph.New(), hub: NewHub(), ctx: context.Background(), target: "real.example"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/export/md?target="+url.QueryEscape("typed.example"), nil)
	r.SetPathValue("format", "md")
	a.handleExport(w, r)
	if b := w.Body.String(); !strings.Contains(b, "real.example") || strings.Contains(b, "typed.example") {
		t.Errorf("report: %s", b)
	}
}
