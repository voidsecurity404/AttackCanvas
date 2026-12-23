package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/cve"
	"attackcanvas/internal/demo"
	"attackcanvas/internal/graph"
	"attackcanvas/internal/history"
	"attackcanvas/internal/insight"
)

type testAPI struct {
	t   *testing.T
	app *App
	url string
}

func newTestAPI(t *testing.T, a *App) testAPI {
	t.Helper()
	srv := httptest.NewServer(newRouter(a, fstest.MapFS{"index.html": {Data: []byte("ok")}}, accessOpts{}))
	t.Cleanup(srv.Close)
	return testAPI{t, a, srv.URL}
}

// call sends a request and decodes the JSON answer into out (may be nil).
func (c testAPI) call(method, path string, body, out any) int {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.url+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("%s %s: %v in %q", method, path, err, b)
		}
	}
	return resp.StatusCode
}

func TestDemoOverHTTP(t *testing.T) {
	a, _ := queueApp(t)
	c := newTestAPI(t, a)

	var o Overview
	if c.call("GET", "/api/overview", nil, &o); o.Demo || o.Level != "none" || o.Target != "" {
		t.Errorf("empty overview: %+v", o)
	}
	if st := c.call("POST", "/api/demo", map[string]any{}, nil); st != 200 {
		t.Fatalf("demo: HTTP %d", st)
	}
	if c.call("GET", "/api/overview", nil, &o); !o.Demo || o.KEV != 2 || o.Target != demo.Target || o.Change != nil {
		t.Errorf("demo overview: %+v", o)
	}
	var fs []insight.Finding
	c.call("GET", "/api/findings", nil, &fs)
	if len(fs) != o.Open || fs[0].ID != "cve:CVE-2021-44228" {
		t.Errorf("findings: %d, first %q", len(fs), fs[0].ID)
	}
	var steps []insight.Step
	if c.call("GET", "/api/path?id="+fs[0].ID, nil, &steps); len(steps) < 4 || steps[0].Label != demo.Target {
		t.Errorf("path: %+v", steps)
	}

	// The demo promises not to touch the network and not to fill the history.
	page := "https://www." + demo.Target
	for _, r := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/screenshot", map[string]any{"url": page, "auto": true}},
		{"GET", "/api/page?url=" + page, nil},
		{"POST", "/api/proxy/replay", map[string]any{}},
		{"POST", "/api/scan", map[string]any{"target": demo.Target, "consent": true}},
	} {
		if st := c.call(r.method, r.path, r.body, nil); st < 400 {
			t.Errorf("%s %s is allowed in the demo (HTTP %d)", r.method, r.path, st)
		}
	}
	if ts, _ := history.Targets(); len(ts) != 0 {
		t.Errorf("demo was written to the history: %+v", ts)
	}
	for _, f := range []string{"json", "html", "md", "csv", "sarif", "urls", "obsidian"} {
		if st := c.call("GET", "/api/export/"+f+"?target="+demo.Target, nil, nil); st != 200 {
			t.Errorf("export %s of the demo: HTTP %d", f, st)
		}
	}
}

func TestStatusFlowOverHTTP(t *testing.T) {
	a, _ := queueApp(t)
	c := newTestAPI(t, a)
	c.call("POST", "/api/demo", map[string]any{}, nil)
	const id = "finding:env-exposed:https://dev." + demo.Target

	find := func() insight.Finding {
		var fs []insight.Finding
		c.call("GET", "/api/findings", nil, &fs)
		for _, f := range fs {
			if f.ID == id {
				return f
			}
		}
		t.Fatal("finding lost")
		return insight.Finding{}
	}
	if st := c.call("PUT", "/api/notes", map[string]any{"node": id, "status": "fixed"}, nil); st != 200 {
		t.Fatalf("HTTP %d", st)
	}
	// Saving the text alone (what the note editor does) must keep the status.
	c.call("PUT", "/api/notes", map[string]any{"node": id, "text": "rotated keys", "tags": []string{"checked"}}, nil)
	if f := find(); f.Status != "fixed" || f.Note != "rotated keys" {
		t.Errorf("after editing the note: %+v", f)
	}
	a.mu.Lock()
	a.scannedAt = time.Now().Add(time.Hour) // a later scan found it again
	a.mu.Unlock()
	if f := find(); f.Status != "reopened" || !f.Open() {
		t.Errorf("still found after the fix: %q, want reopened", f.Status)
	}
	if st := c.call("PUT", "/api/notes", map[string]any{"node": id, "status": "nonsense"}, nil); st != 400 {
		t.Errorf("bad status: HTTP %d", st)
	}

	var out map[string]any
	st := c.call("POST", "/api/notes/bulk", map[string]any{"nodes": []string{id, "cve:CVE-2021-44228"}, "addTag": "fp"}, &out)
	if st != 200 || len(out) != 2 || find().Status != "fp" {
		t.Errorf("bulk: HTTP %d %v, status %q", st, out, find().Status)
	}
	if st := c.call("POST", "/api/notes/bulk", map[string]any{"nodes": []string{}, "addTag": "fp"}, nil); st != 400 {
		t.Errorf("empty bulk: HTTP %d", st)
	}
}

// oneShot finishes at once, adding the hosts it is told to.
type oneShot struct{ hosts *[]string }

func (oneShot) Name() string                { return "one" }
func (oneShot) Stage() core.Stage           { return core.StageDiscovery }
func (oneShot) Applicable(core.Target) bool { return true }
func (s oneShot) Run(_ context.Context, c *core.Collector) error {
	for _, h := range *s.hosts {
		c.Edge(c.HostID(c.Target.Domain), c.Node(graph.NodeSubdomain, h, h, nil), "subdomain")
	}
	return nil
}

func TestScanProfileAndChange(t *testing.T) {
	a, _ := queueApp(t)
	hosts := []string{"a.example.com"}
	var got config.Config
	a.buildSources = func(cfg config.Config, _ bool, _ *cve.Store) []core.Source {
		got = cfg
		return []core.Source{oneShot{&hosts}}
	}
	c := newTestAPI(t, a)
	idle := func() bool { r, _ := a.Status(); return !r }

	var e map[string]string
	if st := c.call("POST", "/api/scan", map[string]any{"target": "example.com", "profile": "bogus"}, &e); st != 400 || e["error"] == "" {
		t.Errorf("bogus profile: HTTP %d %v", st, e)
	}
	if !idle() {
		t.Fatal("a rejected scan left the app running")
	}
	c.call("POST", "/api/scan", map[string]any{"target": "example.com", "profile": "quick"}, nil)
	waitFor(t, "first scan", idle)
	if got.FuzzEnabled || !a.GetConfig().FuzzEnabled {
		t.Error("the profile must change this scan only, not the settings")
	}
	hosts = []string{"b.example.com", "c.example.com"}
	time.Sleep(5 * time.Millisecond) // scans are told apart by their start, stored in milliseconds
	c.call("POST", "/api/scan", map[string]any{"target": "example.com"}, nil)
	waitFor(t, "second scan", idle)
	var o Overview
	c.call("GET", "/api/overview", nil, &o)
	if o.Change == nil || o.Change.Added != 2 || o.Change.Removed != 1 || o.ScannedAt == 0 {
		t.Errorf("change: %+v", o)
	}

	// Opening the OLD scan must not show the difference of the newer two.
	l, _ := history.List("example.com")
	if len(l) != 2 {
		t.Fatalf("history: %+v", l)
	}
	oldest := l[len(l)-1].ID
	if strings.Compare(l[0].ID, oldest) < 0 {
		oldest = l[0].ID
	}
	if st := c.call("POST", "/api/history/example.com/"+oldest+"/open", map[string]any{}, nil); st != 200 {
		t.Fatalf("open: HTTP %d", st)
	}
	o = Overview{}
	if c.call("GET", "/api/overview", nil, &o); o.Change != nil {
		t.Errorf("an old scan shows a change: %+v", o.Change)
	}
}

func TestLanguageOverHTTP(t *testing.T) {
	a, _ := queueApp(t)
	c := newTestAPI(t, a)
	c.call("POST", "/api/demo", map[string]any{}, nil)
	cyr := regexp.MustCompile(`[а-яА-ЯёЁ][^"]*`)
	get := func(path string) string {
		resp, err := http.Get(c.url + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	for _, p := range []string{"/api/snapshot", "/api/overview", "/api/findings", "/api/risk", "/api/checks",
		"/api/export/html", "/api/export/md", "/api/export/csv", "/api/export/json", "/api/export/sarif",
		"/api/history/none.example/x?", "/api/page?url=x"} {
		sep := "?"
		if strings.Contains(p, "?") {
			sep = "&"
		}
		en, ru := get(p+sep+"lang=en"), get(p+sep+"lang=ru")
		if m := cyr.FindString(en); m != "" && !strings.HasPrefix(p, "/api/page") {
			t.Errorf("%s: Russian in the English answer: %q", p, m)
		}
		if strings.HasPrefix(p, "/api/export/html") && !cyr.MatchString(ru) {
			t.Errorf("%s: the Russian answer is not Russian", p)
		}
	}
	// The graph itself stays Russian: the language is chosen per reader.
	if n, _ := a.g.Get("finding:caa-missing:" + demo.Target); n.Label != "Нет записи CAA" {
		t.Errorf("stored label changed: %q", n.Label)
	}
	// Notes are the user's words, whatever they look like.
	c.call("PUT", "/api/notes", map[string]any{"node": "ip:192.0.2.10", "text": "Проверено"}, nil)
	if !strings.Contains(get("/api/notes?target="+demo.Target+"&lang=en"), `"Проверено"`) {
		t.Error("a user note was translated")
	}
	if st := c.call("PUT", "/api/language", map[string]any{"lang": "en"}, nil); st != 200 || a.GetConfig().Language != "en" {
		t.Errorf("language not saved: HTTP %d", st)
	}
	if st := c.call("PUT", "/api/language", map[string]any{"lang": "klingon"}, nil); st != 400 {
		t.Errorf("bad language: HTTP %d", st)
	}
}

// Log lines reach each tab in that tab's language.
func TestEventStreamLanguage(t *testing.T) {
	a, _ := queueApp(t)
	c := newTestAPI(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	read := func(lang, want string, wg *sync.WaitGroup) {
		defer wg.Done()
		req, _ := http.NewRequestWithContext(ctx, "GET", c.url+"/api/events?lang="+lang, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		for sc := bufio.NewScanner(resp.Body); sc.Scan(); {
			if strings.HasPrefix(sc.Text(), "data:") {
				if !strings.Contains(sc.Text(), want) {
					t.Errorf("%s: %s", lang, sc.Text())
				}
				return
			}
		}
		t.Errorf("%s: no event", lang)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go read("en", "subdomains found: 7", &wg)
	go read("ru", "найдено поддоменов: 7", &wg)
	waitFor(t, "subscribers", func() bool { a.hub.mu.Lock(); defer a.hub.mu.Unlock(); return len(a.hub.clients) == 2 })
	a.publish(evtLog, core.LogLine{Source: "crt.sh", Message: "найдено поддоменов: 7"})
	wg.Wait()
}

func TestAISummaryNeedsMatchingConsent(t *testing.T) {
	a, _ := queueApp(t)
	c := newTestAPI(t, a)
	if st := c.call("GET", "/api/ai", nil, nil); st != 400 {
		t.Errorf("off by default: HTTP %d", st)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), demo.Target) {
			t.Error("the target name was sent")
		}
		io.WriteString(w, `{"message":{"content":"Start with host-1."}}`)
	}))
	defer srv.Close()
	cfg := a.GetConfig()
	cfg.AIProvider, cfg.AIModel, cfg.AILocalURL = "local", "tiny", srv.URL
	if err := a.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if st := c.call("GET", "/api/ai", nil, nil); st != 400 {
		t.Errorf("no findings: HTTP %d", st)
	}
	c.call("POST", "/api/demo", map[string]any{}, nil)
	var p AIPreview
	if st := c.call("GET", "/api/ai", nil, &p); st != 200 || p.Destination != srv.URL || p.Brief == "" {
		t.Fatalf("preview: HTTP %d %+v", st, p)
	}
	for _, bad := range []map[string]any{{}, {"digest": "x", "destination": p.Destination, "model": p.Model}, {"digest": p.Digest, "destination": "https://api.anthropic.com", "model": p.Model}} {
		if st := c.call("POST", "/api/ai", bad, nil); st != 409 {
			t.Errorf("%v: HTTP %d, want 409", bad, st)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("something was sent without matching consent")
	}
	var out struct{ Text string }
	if st := c.call("POST", "/api/ai", map[string]any{"digest": p.Digest, "destination": p.Destination, "model": p.Model}, &out); st != 200 || out.Text == "" || strings.Contains(out.Text, "host-1") {
		t.Errorf("HTTP %d %q", st, out.Text)
	}
}
