package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"attackcanvas/internal/config"
	"attackcanvas/internal/history"
	"attackcanvas/internal/project"
)

func rawAPI(t *testing.T, a *App) func(method, path, body string) (int, string, string) {
	h := newRouter(a, fstest.MapFS{"index.html": {Data: []byte("<html>app")}, "assets/a.js": {Data: []byte("js")}}, accessOpts{})
	return func(method, path, body string) (int, string, string) {
		r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		b, _ := io.ReadAll(w.Result().Body)
		return w.Code, w.Header().Get("Content-Type"), string(b)
	}
}

// A mistyped or removed API address answered 200 with the web page.
func TestUnknownAPIAddressIsNotThePage(t *testing.T) {
	a, _ := queueApp(t)
	call := rawAPI(t, a)
	for _, q := range [][2]string{{"GET", "/api/nope"}, {"GET", "/api/"}, {"POST", "/api/snapshot"}, {"GET", "/api/scan"}} {
		code, ctype, body := call(q[0], q[1], "")
		if code != 404 && code != 405 || strings.Contains(body, "<html>") || !strings.HasPrefix(ctype, "application/json") {
			t.Errorf("%s %s: %d %s %q", q[0], q[1], code, ctype, body)
		}
	}
	for p, want := range map[string]string{"/": "<html>app", "/some/page": "<html>app", "/assets/a.js": "js"} {
		if code, _, body := call("GET", p, ""); code != 200 || body != want {
			t.Errorf("%s: %d %q", p, code, body)
		}
	}
}

// A script that changes one setting erased all the others, API keys included.
func TestPartialConfigKeepsTheRest(t *testing.T) {
	a, _ := queueApp(t)
	cfg := config.Default()
	cfg.ShodanKey, cfg.MaxConcurrent, cfg.ExtraScope = "secret-key", 7, []string{"a.test"}
	if err := a.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if code, _, b := rawAPI(t, a)("PUT", "/api/config", `{"nuclei":true}`); code != 200 {
		t.Fatal(code, b)
	}
	got := a.GetConfig()
	if !got.Nuclei || got.ShodanKey != "secret-key" || got.MaxConcurrent != 7 || len(got.ExtraScope) != 1 {
		t.Errorf("%+v", got)
	}
	if code, _, _ := rawAPI(t, a)("PUT", "/api/config", `{"shodan_key":"","extra_scope":[]}`); code != 200 {
		t.Fatal(code)
	}
	if got := a.GetConfig(); got.ShodanKey != "" || len(got.ExtraScope) != 0 {
		t.Errorf("a cleared setting came back: %+v", got)
	}
}

func TestTooLargeBodySaysSo(t *testing.T) {
	a, _ := queueApp(t)
	code, _, body := rawAPI(t, a)("POST", "/api/scope/parse", `{"text":"`+strings.Repeat("a", 2<<20)+`"}`)
	if code != http.StatusRequestEntityTooLarge || strings.Contains(body, "EOF") {
		t.Errorf("%d %s", code, body)
	}
}

func TestMonitorRoutesWithoutAMonitor(t *testing.T) {
	a, _ := queueApp(t)
	a.monitor = nil
	call := rawAPI(t, a)
	for _, q := range [][3]string{{"GET", "/api/monitor", ""}, {"POST", "/api/monitor", `{"target":"x.test"}`}, {"DELETE", "/api/monitor/x.test", ""}} {
		if code, _, body := call(q[0], q[1], q[2]); code >= 500 && code != 503 {
			t.Errorf("%s: %d %s", q[0], code, body)
		}
	}
}

func TestScreenshotServesOnlyItsFolder(t *testing.T) {
	a, _ := queueApp(t)
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	dir := filepath.Join(cache, "attackcanvas", "screenshots")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a.png"), []byte("PNG"), 0o600)
	os.WriteFile(filepath.Join(cache, "secret"), []byte("no"), 0o600)
	call := rawAPI(t, a)
	if code, _, b := call("GET", "/api/screenshot?path="+dir+"/a.png", ""); code != 200 || b != "PNG" {
		t.Errorf("own image: %d %q", code, b)
	}
	for _, p := range []string{dir + "/../../secret", cache + "/secret", "/etc/passwd", dir, "", "a.png"} {
		if code, _, b := call("GET", "/api/screenshot?path="+p, ""); code != 403 {
			t.Errorf("%q: %d %q", p, code, b)
		}
	}
	// A scan made under the old name of the program.
	old := filepath.Join(cache, "osint-forge", "screenshots")
	if code, _, b := call("GET", "/api/screenshot?path="+old+"/a.png", ""); code != 200 || b != "PNG" {
		t.Errorf("image of an old scan: %d %q", code, b)
	}
	if code, _, _ := call("GET", "/api/screenshot?path="+old+"/../../secret", ""); code != 403 {
		t.Errorf("way out through the old folder: %d", code)
	}
	if code, _, _ := call("GET", "/api/screenshot?path="+dir+"/none.png", ""); code != 404 {
		t.Errorf("missing image: %d", code)
	}
}

// Every address the web page uses, with an empty app and with odd input: the
// answer is JSON, never a crash or an "internal error".
func TestEveryRoute(t *testing.T) {
	a, _ := queueApp(t)
	var err error
	if a.projects, err = project.Open(filepath.Join(t.TempDir(), "p.json")); err != nil {
		t.Fatal(err)
	}
	a.monitor = NewMonitor(a)
	api := newTestAPI(t, a)
	for _, c := range []struct {
		method, path string
		body         any
		want         int
	}{
		{"GET", "/api/status", nil, 200},
		{"GET", "/api/parse?target=https://Example.com/x", nil, 200},
		{"GET", "/api/snapshot", nil, 200},
		{"GET", "/api/diff?target=example.com", nil, 200},
		{"GET", "/api/diff", nil, 200},
		{"GET", "/api/config", nil, 200},
		{"GET", "/api/nmap", nil, 200},
		{"GET", "/api/timings", nil, 200},
		{"GET", "/api/page?url=file:///etc/passwd", nil, 502},
		{"GET", "/api/history", nil, 200},
		{"GET", "/api/history/example.com", nil, 200},
		{"GET", "/api/history/%2e%2e", nil, 200},
		{"GET", "/api/history/example.com/compare", nil, 404},
		{"POST", "/api/history/example.com/1/open", map[string]any{}, 409},
		{"DELETE", "/api/history/example.com/1", nil, 404},
		{"GET", "/api/notes?target=example.com", nil, 200},
		{"PUT", "/api/notes", map[string]any{"target": "example.com", "node": "ip:1", "tags": []string{"vuln"}}, 200},
		{"PUT", "/api/notes", map[string]any{"target": "example.com", "node": "ip:1", "status": "nonsense"}, 400},
		{"POST", "/api/notes/bulk", map[string]any{"target": "example.com", "nodes": []string{"ip:1", "ip:2"}, "addTag": "fp"}, 200},
		{"GET", "/api/monitor", nil, 200},
		{"POST", "/api/monitor", map[string]any{"target": "example.com", "intervalMin": 1}, 200},
		{"POST", "/api/monitor", map[string]any{"target": "not a target"}, 400},
		{"DELETE", "/api/monitor/example.com", nil, 200},
		{"POST", "/api/notify/test", map[string]any{}, 400},
		{"GET", "/api/projects", nil, 200},
		{"POST", "/api/projects", map[string]any{"name": ""}, 400},
		{"PUT", "/api/projects/none", map[string]any{"name": "x", "targets": []string{"a.test"}}, 400},
		{"DELETE", "/api/projects/none", nil, 200},
		{"POST", "/api/projects/none/scan", map[string]any{}, 400},
		{"POST", "/api/scope/parse", map[string]any{"text": "a.test\n!b.a.test"}, 200},
		{"GET", "/api/queue", nil, 200},
		{"GET", "/api/checks", nil, 200},
		{"GET", "/api/risk", nil, 200},
		{"GET", "/api/overview", nil, 200},
		{"POST", "/api/proxy/replay", map[string]any{}, 400},
		{"POST", "/api/scan", map[string]any{"target": "???"}, 400},
		{"POST", "/api/scan", map[string]any{"target": "a.test", "profile": "nonsense"}, 400},
		{"POST", "/api/screenshot", map[string]any{"url": "ftp://x"}, 400},
		{"POST", "/api/cancel", map[string]any{}, 200},
	} {
		var out any
		if code := api.call(c.method, c.path, c.body, &out); code != c.want {
			t.Errorf("%s %s: %d, want %d (%v)", c.method, c.path, code, c.want, out)
		}
	}
	for _, m := range []string{"POST", "PUT"} {
		for _, p := range []string{"/api/scan", "/api/config", "/api/notes", "/api/projects", "/api/monitor"} {
			if code, _, b := rawAPI(t, a)(m, p, "{broken"); code != 400 && code != 404 && code != 405 {
				t.Errorf("%s %s with broken JSON: %d %s", m, p, code, b)
			}
		}
	}
}

func TestProjectLifeCycle(t *testing.T) {
	a, g := queueApp(t)
	close(g.release)
	a.projects, _ = project.Open(filepath.Join(t.TempDir(), "p.json"))
	api := newTestAPI(t, a)
	var p project.Project
	if code := api.call("POST", "/api/projects", map[string]any{"name": " Acme ", "targets": []string{"a.test", "https://B.test/x", "A.test", "??"}}, &p); code != 200 || p.ID == "" || p.Name != "Acme" || len(p.Targets) != 2 {
		t.Fatalf("%d %+v", code, p)
	}
	p.Name = "New"
	var q project.Project
	if code := api.call("PUT", "/api/projects/"+p.ID, p, &q); code != 200 || q.Name != "New" || !q.Created.Equal(p.Created) {
		t.Fatalf("%d %+v", code, q)
	}
	var res map[string]any
	if code := api.call("POST", "/api/projects/"+p.ID+"/scan", map[string]any{"consent": false}, &res); code != 200 || res["queued"] != 2.0 {
		t.Fatalf("%d %v", code, res)
	}
	waitFor(t, "both scans", func() bool {
		ts, _ := history.Targets()
		run, _ := a.Status()
		return len(ts) == 2 && !run
	})
	if code := api.call("DELETE", "/api/projects/"+p.ID, nil, nil); code != 200 || len(a.projects.List()) != 0 {
		t.Error("not deleted")
	}
}

func TestExportFormats(t *testing.T) {
	a, _ := queueApp(t)
	api := newTestAPI(t, a)
	if code := api.call("POST", "/api/demo", map[string]any{}, nil); code != 200 {
		t.Fatal(code)
	}
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	call := rawAPI(t, a)
	if code, _, b := call("GET", "/api/export/pdf", ""); code != 501 || !strings.Contains(b, "Chromium") {
		t.Errorf("no browser: %d %s", code, b)
	}
	script := func(s string) {
		if err := os.WriteFile(filepath.Join(bin, "chromium"), []byte("#!/bin/sh\n"+s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script("echo first >&2; echo 'cannot start' >&2; exit 3")
	if code, _, b := call("GET", "/api/export/pdf", ""); code != 500 || !strings.Contains(b, "cannot start") {
		t.Errorf("broken browser: %d %s", code, b)
	}
	script(`for a in "$@"; do case "$a" in --print-to-pdf=*) printf %%PDF-1.7 > "${a#--print-to-pdf=}";; esac; done; exit 1`)
	for f, start := range map[string]string{"json": "{", "html": "<!doctype html>", "md": "# ", "csv": "type,severity", "sarif": "{",
		"urls": "http", "obsidian": "PK", "pdf": "%PDF"} {
		if code, _, b := call("GET", "/api/export/"+f, ""); code != 200 || !strings.HasPrefix(b, start) {
			t.Errorf("%s: %d %.60q", f, code, b)
		}
	}
	if code, _, _ := call("GET", "/api/export/exe", ""); code != 404 {
		t.Errorf("unknown format: %d", code)
	}
}

func TestMonitorStops(t *testing.T) {
	a, _ := queueApp(t)
	m := NewMonitor(a)
	m.Start()
	m.Stop()
	m.Stop() // twice: closing a closed channel would crash the server on exit
	select {
	case <-m.stopCh:
	default:
		t.Error("the loop was not told to stop")
	}
}

func TestNotifyTestReachesTheWebhook(t *testing.T) {
	a, _ := queueApp(t)
	srv, got := webhook(t)
	a.cfg.WebhookURL = srv.URL
	if code := newTestAPI(t, a).call("POST", "/api/notify/test", map[string]any{}, nil); code != 200 {
		t.Fatal(code)
	}
	if m := <-got; !strings.Contains(m, "AttackCanvas") {
		t.Error(m)
	}
	srv.Close()
	if code := newTestAPI(t, a).call("POST", "/api/notify/test", map[string]any{}, nil); code != 502 {
		t.Errorf("a dead webhook: %d", code)
	}
}
