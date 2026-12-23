package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"

	"attackcanvas/internal/demo"
	"attackcanvas/internal/i18n"
)

// demoAnswers are the API answers the static demo needs, by file name.
var demoAnswers = map[string]string{
	"snapshot.json":   "/api/snapshot",
	"status.json":     "/api/status",
	"overview.json":   "/api/overview",
	"findings.json":   "/api/findings",
	"risk.json":       "/api/risk",
	"timings.json":    "/api/timings",
	"checks.json":     "/api/checks",
	"config.json":     "/api/config",
	"history.json":    "/api/history",
	"projects.json":   "/api/projects",
	"monitor.json":    "/api/monitor",
	"queue.json":      "/api/queue",
	"notes.json":      "/api/notes?target=" + demo.Target,
	"export-json":     "/api/export/json?target=" + demo.Target,
	"export-html":     "/api/export/html?target=" + demo.Target,
	"export-md":       "/api/export/md?target=" + demo.Target,
	"export-csv":      "/api/export/csv?target=" + demo.Target,
	"export-sarif":    "/api/export/sarif?target=" + demo.Target,
	"export-urls":     "/api/export/urls?target=" + demo.Target,
	"export-obsidian": "/api/export/obsidian?target=" + demo.Target,
}

// exportDemo writes a website that shows the sample scan without a server
// (GitHub Pages): the normal UI plus the answers this program would give.
// The page finds the marker in index.html and reads files instead of the API.
func exportDemo(dir string) error {
	// A private, empty profile: the author's settings, keys, history and notes
	// must never end up on a public page.
	home, err := os.MkdirTemp("", "attackcanvas-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "AppData", "LocalAppData"} {
		if old, ok := os.LookupEnv(k); ok {
			defer os.Setenv(k, old)
		} else {
			defer os.Unsetenv(k)
		}
		os.Setenv(k, home)
	}

	dist, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		return err
	}
	app := NewApp()
	defer app.shutdown()
	app.monitor = NewMonitor(app)
	if _, err := app.OpenDemo(); err != nil {
		return err
	}
	router := newRouter(app, dist, accessOpts{})
	get := func(path, lang string) ([]byte, error) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
		req.Header.Set(langHeader, lang)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			return nil, fmt.Errorf("%s: HTTP %d %s", path, rec.Code, rec.Body)
		}
		return bytes.ReplaceAll(rec.Body.Bytes(), []byte(home), []byte("~")), nil
	}
	write := func(name string, data []byte) error {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		return os.WriteFile(p, data, 0o644)
	}

	err = fs.WalkDir(dist, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(dist, p)
		if err != nil {
			return err
		}
		if p == "index.html" {
			b = bytes.Replace(b, []byte("<head>"), []byte("<head>\n    <meta name=\"attackcanvas-static\" content=\"1\"/>"), 1)
		}
		return write(p, b)
	})
	if err != nil {
		return err
	}
	for _, lang := range []string{i18n.RU, i18n.EN} {
		for name, path := range demoAnswers {
			b, err := get(path, lang)
			if err != nil {
				return err
			}
			if err := write("demo/"+lang+"/"+name, b); err != nil {
				return err
			}
		}
		paths := map[string]json.RawMessage{}
		for _, n := range app.g.Snapshot().Nodes {
			b, err := get("/api/path?id="+url.QueryEscape(n.ID), lang)
			if err != nil {
				return err
			}
			paths[n.ID] = b
		}
		b, err := json.Marshal(paths)
		if err != nil {
			return err
		}
		if err := write("demo/"+lang+"/paths.json", b); err != nil {
			return err
		}
	}
	return write(".nojekyll", nil)
}
