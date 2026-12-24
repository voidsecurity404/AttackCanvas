package scan

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// storedLab runs the injection scanner against srv with the given URL nodes
// (each marked HTTP 200) and returns the finding kinds produced.
func storedLab(t *testing.T, srv *httptest.Server, urls ...string) map[string]bool {
	t.Helper()
	g := graph.New()
	host := strings.TrimPrefix(srv.URL, "http://")
	tg := core.ParseTarget(host)
	c := core.NewCollector(tg, g, newLogSink(&[]string{}))
	c.SetScope(core.NewScope(tg, true, nil))
	for _, u := range urls {
		c.Node(graph.NodeURL, u, u, map[string]any{"status": 200})
	}
	cfg := config.Default()
	cfg.RateLimitPerHost = 50
	if err := (InjectionSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, id := range c.ListByType(graph.NodeFinding) {
		kinds[strings.SplitN(strings.TrimPrefix(id, "finding:"), ":", 2)[0]] = true
	}
	return kinds
}

// TestStoredXSS proves persistent XSS: a comment posted to /post is served
// unencoded on /list, so a fresh GET of /list reveals the injected tag.
func TestStoredXSS(t *testing.T) {
	var mu sync.Mutex
	var stored []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/post":
			if r.Method == http.MethodPost {
				r.ParseForm()
				mu.Lock()
				stored = append(stored, r.PostFormValue("comment"))
				mu.Unlock()
				io.WriteString(w, "<html><body>thanks</body></html>")
				return
			}
			io.WriteString(w, `<html><body><form method="post" action="/post">`+
				`<input name="comment" value="hi"><input type="submit" name="send" value="Send"></form></body></html>`)
		case "/list":
			mu.Lock()
			all := strings.Join(stored, " ")
			mu.Unlock()
			io.WriteString(w, "<html><body>comments: "+all+"</body></html>") // UNENCODED on purpose
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	kinds := storedLab(t, srv, srv.URL+"/post", srv.URL+"/list")
	if !kinds["xss-stored"] {
		t.Error("stored XSS was not detected")
	}
}

// TestStoredXSSEncodedIsSafe makes sure a site that HTML-encodes stored input
// is not flagged.
func TestStoredXSSEncodedIsSafe(t *testing.T) {
	var mu sync.Mutex
	var stored []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/post":
			if r.Method == http.MethodPost {
				r.ParseForm()
				mu.Lock()
				stored = append(stored, r.PostFormValue("comment"))
				mu.Unlock()
				io.WriteString(w, "<html><body>thanks</body></html>")
				return
			}
			io.WriteString(w, `<html><body><form method="post" action="/post">`+
				`<input name="comment" value="hi"><input type="submit" name="send" value="Send"></form></body></html>`)
		case "/list":
			mu.Lock()
			all := strings.Join(stored, " ")
			mu.Unlock()
			// Properly encoded: < and > become entities, so no script runs.
			safe := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(all)
			io.WriteString(w, "<html><body>comments: "+safe+"</body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	if kinds := storedLab(t, srv, srv.URL+"/post", srv.URL+"/list"); kinds["xss-stored"] {
		t.Error("a site that encodes stored input must NOT be flagged for stored XSS")
	}
}
