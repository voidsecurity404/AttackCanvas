package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hdm/jarm-go"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

func TestHTTPEvidenceNeverShowsCookies(t *testing.T) {
	r := &http.Response{StatusCode: 200, Header: http.Header{"Server": {"nginx"}, "Set-Cookie": {"sid=SECRET"}, "Authorization": {"SECRET"}}}
	got := httpEvidence("GET", "https://a.com/x", "Origin: https://b", r, strings.Repeat("ы", 1000))
	if strings.Contains(got, "SECRET") {
		t.Errorf("secret header leaked:\n%s", got)
	}
	for _, want := range []string{"GET https://a.com/x", "Origin: https://b", "HTTP 200", "Server: nginx", "…"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestEnvKeysMasksValues(t *testing.T) {
	got := envKeys("# c\nDB_PASSWORD=hunter2\nexport API_KEY = \"abc=def\"\nnot a line\n")
	if got != "DB_PASSWORD=***\nAPI_KEY=***" {
		t.Errorf("got %q", got)
	}
}

func TestSourceMapURL(t *testing.T) {
	const js = "https://a.com/static/app.js"
	for body, want := range map[string]string{
		"x\n//# sourceMappingURL=app.js.map\n":                          "https://a.com/static/app.js.map",
		"x\n//@ sourceMappingURL=/m/app.map":                            "https://a.com/m/app.map",
		"//# sourceMappingURL=old.map\ny\n//# sourceMappingURL=new.map": "https://a.com/static/new.map",
		"x\n//# sourceMappingURL=data:application/json;base64,e30=":     "",
		"no map here": "",
		"x\n//# sourceMappingURL=file:///etc/passwd":                       "",
		"var s = '//# sourceMappingURL=' + name; doSomething(sourceMap);x": "",
	} {
		if got := sourceMapURL(js, body); got != want {
			t.Errorf("%q → %q, want %q", body, got, want)
		}
	}
}

func TestParseSourceMap(t *testing.T) {
	if n, code, ok := parseSourceMap([]byte(`)]}'{"version":3,"sources":["a.ts","b.ts"],"sourcesContent":["x",null],"mappings":"AA"}`)); !ok || !code || n != 2 {
		t.Errorf("valid map: %d %v %v", n, code, ok)
	}
	if _, code, ok := parseSourceMap([]byte(`{"version":3,"sources":["a.ts"],"mappings":""}`)); !ok || code {
		t.Error("map without code misread")
	}
	for _, s := range []string{"<html>404</html>", "{}", `{"version":3}`, `[]`, `{"version":3,"sources":[],"mappings":""}`} {
		if _, _, ok := parseSourceMap([]byte(s)); ok {
			t.Errorf("accepted %q", s)
		}
	}
}

// scanAgainst runs one source against a live test server that is in scope.
func scanAgainst(t *testing.T, srv *httptest.Server, src core.Source, status int) *graph.Graph {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	tgt := core.ParseTarget(u.Hostname())
	g := graph.New()
	c := core.NewCollector(tgt, g, nil)
	c.SetScope(core.NewScope(tgt, true, nil))
	root := c.Node(graph.NodeIP, u.Hostname(), u.Hostname(), map[string]any{"root": true})
	c.Edge(root, c.Node(graph.NodeURL, srv.URL, "/", map[string]any{"status": status, "live": true, "source": "http"}), "http")
	if err := src.Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestFindingsCarryMaskedEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			_, _ = w.Write([]byte("DB_PASSWORD=hunter2\nAPP_KEY=topsecret\n"))
		case "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		case "/app.js":
			_, _ = w.Write([]byte("var a=1;\n//# sourceMappingURL=app.js.map\n"))
		case "/app.js.map":
			_, _ = w.Write([]byte(`{"version":3,"sources":["src/a.ts"],"sourcesContent":["let a"],"mappings":"AAAA"}`))
		case "/", "":
			_, _ = w.Write([]byte(`<html><script src="/app.js"></script></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	g := scanAgainst(t, srv, WebChecksSource{Cfg: config.Default()}, 200)
	env, ok := g.Get("finding:env-exposed:" + srv.URL)
	if !ok {
		t.Fatal(".env not found")
	}
	ev, _ := env.Props["evidence"].(string)
	if !strings.Contains(ev, "DB_PASSWORD=***") || strings.Contains(ev, "hunter2") || strings.Contains(ev, "topsecret") {
		t.Errorf("bad evidence:\n%s", ev)
	}
	if env.Label == "" || env.Props["severity"] != "critical" {
		t.Errorf("evidence damaged the finding: %+v", env)
	}
	git, _ := g.Get("finding:git-exposed:" + srv.URL)
	if git == nil || !strings.Contains(git.Props["evidence"].(string), "ref: refs/heads/main") {
		t.Errorf("git evidence missing: %+v", git)
	}

	g = scanAgainst(t, srv, JSAnalyzeSource{Cfg: config.Default()}, 200)
	m, ok := g.Get("finding:sourcemap:" + srv.URL + "/app.js.map")
	if !ok || m.Props["severity"] != "medium" {
		t.Errorf("source map not reported: %+v", m)
	}
}

// A hostile server can answer anything; every truncation of a hello must be safe.
func TestParseHelloSurvivesGarbage(t *testing.T) {
	hello := append([]byte{22, 3, 3, 0xff, 0xff, 2, 0, 0, 0xff, 3, 3}, make([]byte, 200)...)
	for i := 43; i < len(hello); i++ {
		hello[i] = 0xff
	}
	probe := jarm.GetProbes("a.com", 443)[0]
	for fill := 0; fill < 256; fill += 5 {
		hello[43] = byte(fill)
		for n := 0; n <= len(hello); n++ {
			parseHello(hello[:n], probe)
		}
	}
}

func TestJARM(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	srv.Config.ErrorLog = nil
	u, _ := url.Parse(srv.URL)
	a := jarmHash(context.Background(), u.Hostname(), u.Port())
	if len(a) != 62 || strings.Trim(a, "0") == "" {
		t.Fatalf("hash = %q, want 62 characters", a)
	}
	if b := jarmHash(context.Background(), u.Hostname(), u.Port()); a != b {
		t.Errorf("not deterministic: %s / %s", a, b)
	}
	g := scanAgainst(t, srv, JARMSource{Cfg: config.Default()}, 200)
	n, _ := g.Get("ip:" + u.Hostname())
	if n == nil || n.Props["jarm_"+u.Port()] != a || n.Label == "" {
		t.Errorf("hash not stored on the host: %+v", n)
	}
	// Plain HTTP does not speak TLS: no fingerprint rather than a hash of zeros.
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	pu, _ := url.Parse(plain.URL)
	if h := jarmHash(context.Background(), pu.Hostname(), pu.Port()); h != "" {
		t.Errorf("fingerprint of a non-TLS port: %q", h)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if h := jarmHash(ctx, u.Hostname(), u.Port()); h != "" {
		t.Error("ignored cancellation")
	}
}
