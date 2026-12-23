package scan

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/graph"
)

// nestedSite serves one directory (/admin → /admin/) with one file inside it
// (/admin/users). Everything else is 404, so recursion is the only way to reach
// the nested file.
func nestedSite() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
		case "/admin/":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<title>admin</title> admin index"))
		case "/admin/users":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<title>users</title> user list"))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte("<title>404</title> not found"))
		}
	}
}

func recursionCfg(t *testing.T, recurse bool) config.Config {
	wl := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(wl, []byte("admin\nusers\nsecret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.FuzzWordlist = wl
	cfg.FuzzRecursion = recurse
	cfg.FuzzRecursionDepth = 2
	return cfg
}

// TestFuzzRecursionFindsNestedPath: with recursion on, the fuzzer descends into
// /admin and discovers /admin/users.
func TestFuzzRecursionFindsNestedPath(t *testing.T) {
	l := newLab(t, nestedSite())
	l.run(FuzzSource{Cfg: recursionCfg(t, true)})

	if _, ok := l.c.GetNode(graph.NodeURL, l.base+"/admin"); !ok {
		t.Fatal("directory /admin was not discovered at all")
	}
	if _, ok := l.c.GetNode(graph.NodeURL, l.base+"/admin/users"); !ok {
		t.Error("recursive fuzzing did not discover nested /admin/users")
	}
}

// TestFuzzNoRecursionStopsAtTopLevel: with recursion off, /admin is found but
// nothing inside it is.
func TestFuzzNoRecursionStopsAtTopLevel(t *testing.T) {
	l := newLab(t, nestedSite())
	l.run(FuzzSource{Cfg: recursionCfg(t, false)})

	if _, ok := l.c.GetNode(graph.NodeURL, l.base+"/admin"); !ok {
		t.Fatal("directory /admin was not discovered")
	}
	if _, ok := l.c.GetNode(graph.NodeURL, l.base+"/admin/users"); ok {
		t.Error("recursion was off, yet nested /admin/users was fuzzed")
	}
}
