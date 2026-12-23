package scan

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// nmap often answers "unknown" for a web app on an unusual port. Such a port
// used to be skipped, and every web check with it.
func TestWebPortsProbesUnknownServices(t *testing.T) {
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<title>Lab</title>") })
	plain, tls := httptest.NewServer(page), httptest.NewTLSServer(page)
	defer plain.Close()
	defer tls.Close()
	asked := false
	db := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer db.Close()
	port := func(s *httptest.Server) string { _, p, _ := net.SplitHostPort(s.Listener.Addr().String()); return p }

	g := graph.New()
	target := core.Target{IsIP: true, IP: "127.0.0.1"}
	c := core.NewCollector(target, g, nil)
	ip := c.Node(graph.NodeIP, "127.0.0.1", "127.0.0.1", nil)
	addPort(c, ip, "127.0.0.1", port(plain), "tcp", "", "", "", "")
	addPort(c, ip, "127.0.0.1", port(tls), "tcp", "unknown", "", "", "")
	addPort(c, ip, "127.0.0.1", port(db), "tcp", "mysql", "MySQL", "8.0", "")

	if err := (WebPortsSource{Cfg: config.Default()}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"http://127.0.0.1:" + port(plain), "https://127.0.0.1:" + port(tls)} {
		if _, ok := g.Get(graph.NodeID(graph.NodeURL, want)); !ok {
			t.Errorf("no URL node for %s", want)
		}
	}
	if asked {
		t.Error("a port with a known non-web service was probed")
	}
}
