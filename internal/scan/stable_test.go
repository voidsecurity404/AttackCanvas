package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

func localCollector(t *testing.T, base string) (*graph.Graph, *core.Collector) {
	t.Helper()
	u, _ := url.Parse(base)
	tg := core.ParseTarget(u.Hostname())
	g := graph.New()
	c := core.NewCollector(tg, g, nil)
	c.SetScope(core.NewScope(tg, true, nil))
	host := c.Node(graph.NodeIP, tg.IP, tg.IP, map[string]any{"root": true})
	id := c.Node(graph.NodeURL, base, base, map[string]any{"status": 200})
	c.Edge(host, id, "http")
	return g, c
}

// Many scripts, more endpoints than the cap: the kept set must not depend on
// which download finished first.
func TestJSEndpointsAreTheSameEveryRun(t *testing.T) {
	const files = maxJSFiles + 20
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			for i := 0; i < files; i++ {
				fmt.Fprintf(w, `<script src="/s%02d.js"></script>`, i)
			}
			return
		}
		for i := 0; i < 5; i++ {
			fmt.Fprintf(w, `fetch("%s/ep%d");`, strings.TrimSuffix(r.URL.Path, ".js"), i)
		}
	}))
	defer srv.Close()
	run := func() string {
		g, c := localCollector(t, srv.URL)
		if err := (JSAnalyzeSource{Cfg: config.Config{MaxConcurrent: 16}}).Run(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		us := g.ListByType(graph.NodeURL)
		sort.Strings(us)
		scripts := 0
		for _, u := range us {
			if strings.HasSuffix(u, ".js") {
				scripts++
			}
		}
		if scripts != maxJSFiles {
			t.Errorf("%d scripts read, the limit is %d", scripts, maxJSFiles)
		}
		return strings.Join(us, "\n")
	}
	first := run()
	for i := 0; i < 4; i++ {
		if run() != first {
			t.Fatal("two scans of an unchanged site found different endpoints")
		}
	}
}

// A certificate that ran out this morning is expired, not "expires in 0 days".
func TestCertificateExpiredToday(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-2 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	defer srv.Close()
	g, c := localCollector(t, srv.URL)
	if err := (TLSSource{}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	ids := strings.Join(g.ListByType(graph.NodeFinding), " ")
	if !strings.Contains(ids, "cert-expired:") || strings.Contains(ids, "cert-expiring:") {
		t.Fatalf("findings: %s", ids)
	}
}

// Two web servers on one host: the second one's version must not replace the first.
func TestWebServicesOfTwoPortsAreKeptApart(t *testing.T) {
	g := graph.New()
	tg := core.ParseTarget("127.0.0.1")
	c := core.NewCollector(tg, g, nil)
	c.SetScope(core.NewScope(tg, true, nil))
	hostID := c.Node(graph.NodeIP, tg.IP, tg.IP, nil)
	for _, v := range []string{"1.18.0", "1.25.3"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", "nginx/"+v)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		s := HTTPSource{filter: ParseStatusFilter("")}
		s.probe(context.Background(), c, u.Hostname(), u.Port(), hostID, "http")
	}
	if n := len(g.ListByType(graph.NodeService)); n != 2 {
		t.Fatalf("%d services: %v", n, g.ListByType(graph.NodeService))
	}
}
