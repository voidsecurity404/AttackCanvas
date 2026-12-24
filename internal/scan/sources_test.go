package scan

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// lab is a scan of 127.0.0.1 with one live site in the graph.
type lab struct {
	t    *testing.T
	c    *core.Collector
	g    *graph.Graph
	logs *[]string
	base string
}

// logSink collects log lines. Concurrent sources (recursive fuzzing fuzzes
// several directories at once) log in parallel, so it locks — the production
// emitter is likewise concurrency-safe.
type logSink struct {
	mu    *sync.Mutex
	lines *[]string
}

func newLogSink(lines *[]string) logSink { return logSink{mu: &sync.Mutex{}, lines: lines} }

func (logSink) EmitDelta(graph.Delta) {}
func (s logSink) EmitLog(l core.LogLine) {
	s.mu.Lock()
	*s.lines = append(*s.lines, l.Message)
	s.mu.Unlock()
}

func newLab(t *testing.T, h http.HandlerFunc) lab {
	t.Helper()
	l := lab{t: t, g: graph.New(), logs: &[]string{}}
	tg := core.ParseTarget("127.0.0.1")
	l.c = core.NewCollector(tg, l.g, newLogSink(l.logs))
	l.c.SetScope(core.NewScope(tg, true, nil))
	l.c.Node(graph.NodeIP, tg.IP, tg.IP, map[string]any{"root": true})
	if h != nil {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		l.base = srv.URL
		l.c.Node(graph.NodeURL, l.base, l.base, map[string]any{"status": 200})
	}
	return l
}

func (l lab) run(s core.Source) {
	l.t.Helper()
	if s.Name() == "" || s.Stage() < 0 {
		l.t.Error("a source without a name")
	}
	if err := s.Run(context.Background(), l.c); err != nil {
		l.t.Fatal(err)
	}
}

func (l lab) finding(key string) *graph.Node {
	n, ok := l.c.GetNode(graph.NodeFinding, key)
	if !ok {
		return nil
	}
	return n
}

func pages(m map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, ok := m[r.URL.Path]
		if !ok {
			w.WriteHeader(404)
			io.WriteString(w, "nothing")
			return
		}
		io.WriteString(w, b)
	}
}

// A single-page app answers every path with its index page. Its inline
// "window.APP_CONFIG=" was reported as a critical public .env file.
func TestEnvCheckIgnoresWebPages(t *testing.T) {
	cfg := config.Default()
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"spa":     {"<!doctype html><html><script>window.APP_CONFIG={API_KEY:1};var a=1</script></html>", false},
		"js":      {"const APP_NAME = 'x';\nlet DB_NAME = 1;", false},
		"text":    {"set PASSWORD first, a = b", false},
		"env":     {"# config\nAPP_KEY=abc\nDB_PASSWORD=fake\n", true},
		"export":  {"export API_KEY=abc\n", true},
		"windows": {"\ufeffAPP_ENV=prod\r\nSECRET_X=1\r\n", true},
		"json":    {`{"PASSWORD":"a=b"}`, false},
	} {
		l := newLab(t, pages(map[string]string{"/": "x", "/.env": c.body}))
		l.run(WebChecksSource{Cfg: cfg})
		if got := l.finding("env-exposed:"+l.base) != nil; got != c.want {
			t.Errorf("%s: finding=%v, want %v", name, got, c.want)
		}
	}
}

func TestWebChecks(t *testing.T) {
	l := newLab(t, func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
		}
		switch {
		case r.Method == http.MethodOptions:
			w.Header().Set("Allow", "GET, HEAD, PROPFIND, PROPPATCH")
		case r.URL.Path == "/.git/HEAD":
			io.WriteString(w, "0123456789abcdef0123456789abcdef01234567\n") // detached
		case r.URL.Path == "/":
			io.WriteString(w, "<title>Directory listing for /</title><li>a")
		default:
			w.WriteHeader(404)
		}
	})
	l.run(WebChecksSource{Cfg: config.Default()})
	if l.finding("git-exposed:"+l.base) == nil {
		t.Error("a .git with a detached HEAD was missed")
	}
	if n := l.finding("http-methods:" + l.base); n != nil {
		t.Errorf("PROPPATCH was read as PATCH: %v", n.Props["description"])
	}
	if n := l.finding("cors:" + l.base); n == nil || n.Props["severity"] != "medium" {
		t.Errorf("cors: %v", n)
	}
	n := l.finding("dirlisting:" + l.base)
	if n == nil {
		t.Fatal("directory listing missed")
	}
	if ev, _ := n.Props["evidence"].(string); strings.Contains(ev, "Index of") || !strings.Contains(ev, "Directory listing for") {
		t.Errorf("the evidence quotes what the server never sent: %q", ev)
	}
}

func TestDangerousMethods(t *testing.T) {
	l := newLab(t, func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Allow", "GET,PUT, trace") })
	l.run(WebChecksSource{Cfg: config.Default()})
	n := l.finding("http-methods:" + l.base)
	if n == nil || !strings.Contains(fmt.Sprint(n.Props["description"]), "PUT, TRACE") {
		t.Fatalf("%v", n)
	}
}

// http://a → https://b: the certificate of b was filed as the certificate of a.
func TestCertificateBelongsToTheHostThatSentIt(t *testing.T) {
	final := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hi") }))
	defer final.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, final.URL+"/x", http.StatusFound) }))
	defer first.Close()
	l := newLab(t, nil)
	host := func(s *httptest.Server) (string, string) {
		h, p, _ := net.SplitHostPort(s.Listener.Addr().String())
		return h, p
	}
	h, p := host(first)
	s := HTTPSource{Cfg: config.Default()}
	s.filter = ParseStatusFilter("")
	s.probe(withScope(context.Background(), l.c), l.c, h, p, "ip:127.0.0.1", "http")
	_, fp := host(final)
	if _, wrong := l.c.GetNode(graph.NodeCert, h+":"+p); wrong {
		t.Error("the certificate was filed under the redirecting host")
	}
	if _, ok := l.c.GetNode(graph.NodeCert, "127.0.0.1:"+fp); !ok {
		t.Error("the certificate of the final host was lost")
	}
	if n, _ := l.c.GetNode(graph.NodeURL, first.URL); n == nil || n.Props["https"] != nil || n.Props["final_url"] != final.URL+"/x" {
		t.Errorf("%v", n)
	}
}

func TestFingerprints(t *testing.T) {
	for _, page := range []string{
		`<meta name="generator" content="WordPress 6.2.1">`,
		`<meta content='WordPress 6.2.1' name='generator'/>`,
		`<META data-x="1" CONTENT="WordPress 6.2.1" NAME="generator">`,
	} {
		if got := detectTech(http.Header{}, []byte(page)); !slices.Contains(got, "WordPress 6.2.1") {
			t.Errorf("%s → %v", page, got)
		}
		if got := techVersionCandidates(http.Header{}, []byte(page)); !slices.Contains(got, "WordPress 6.2.1") {
			t.Errorf("version of %s → %v", page, got)
		}
	}
	if got := detectTech(http.Header{}, []byte(`<meta content="text/html"><meta name="viewport" content="w">`)); len(got) != 0 {
		t.Errorf("%v", got)
	}
	if got := html("Tom &amp; Co &#8211; caf&eacute; &lt;b&gt; &amp;lt;"); got != "Tom & Co – café <b> &lt;" {
		t.Errorf("title: %q", got)
	}
	got := harvestEmails([]byte(`a@ex.com A@EX.com logo@2x.png bootstrap@5.3.0.min.js jquery@3.6.min.css x@y.jpeg b@ex.org`))
	if fmt.Sprint(got) != "[a@ex.com b@ex.org]" {
		t.Errorf("e-mails: %v", got)
	}
}

func TestFetchPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", r.UserAgent())
		w.WriteHeader(403)
		io.WriteString(w, "<title> No\n entry </title>")
	}))
	defer srv.Close()
	p, err := FetchPage(context.Background(), "my-agent", srv.URL)
	if err != nil || p.Status != 403 || p.Server != "my-agent" || p.Title != "No entry" {
		t.Errorf("%+v %v", p, err)
	}
	for _, bad := range []string{"::", "file:///etc/passwd", "http://127.0.0.1:1"} {
		if _, err := FetchPage(context.Background(), "x", bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

func TestRobotsAndSitemap(t *testing.T) {
	l := newLab(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: *\nDisallow: /admin/ # keep out\nDISALLOW: /*.pdf$\nAllow: /open\nDisallow:\nSitemap: %s/deep.xml\nSitemap: https://stranger.test/s.xml\n", "http://"+r.Host)
		case "/sitemap.xml":
			fmt.Fprintf(w, "<urlset><url><loc>http://%s/item?a=1&amp;redirect=2</loc></url><url><loc><![CDATA[http://%s/c]]></loc></url><url><loc>javascript:1</loc></url></urlset>", r.Host, r.Host)
		case "/deep.xml":
			fmt.Fprintf(w, "<loc>http://%s/deep</loc>", r.Host)
		default:
			w.WriteHeader(404)
		}
	})
	l.run(RobotsSource{Cfg: config.Default()})
	got := l.c.ListByType(graph.NodeURL)
	slices.Sort(got)
	want := []string{l.base, l.base + "/admin/", l.base + "/c", l.base + "/deep", l.base + "/item?a=1&redirect=2", l.base + "/open"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestFuzz(t *testing.T) {
	words := filepath.Join(t.TempDir(), "w.txt")
	os.WriteFile(words, []byte("# c\n/admin\nold\nsoft\nforbidden\ngone\nbad%zz\nlogin page\n"), 0o600)
	l := newLab(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			io.WriteString(w, "<title>Admin &amp; Co</title>"+strings.Repeat("x", 900))
		case "/old":
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
		case "/forbidden":
			w.WriteHeader(403)
		case "/gone":
			w.WriteHeader(500)
			io.WriteString(w, "boom")
		default: // a catch-all page with status 200
			io.WriteString(w, "<h1>Welcome</h1>")
		}
	})
	cfg := config.Default()
	cfg.FuzzWordlist, cfg.RateLimitPerHost = words, 1000
	l.run(FuzzSource{Cfg: cfg})
	got := map[string]any{}
	for _, u := range l.c.ListByType(graph.NodeURL) {
		if n, _ := l.c.GetNode(graph.NodeURL, u); u != l.base {
			got[strings.TrimPrefix(u, l.base)] = fmt.Sprint(n.Props["status"], " ", n.Props["title"], " ", n.Props["location"])
		}
	}
	want := map[string]any{"/admin": "200 Admin & Co <nil>", "/old": "301  " + l.base + "/new", "/forbidden": "403  <nil>", "/gone": "500  <nil>"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// A mistyped path silently scanned with another list.
func TestMissingWordlistIsReported(t *testing.T) {
	l := newLab(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	cfg := config.Default()
	cfg.FuzzWordlist, cfg.RateLimitPerHost = "/no/such/list.txt", 1000
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = (FuzzSource{Cfg: cfg}).Run(ctx, l.c)
	if !strings.Contains(strings.Join(*l.logs, "\n"), "/no/such/list.txt") {
		t.Errorf("log: %v", *l.logs)
	}
	for _, n := range WordlistNames() {
		if w, label := LoadWordlist(n); len(w) < 100 || label == "" {
			t.Errorf("%s: %d words", n, len(w))
		}
	}
}

func TestPortScan(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(conn, "SSH-2.0-OpenSSH_9.2p1 Debian\r\n")
			conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	oldPorts := commonPorts
	commonPorts = []int{port, 1}
	bannerPorts[port] = true
	defer func() { commonPorts = oldPorts; delete(bannerPorts, port) }()
	l := newLab(t, nil)
	l.c.Node(graph.NodeIP, "198.51.100.1", "", nil) // a stranger's address
	l.run(PortScanSource{Cfg: config.Default()})
	s, ok := l.c.GetNode(graph.NodeService, fmt.Sprintf("127.0.0.1:%d", port))
	if !ok || s.Props["product"] != "OpenSSH" || s.Props["version"] != "9.2" {
		t.Errorf("%v", s)
	}
	if n := len(l.c.ListByType(graph.NodePort)); n != 1 {
		t.Errorf("%d ports", n)
	}
}

func TestNmapImport(t *testing.T) {
	l := newLab(t, nil)
	x := `<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><address addr="AA:BB" addrtype="mac"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1"><cpe>cpe:/a:openbsd:openssh:8.2p1</cpe><cpe>cpe:/o:linux</cpe></service></port>
<port protocol="tcp" portid="81"><state state="closed"/></port><port protocol="tcp" portid="82"><state state="open"/></port></ports></host><host/></nmaprun>`
	if err := importNmap(l.c, []byte(x)); err != nil {
		t.Fatal(err)
	}
	s, ok := l.c.GetNode(graph.NodeService, "127.0.0.1:22")
	if !ok || s.Props["cpe"] != "cpe:/a:openbsd:openssh:8.2p1" || s.Label != "ssh OpenSSH 8.2p1" {
		t.Errorf("%v", s)
	}
	if n := len(l.c.ListByType(graph.NodePort)); n != 2 {
		t.Errorf("%d ports, want the two open ones", n)
	}
	if err := importNmap(l.c, []byte("oops")); err == nil {
		t.Error("broken XML gave no error")
	}
}

func TestNucleiImport(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	script := func(s string) {
		if err := os.WriteFile(filepath.Join(bin, "nuclei"), []byte("#!/bin/sh\n"+s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	l := newLab(t, func(http.ResponseWriter, *http.Request) {})
	u, _ := url.Parse(l.base)
	line := func(id string) string {
		return fmt.Sprintf(`{"template-id":"%s","host":"%s","matched-at":"%s/x","info":{"name":"N","severity":"HIGH"}}`, id, u.Hostname(), l.base)
	}
	big := filepath.Join(bin, "big")
	os.WriteFile(big, []byte(line("a")+"\n"+`{"template-id":"huge","response":"`+strings.Repeat("x", 3<<20)+`","host":"h","info":{}}`+"\nnoise\n"+line("b")+"\n"), 0o600)
	script("cat " + big)
	cfg := config.Default()
	cfg.Nuclei = true
	src := NucleiSource{Cfg: cfg}
	if !src.Applicable(core.Target{}) {
		t.Fatal("not applicable")
	}
	l.run(src)
	for _, id := range []string{"a", "b"} { // b comes after a line of 3 MB
		n := l.finding("nuclei:" + id + ":" + l.base + "/x")
		if n == nil || n.Props["severity"] != "high" {
			t.Fatalf("%s: %v", id, n)
		}
		if !hasEdge(l.g, "url:"+l.base, n.ID) {
			t.Errorf("%s hangs on something else than its site", id)
		}
	}

	// A tool that breaks is not a clean result.
	script("echo 'no templates' >&2; exit 2")
	*l.logs = nil
	err := src.Run(context.Background(), l.c)
	if err == nil || !strings.Contains(err.Error(), "no templates") {
		t.Errorf("a broken nuclei was reported as: %v %v", err, *l.logs)
	}
}

func hasEdge(g *graph.Graph, from, to string) bool {
	for _, e := range g.Snapshot().Edges {
		if e.Source == from && e.Target == to {
			return true
		}
	}
	return false
}

// fakeDNS makes every lookup of the test go to a local server.
func fakeDNS(t *testing.T, h dns.HandlerFunc) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: h}
	go srv.ActivateAndServe()
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = old; srv.Shutdown() })
}

func TestTakeover(t *testing.T) {
	fakeDNS(t, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		n := q.Question[0].Name
		if q.Question[0].Qtype == dns.TypeA {
			to := "lab.github.io."
			if strings.HasPrefix(n, "own.") {
				to = "own.example.net."
			}
			for _, s := range []string{n + " 1 IN CNAME " + to, to + " 1 IN A 127.0.0.1"} {
				rr, _ := dns.NewRR(s)
				m.Answer = append(m.Answer, rr)
			}
		}
		w.WriteMsg(m)
	})
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "used.example.com" {
			io.WriteString(w, "my page")
			return
		}
		io.WriteString(w, "There isn't a GitHub Pages site here")
	}))
	defer site.Close()
	old := probeClient.Transport
	probeClient.Transport = &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, site.Listener.Addr().String())
	}, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer func() { probeClient.Transport = old }()

	tg := core.ParseTarget("example.com")
	g := graph.New()
	c := core.NewCollector(tg, g, nil)
	c.SetScope(core.NewScope(tg, true, []string{"!no.example.com"}))
	c.Node(graph.NodeDomain, "example.com", "", nil)
	for _, h := range []string{"old", "used", "own", "no"} {
		c.Node(graph.NodeSubdomain, h+".example.com", "", nil)
	}
	c.Node(graph.NodeSubdomain, "stranger.test", "", nil)
	if err := (TakeoverSource{Cfg: config.Default()}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if got := c.ListByType(graph.NodeFinding); len(got) != 1 || got[0] != "takeover:old.example.com" {
		t.Errorf("%v", got)
	}
}

// A host found after the resolve stage (in a certificate, a script) may lead to
// the user's own machine as well: the connection itself has to be refused.
func TestProbeNeverConnectsToAForeignLocalAddress(t *testing.T) {
	fakeDNS(t, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(q.Question[0].Name + " 1 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})
	hit := 0
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit++ })
	plain, sec := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer plain.Close()
	defer sec.Close()
	port := func(s *httptest.Server) string { _, p, _ := net.SplitHostPort(s.Listener.Addr().String()); return p }
	run := func(extra ...string) {
		tg := core.ParseTarget("example.com")
		c := core.NewCollector(tg, graph.New(), nil)
		c.SetScope(core.NewScope(tg, true, extra))
		ctx := withScope(context.Background(), c)
		s := HTTPSource{Cfg: config.Default()}
		s.filter = ParseStatusFilter("")
		s.probe(ctx, c, "localhost.example.com", port(plain), "", "http")
		s.probe(ctx, c, "localhost.example.com", port(sec), "", "https")
		if cert := (TLSSource{}).leafCert(ctx, "localhost.example.com", port(sec)); (cert != nil) != (len(extra) > 0) {
			t.Errorf("scope %v: TLS handshake done=%v", extra, cert != nil)
		}
	}
	if run(); hit != 0 {
		t.Errorf("%d requests to the user's own machine", hit)
	}
	if run("127.0.0.1"); hit == 0 {
		t.Error("an address listed in the scope was refused")
	}
}

func TestSmallHelpers(t *testing.T) {
	for in, want := range map[string]string{"1.2.3.4": "1.2.3.4", "2606:4700::1": "[2606:4700::1]", "[::1]": "[::1]", "a.b": "a.b"} {
		if got := urlHost(in); got != want {
			t.Errorf("urlHost(%s)=%s", in, got)
		}
	}
	for in, want := range map[string]string{" Critical ": "critical", "HIGH": "high", "medium": "medium", "low": "low", "unknown": "info", "": "info"} {
		if got := normaliseSeverity(in); got != want {
			t.Errorf("severity %q=%s", in, got)
		}
	}
	for in, want := range map[string]string{"a\nb\n": "b\n", "one": "one", "": "err"} {
		if got := lastLine(in, fmt.Errorf("err")); got != want {
			t.Errorf("lastLine(%q)=%q", in, got)
		}
	}
}

// The first "object" of a public bucket was the bucket's own name.
func TestBucketSampleListsObjectsOnly(t *testing.T) {
	s3 := `<ListBucketResult><Name>acme</Name><Contents><Key>a.txt</Key><Owner><DisplayName>o</DisplayName></Owner></Contents><Contents><Key>b&amp;c.txt</Key></Contents></ListBucketResult>`
	az := `<EnumerationResults ContainerName="x"><Blobs><Blob><Name>p.pdf</Name></Blob></Blobs></EnumerationResults>`
	if got := fmt.Sprint(sampleKeys(s3), sampleKeys(az)); got != "[a.txt b&c.txt] [p.pdf]" {
		t.Error(got)
	}
}

// The probe asks every host of the scope over both schemes and nobody else.
func TestHTTPSourceRun(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]bool{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		asked[scheme+"://"+r.Host+r.URL.Path] = true
		if r.Host == "gone.example.com" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("Set-Cookie", "session=SECRET")
		io.WriteString(w, "<title>Hi</title> mail: root@example.com")
	})
	plain, sec := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer plain.Close()
	defer sec.Close()
	old := probeClient.Transport
	probeClient.Transport = &http.Transport{DialContext: func(ctx context.Context, n, addr string) (net.Conn, error) {
		to := plain
		if strings.HasSuffix(addr, ":443") {
			to = sec
		}
		return (&net.Dialer{}).DialContext(ctx, n, to.Listener.Addr().String())
	}, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer func() { probeClient.Transport = old }()

	tg := core.ParseTarget("example.com")
	g := graph.New()
	c := core.NewCollector(tg, g, nil)
	c.SetScope(core.NewScope(tg, true, nil))
	c.Node(graph.NodeDomain, "example.com", "", map[string]any{"root": true})
	c.Node(graph.NodeSubdomain, "gone.example.com", "", nil)
	c.Node(graph.NodeSubdomain, "mx.other.test", "", nil)
	c.Node(graph.NodeIP, "203.0.113.5", "", nil)
	if err := (HTTPSource{Cfg: config.Default()}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	for u := range asked {
		if strings.Contains(u, "other.test") || strings.Contains(u, "203.0.113.5") {
			t.Errorf("a stranger was asked: %s", u)
		}
	}
	urls := c.ListByType(graph.NodeURL)
	slices.Sort(urls)
	if fmt.Sprint(urls) != "[http://example.com https://example.com]" {
		t.Errorf("%v", urls)
	}
	n, _ := c.GetNode(graph.NodeURL, "https://example.com")
	if n.Props["title"] != "Hi" || n.Props["https"] != true || strings.Contains(fmt.Sprint(n.Props), "SECRET") {
		t.Errorf("%v", n.Props)
	}
	if len(c.ListByType(graph.NodeCert)) != 1 || len(c.ListByType(graph.NodeEmail)) != 1 {
		t.Errorf("certificate or e-mail missing")
	}
	if s, ok := c.GetNode(graph.NodeService, "example.com:443"); ok && s.Props["version"] != "1.18.0" {
		t.Errorf("%v", s.Props)
	}
}

func TestParamSource(t *testing.T) {
	l := newLab(t, nil)
	for _, u := range []string{"http://127.0.0.1/a?id=1&redirect=/x", "http://127.0.0.1/b?id=2&%27%22=1&1=2", "http://127.0.0.1/c", "http://[bad"} {
		l.c.Node(graph.NodeURL, u, "", nil)
	}
	l.run(ParamSource{})
	n, ok := l.c.GetNode(graph.NodeParam, "id")
	if !ok || fmt.Sprint(n.Props["endpoints"]) != "[http://127.0.0.1/a http://127.0.0.1/b]" || n.Props["candidate"] != "idor, sqli" {
		t.Errorf("%v", n)
	}
	if got := l.c.ListByType(graph.NodeParam); len(got) != 2 {
		t.Errorf("%v", got)
	}
	if !hasEdge(l.g, "ip:127.0.0.1", "param:id") {
		t.Error("the parameter hangs on nothing")
	}
}

func TestScreenshotSource(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	src := ScreenshotSource{Cfg: config.Config{Screenshots: true}}
	if src.Applicable(core.Target{}) {
		t.Error("applies without a browser")
	}
	script := "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in --screenshot=*) printf PNG > \"${a#--screenshot=}\" ;; esac; done\n"
	if err := os.WriteFile(filepath.Join(bin, "chromium"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	l := newLab(t, func(http.ResponseWriter, *http.Request) {})
	l.c.Node(graph.NodeURL, "http://203.0.113.5", "", map[string]any{"status": 200}) // a stranger
	if !src.Applicable(core.Target{}) {
		t.Fatal("does not apply")
	}
	l.run(src)
	n, _ := l.c.GetNode(graph.NodeURL, l.base)
	p, _ := n.Props["screenshot"].(string)
	if b, _ := os.ReadFile(p); string(b) != "PNG" {
		t.Errorf("%v", n.Props)
	}
	if n, _ := l.c.GetNode(graph.NodeURL, "http://203.0.113.5"); n.Props["screenshot"] != nil {
		t.Error("a stranger's page was opened")
	}
}

func TestMaskHidesTheSecret(t *testing.T) {
	if got := mask("AKIAIOSFODNN7EXAMPLE"); got != "AKIAIO…MPLE" {
		t.Error(got)
	}
	if got := mask("abcdefgh"); got != "ab…" {
		t.Error(got)
	}
}
