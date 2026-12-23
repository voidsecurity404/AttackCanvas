package recon

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

type roundTrip func(*http.Request) (int, string)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// fakeNet answers every request of the test; nothing reaches the internet.
func fakeNet(t *testing.T, f roundTrip) {
	old := http.DefaultTransport
	http.DefaultTransport = f
	t.Cleanup(func() { http.DefaultTransport = old })
}

// zone maps "name TYPE" to records; "" means the server fails.
type zone map[string][]string

// fakeDNS sends every lookup of the test to a local server (UDP and TCP).
func fakeDNS(t *testing.T, z zone) {
	t.Helper()
	var ln net.Listener
	var pc net.PacketConn
	var err error
	for range 20 { // the TCP port of the same number may be taken
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			break
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		name, typ := q.Question[0].Name, dns.TypeToString[q.Question[0].Qtype]
		recs, ok := z[name+" "+typ]
		if !ok && typ != "AXFR" {
			// The name may exist with other records.
			m.Rcode = dns.RcodeNameError
			for k := range z {
				if strings.HasPrefix(k, name+" ") {
					m.Rcode = dns.RcodeSuccess
				}
			}
		}
		if !ok && typ == "AXFR" {
			m.Rcode = dns.RcodeRefused
		}
		for _, r := range recs {
			if r == "" {
				m.Rcode = dns.RcodeServerFailure
				continue
			}
			rr, err := dns.NewRR(r)
			if err != nil {
				t.Errorf("record %q: %v", r, err)
				continue
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	u, tc := &dns.Server{PacketConn: pc, Handler: h}, &dns.Server{Listener: ln, Handler: h}
	go u.ActivateAndServe()
	go tc.ActivateAndServe()
	addr := pc.LocalAddr().String()
	oldR, oldS, oldL, oldP := resolver, dnsResolvers, lookupIPs, axfrPort
	resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	dnsResolvers, lookupIPs = []string{addr, addr, addr}, resolver.LookupIPAddr
	_, axfrPort, _ = net.SplitHostPort(addr)
	t.Cleanup(func() {
		resolver, dnsResolvers, lookupIPs, axfrPort = oldR, oldS, oldL, oldP
		u.Shutdown()
		tc.Shutdown()
	})
}

type lab struct {
	*core.Collector
	t    *testing.T
	g    *graph.Graph
	mu   *sync.Mutex
	logs *[]string
}

func (lab) EmitDelta(graph.Delta) {}
func (l lab) EmitLog(x core.LogLine) {
	l.mu.Lock()
	defer l.mu.Unlock()
	*l.logs = append(*l.logs, string(x.Level)+" "+x.Message)
}

func newLab(t *testing.T, target string) lab {
	l := lab{t: t, g: graph.New(), mu: &sync.Mutex{}, logs: &[]string{}}
	tg := core.ParseTarget(target)
	l.Collector = core.NewCollector(tg, l.g, l)
	l.SetScope(core.NewScope(tg, true, nil))
	if tg.IP != "" {
		l.Node(graph.NodeIP, tg.IP, "", map[string]any{"root": true})
	} else {
		l.Node(graph.NodeDomain, tg.Domain, "", map[string]any{"root": true})
	}
	return l
}

func (l lab) run(s core.Source) {
	l.t.Helper()
	if s.Name() == "" || !s.Applicable(l.Target) {
		l.t.Fatalf("%q does not apply", s.Name())
	}
	if err := s.Run(context.Background(), l.Collector); err != nil {
		l.t.Fatal(err)
	}
}

func (l lab) edges() []string {
	var out []string
	for _, e := range l.g.Snapshot().Edges {
		out = append(out, e.Source+" "+e.Label+" "+e.Target)
	}
	slices.Sort(out)
	return out
}

func (l lab) wantEdges(want ...string) {
	l.t.Helper()
	slices.Sort(want)
	if got := l.edges(); !slices.Equal(got, want) {
		l.t.Errorf("edges\ngot  %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

func (l lab) findings() []string {
	out := l.ListByType(graph.NodeFinding)
	slices.Sort(out)
	return out
}

func (l lab) log() string { return strings.Join(*l.logs, "\n") }

func TestDNSSource(t *testing.T) {
	fakeDNS(t, zone{
		"example.com. A":          {"example.com. 1 IN A 93.184.216.34"},
		"example.com. AAAA":       {"example.com. 1 IN AAAA 2606:2800::1"},
		"example.com. MX":         {"example.com. 1 IN MX 10 Mail.Example.com.", "example.com. 1 IN MX 20 mx.other.test."},
		"example.com. NS":         {"example.com. 1 IN NS ns1.other.test."},
		"example.com. TXT":        {`example.com. 1 IN TXT "v=spf1 mx all"`},
		"_dmarc.example.com. TXT": {`_dmarc.example.com. 1 IN TXT "v=DMARC1; sp=none; p=reject"`},
	})
	l := newLab(t, "example.com")
	l.run(DNSSource{})
	l.wantEdges(
		"domain:example.com resolves_to ip:93.184.216.34", "domain:example.com resolves_to ip:2606:2800::1",
		"domain:example.com mx subdomain:mail.example.com", "domain:example.com mx subdomain:mx.other.test",
		"domain:example.com ns subdomain:ns1.other.test", "domain:example.com finding finding:spf-weak:example.com",
	)
	if !l.InScope("93.184.216.34") {
		t.Error("the target's address is out of scope")
	}
	if n, _ := l.GetNode(graph.NodeSubdomain, "mx.other.test"); !n.IsExternal() {
		t.Error("a stranger's mail server is not marked as external")
	}
}

func TestSPFVerdicts(t *testing.T) {
	for spf, want := range map[string]string{
		"v=spf1 -all": "", "v=spf1 include:a.test ~all": "", "v=spf1 +all": "spf-weak", "v=spf1 all": "spf-weak",
		"v=spf1 ALL": "spf-weak", "v=spf1 include:x+all.test -all": "", "v=spf1 redirect=_spf.a.test": "", "hello": "spf-missing",
	} {
		fakeDNS(t, zone{"example.com. TXT": {`example.com. 1 IN TXT "` + spf + `"`},
			"_dmarc.example.com. TXT": {`_dmarc.example.com. 1 IN TXT "v=DMARC1; p=reject"`}})
		l := newLab(t, "example.com")
		l.run(DNSSource{})
		got := strings.TrimSuffix(strings.Join(l.findings(), ","), ":example.com")
		if got != want {
			t.Errorf("%q → %q, want %q", spf, got, want)
		}
	}
}

func TestDNSFailureIsNotAFinding(t *testing.T) {
	fakeDNS(t, zone{"example.com. TXT": {""}, "_dmarc.example.com. TXT": {""}})
	l := newLab(t, "example.com")
	l.run(DNSSource{})
	if f := l.findings(); len(f) != 0 {
		t.Errorf("%v", f)
	}
}

func TestReverseDNSAndASN(t *testing.T) {
	fakeDNS(t, zone{
		"34.216.184.93.in-addr.arpa. PTR":         {"34.216.184.93.in-addr.arpa. 1 IN PTR Host.Example.net."},
		"34.216.184.93.origin.asn.cymru.com. TXT": {`34.216.184.93.origin.asn.cymru.com. 1 IN TXT "15133 | 93.184.216.0/24 | US | arin | 2008-06-02"`},
		"AS15133.asn.cymru.com. TXT":              {`AS15133.asn.cymru.com. 1 IN TXT "15133 | US | arin | 2007-03-19 | EDGECAST - Edge, Inc., US"`},
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.2.6.0.6.2.origin6.asn.cymru.com. TXT": {`x. 1 IN TXT "15133 | 2606:2800::/32 | US | arin |"`},
	})
	l := newLab(t, "93.184.216.34")
	l.Node(graph.NodeIP, "2606:2800::1", "", nil)
	l.Node(graph.NodeIP, "203.0.113.9", "", nil) // unknown to Cymru
	l.run(DNSSource{})
	l.run(ASNSource{})
	l.wantEdges("ip:93.184.216.34 ptr subdomain:host.example.net",
		"ip:93.184.216.34 belongs_to_asn asn:AS15133", "ip:2606:2800::1 belongs_to_asn asn:AS15133")
	if n, _ := l.GetNode(graph.NodeASN, "AS15133"); n == nil || n.Label != "AS15133 EDGECAST - Edge, Inc." {
		t.Errorf("%v", n)
	}
	if n, _ := l.GetNode(graph.NodeIP, "93.184.216.34"); n.Props["country"] != "US" {
		t.Errorf("%v", n.Props)
	}
}

func TestZoneTransfer(t *testing.T) {
	soa := "example.com. 1 IN SOA localhost. admin. 1 1 1 1 1"
	z := zone{
		"example.com. NS": {"example.com. 1 IN NS localhost."},
		"localhost. A":    {"localhost. 1 IN A 127.0.0.1"},
		"example.com. AXFR": {soa, "example.com. 1 IN NS localhost.", "Dev.example.com. 1 IN A 10.0.0.1", "dev.example.com. 1 IN TXT \"x\"",
			"*.apps.example.com. 1 IN A 10.0.0.2", "evilexample.com. 1 IN A 10.0.0.3", soa},
	}
	fakeDNS(t, z)
	src := AXFRSource{Cfg: config.Config{ZoneTransfer: true}}
	l := newLab(t, "example.com")
	l.run(src)
	l.wantEdges("domain:example.com finding finding:axfr:localhost", "domain:example.com subdomain subdomain:dev.example.com",
		"domain:example.com subdomain subdomain:apps.example.com")
	closed := maps.Clone(z)
	delete(closed, "example.com. AXFR")
	fakeDNS(t, closed)
	l = newLab(t, "example.com")
	l.run(src)
	l.wantEdges()
}

func TestBruteforce(t *testing.T) {
	fakeDNS(t, zone{"www.example.com. A": {"www.example.com. 1 IN A 93.184.216.35"}, "localhost.example.com. A": {"localhost.example.com. 1 IN A 127.0.0.1"}})
	l := newLab(t, "example.com")
	src := BruteforceSource{Cfg: config.Config{SubdomainBruteforce: true}}
	l.run(src)
	l.wantEdges("domain:example.com subdomain subdomain:www.example.com", "subdomain:www.example.com resolves_to ip:93.184.216.35",
		"domain:example.com subdomain subdomain:localhost.example.com", "subdomain:localhost.example.com resolves_to ip:127.0.0.1")
	if !l.InScope("93.184.216.35") || l.InScope("127.0.0.1") || !strings.Contains(l.log(), "127.0.0.1: локальный адрес") {
		t.Errorf("scope is wrong\n%s", l.log())
	}
	if src.Applicable(core.ParseTarget("1.1.1.1")) {
		t.Error("applies to an address")
	}
}

const shodanJSON = `{"ports":[22,53],"hostnames":["A.example.com.",""],"vulns":["cve-2020-1","junk"],"data":[
{"port":22,"product":"OpenSSH","version":"8.2","cpe":["cpe:/a:openbsd:openssh:8.2"]},{"port":53,"transport":"udp"},{"port":0}]}`

func TestShodan(t *testing.T) {
	code, body := 200, shodanJSON
	fakeNet(t, func(r *http.Request) (int, string) {
		if !strings.Contains(r.URL.Path, "93.184.216.34") {
			t.Errorf("asked about a stranger: %s", r.URL.Path)
		}
		return code, body
	})
	src := ShodanSource{Cfg: config.Config{ShodanKey: "SECRET"}}
	l := newLab(t, "93.184.216.34")
	l.Node(graph.NodeIP, "198.51.100.7", "", nil)
	l.run(src)
	l.wantEdges("ip:93.184.216.34 hosts subdomain:a.example.com", "ip:93.184.216.34 has_cve cve:CVE-2020-1",
		"ip:93.184.216.34 has_port port:93.184.216.34:22/tcp", "port:93.184.216.34:22/tcp runs_service service:93.184.216.34:22",
		"ip:93.184.216.34 has_port port:93.184.216.34:53/udp")

	// "Nothing known about this address" is an answer, not a failure.
	code, body = 404, `{"error":"No information available for that IP."}`
	l = newLab(t, "93.184.216.34")
	l.run(src)
	if strings.Contains(l.log(), string(core.LogWarn)) {
		t.Errorf("an unknown address was logged as a problem: %s", l.log())
	}
	code = 401
	l.run(src)
	if !strings.Contains(l.log(), "HTTP 401") || strings.Contains(l.log(), "SECRET") {
		t.Errorf("log: %s", l.log())
	}
}

func TestCensys(t *testing.T) {
	code := 200
	fakeNet(t, func(r *http.Request) (int, string) {
		if u, p, _ := r.BasicAuth(); u != "id" || p != "sec" {
			t.Error("wrong credentials")
		}
		return code, `{"result":{"dns":{"names":["B.example.com"," "]},"services":[{"port":80,"transport_protocol":"TCP","software":[{"product":"nginx","version":"1.18.0"}]},{"port":0}]}}`
	})
	src := CensysSource{Cfg: config.Config{CensysID: "id", CensysSecret: "sec"}}
	l := newLab(t, "93.184.216.34")
	l.run(src)
	l.wantEdges("ip:93.184.216.34 hosts subdomain:b.example.com", "ip:93.184.216.34 has_port port:93.184.216.34:80/tcp",
		"port:93.184.216.34:80/tcp runs_service service:93.184.216.34:80")
	code = 404
	l = newLab(t, "93.184.216.34")
	l.run(src)
	if strings.Contains(l.log(), string(core.LogWarn)) {
		t.Errorf("log: %s", l.log())
	}
}

func TestReverseIP(t *testing.T) {
	var asked []string
	fakeNet(t, func(r *http.Request) (int, string) {
		b := ""
		if r.Body != nil {
			x, _ := io.ReadAll(r.Body)
			b = string(x)
		}
		asked = append(asked, r.URL.Host+r.URL.Path+b)
		switch {
		case strings.HasSuffix(r.URL.Path, "/domains/list"):
			return 200, `{"records":[{"hostname":"Shop.example.com"},{"hostname":""}]}`
		case strings.HasSuffix(r.URL.Path, "/subdomains"):
			return 200, `{"subdomains":["www","","*.dev"]}`
		case strings.HasSuffix(r.URL.Path, "/resolutions"):
			return 200, `{"data":[{"attributes":{"host_name":"vt.example.com"}}]}`
		}
		return 404, ""
	})
	l := newLab(t, "example.com")
	for _, ip := range []string{"93.184.216.34", "2606:2800::1", "198.51.100.7"} {
		l.Node(graph.NodeIP, ip, "", nil)
		if ip != "198.51.100.7" {
			l.MarkResolved("example.com", ip)
		}
	}
	l.run(ReverseIPSource{Cfg: config.Config{SecurityTrailsKey: "k", VirusTotalKey: "v"}})
	l.wantEdges("ip:93.184.216.34 hosts subdomain:shop.example.com", "ip:93.184.216.34 hosts subdomain:vt.example.com",
		"ip:2606:2800::1 hosts subdomain:vt.example.com",
		"domain:example.com subdomain subdomain:www.example.com", "domain:example.com subdomain subdomain:dev.example.com")
	for _, a := range asked {
		if strings.Contains(a, "198.51.100.7") || strings.Contains(a, `"ipv4":"2606`) {
			t.Errorf("pointless request: %s", a)
		}
	}
}

func TestWhois(t *testing.T) {
	card := func(n string) string { return `["vcard",[["version",{},"text","4.0"],["fn",{},"text",` + n + `]]]` }
	paths := []string{}
	fakeNet(t, func(r *http.Request) (int, string) {
		paths = append(paths, r.URL.Path)
		return 200, `{"name":"NET","country":"US","events":[{"eventAction":"registration","eventDate":"2001"},{"eventAction":"expiration","eventDate":"2031"}],
"entities":[{"roles":["registrar"],"vcardArray":` + card(`"Reg Inc "`) + `},{"vcardArray":` + card(`["odd"]`) + `},{"vcardArray":["vcard"]},{"vcardArray":` + card(`"Owner"`) + `}]}`
	})
	l := newLab(t, "www.example.co.uk")
	l.run(WhoisSource{})
	l.wantEdges("domain:www.example.co.uk registrar whois_org:Reg Inc", "domain:www.example.co.uk registered_by whois_org:Owner")
	n, _ := l.GetNode(graph.NodeDomain, "www.example.co.uk")
	if n.Props["registered"] != "2001" || n.Props["expires"] != "2031" || n.Props["root"] != true {
		t.Errorf("%v", n.Props)
	}
	newLab(t, "93.184.216.34").run(WhoisSource{})
	if fmt.Sprint(paths) != "[/domain/example.co.uk /ip/93.184.216.34]" {
		t.Errorf("%v", paths)
	}
}

func TestHIBP(t *testing.T) {
	fakeNet(t, func(r *http.Request) (int, string) {
		if r.Header.Get("hibp-api-key") != "k" {
			t.Error("no key")
		}
		if strings.Contains(r.URL.Path, "bad@") {
			return 200, `[{"Name":"A","Title":"Adobe"},{"Name":"B"}]`
		}
		return 404, ""
	})
	l := newLab(t, "example.com")
	l.Node(graph.NodeEmail, "bad@example.com", "", nil)
	l.Node(graph.NodeEmail, "ok@example.com", "", nil)
	l.run(HIBPSource{Cfg: config.Config{HIBPKey: "k"}})
	l.wantEdges("email:bad@example.com finding finding:hibp:bad@example.com")
	n, _ := l.GetNode(graph.NodeFinding, "hibp:bad@example.com")
	if d := fmt.Sprint(n.Props["description"]); !strings.HasSuffix(d, "Adobe, B") || strings.Contains(l.log(), "404") {
		t.Errorf("%s\n%s", d, l.log())
	}
}

func TestGitHub(t *testing.T) {
	body := `{"total_count":7,"items":[{"path":"b.env","html_url":"https://github.com/x/r/b.env","repository":{"full_name":"x/r"}},{"path":"a","html_url":"https://github.com/a/r/a","repository":{"full_name":"a/r"}}]}`
	fakeNet(t, func(r *http.Request) (int, string) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Query().Get("q") != `"example.com"` {
			t.Errorf("%v", r.URL)
		}
		return 200, body
	})
	src := GitHubSource{Cfg: config.Config{GitHubToken: "tok"}}
	l := newLab(t, "example.com")
	l.run(src)
	l.wantEdges("domain:example.com github_mention url:https://github.com/x/r/b.env", "domain:example.com github_mention url:https://github.com/a/r/a",
		"domain:example.com finding finding:github:example.com")
	body = `{"total_count":0,"items":[]}`
	l = newLab(t, "example.com")
	l.run(src)
	l.wantEdges()
}

func TestKeysDecideWhichSourcesRun(t *testing.T) {
	d, ip := core.ParseTarget("example.com"), core.ParseTarget("1.1.1.1")
	for _, s := range []core.Source{ShodanSource{}, CensysSource{}, ReverseIPSource{}, HIBPSource{}, GitHubSource{}, VTSubdomainsSource{}, AXFRSource{}, BruteforceSource{}, PermutationSource{}} {
		if s.Applicable(d) || s.Applicable(ip) {
			t.Errorf("%s runs without its key or setting", s.Name())
		}
	}
	for _, s := range []core.Source{CrtShSource{}, OTXSource{}, WaybackSource{}, URLScanSource{}} {
		if !s.Applicable(d) || s.Applicable(ip) {
			t.Errorf("%s: needs a domain and nothing else", s.Name())
		}
	}
}

func TestMXAnswers(t *testing.T) {
	fakeDNS(t, zone{"mail.test. MX": {"mail.test. 1 IN MX 5 mx.mail.test."}, "null.test. MX": {"null.test. 1 IN MX 0 ."}, "broken.test. MX": {""}})
	for name, want := range map[string]string{"mail.test": "true <nil>", "null.test": "false <nil>", "none.test": "false <nil>"} {
		ok, err := hasMX(context.Background(), name)
		if fmt.Sprint(ok, " ", err) != want {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
	if _, err := hasMX(context.Background(), "broken.test"); err == nil {
		t.Error("a failed lookup was taken for an answer")
	}
}
