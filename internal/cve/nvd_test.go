package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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

func openStore(t *testing.T) *Store {
	st, err := Open(filepath.Join(t.TempDir(), "cve.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func nvdItem(id, extra string) string {
	return fmt.Sprintf(`{"cve":{"id":%q,"descriptions":[{"lang":"en","value":"nginx flaw"}]%s}}`, id, extra)
}

func v31(score float64) string {
	return fmt.Sprintf(`,"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":%g,"baseSeverity":""}}]}`, score)
}

// NVD lists the oldest CVE first, so a page of 50 lost the newest ones.
func TestNVDReturnsTheMostSevereOfAll(t *testing.T) {
	fakeNet(t, func(r *http.Request) (int, string) {
		n, _ := strconv.Atoi(r.URL.Query().Get("resultsPerPage"))
		var l []string
		for i := 0; i < 80 && i < n; i++ {
			score := 5.0
			if i == 79 {
				score = 9.8
			}
			l = append(l, nvdItem(fmt.Sprintf("CVE-2020-%04d", i), v31(score)))
		}
		return 200, `{"vulnerabilities":[` + strings.Join(l, ",") + `]}`
	})
	ms, err := NewClient("k", "ua").QueryCPE(context.Background(), "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")
	if err != nil || len(ms) != 80 || ms[0].ID != "CVE-2020-0079" || ms[0].Severity != "CRITICAL" {
		t.Fatalf("%d matches, first %+v, err %v", len(ms), ms[0], err)
	}
}

func TestNVDScores(t *testing.T) {
	metric := func(group, typ string, score float64) string {
		return fmt.Sprintf(`%q:[{"type":%q,"cvssData":{"baseScore":%g}}]`, group, typ, score)
	}
	fakeNet(t, func(r *http.Request) (int, string) {
		return 200, `{"vulnerabilities":[` + strings.Join([]string{
			nvdItem("CVE-1", `,"metrics":{`+metric("cvssMetricV40", "Secondary", 9.3)+`}`),
			nvdItem("CVE-2", `,"metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":3.1}},{"type":"Primary","cvssData":{"baseScore":7.5}}]}`),
			nvdItem("CVE-3", `,"vulnStatus":"Rejected"`),
			nvdItem("CVE-4", `,"metrics":{"cvssMetricV2":[{"baseSeverity":"LOW","cvssData":{"baseScore":2.1}}]}`),
			nvdItem("CVE-5", ``),
		}, ",") + `]}`
	})
	ms, err := NewClient("k", "ua").QueryKeyword(context.Background(), "nginx 1")
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, m := range ms {
		got += fmt.Sprintf("%s=%g/%s ", m.ID, m.Score, m.Severity)
	}
	if want := "CVE-1=9.3/CRITICAL CVE-2=7.5/HIGH CVE-4=2.1/LOW CVE-5=0/UNKNOWN "; got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestNVDErrors(t *testing.T) {
	code, body := 503, "busy"
	fakeNet(t, func(*http.Request) (int, string) { return code, body })
	c := NewClient("k", "ua")
	if _, err := c.QueryKeyword(context.Background(), "x 1"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("503: %v", err)
	}
	code, body = 200, "<html>"
	if _, err := c.QueryKeyword(context.Background(), "x 1"); err == nil {
		t.Error("an HTML page was taken for an answer")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, err := NewClient("", "ua").QueryKeyword(ctx, "x 1"); err == nil || time.Since(start) > time.Second {
		t.Errorf("a cancelled scan waited %v (%v)", time.Since(start), err)
	}
}

// Bad days of the CISA feed must not wipe the catalogue already stored.
func TestKEVSurvivesABadFeed(t *testing.T) {
	st := openStore(t)
	code, body := 200, `{"vulnerabilities":[{"cveID":"CVE-1"},{"cveID":""}]}`
	calls := 0
	fakeNet(t, func(*http.Request) (int, string) { calls++; return code, body })
	ctx := context.Background()
	if s := st.LoadKEV(ctx, "ua"); !s["CVE-1"] || len(s) != 1 {
		t.Fatalf("first load: %v", s)
	}
	if st.LoadKEV(ctx, "ua"); calls != 1 {
		t.Errorf("a fresh catalogue was downloaded again")
	}
	for _, bad := range []struct {
		code int
		body string
	}{{500, ""}, {200, "<html>"}, {200, `{"vulnerabilities":[]}`}, {200, `{}`}} {
		if _, err := st.db.Exec(`UPDATE kev_meta SET v = 1`); err != nil {
			t.Fatal(err)
		}
		code, body = bad.code, bad.body
		if s := st.LoadKEV(ctx, "ua"); !s["CVE-1"] {
			t.Errorf("after %d %q the catalogue is %v", bad.code, bad.body, s)
		}
	}
}

func TestCPEEscaping(t *testing.T) {
	for in, want := range map[string]string{
		"cpe:/a:gnu:libstdc%2b%2b:6.1":      `cpe:2.3:a:gnu:libstdc\+\+:6.1:*:*:*:*:*:*:*`,
		"cpe:/a:igor_sysoev:nginx:1.18.0":   `cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*`,
		"cpe:/o:linux:linux_kernel:5.4-rc1": `cpe:2.3:o:linux:linux_kernel:5.4-rc1:*:*:*:*:*:*:*`,
		"cpe:/a:x:c%23app:1.0":              `cpe:2.3:a:x:c\#app:1.0:*:*:*:*:*:*:*`,
		"cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*":   `cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*`,
	} {
		if got, ok := toCPE23(in); !ok || got != want {
			t.Errorf("%s → %s, want %s", in, got, want)
		}
	}
}

// The whole stage: service → NVD → CVE nodes with KEV and EPSS, then the cache.
func TestSourceRun(t *testing.T) {
	calls := map[string]int{}
	fakeNet(t, func(r *http.Request) (int, string) {
		calls[r.URL.Host]++
		switch r.URL.Host {
		case "www.cisa.gov":
			return 200, `{"vulnerabilities":[{"cveID":"CVE-A"},{"cveID":"CVE-S"}]}`
		case "api.first.org":
			return 200, `{"data":[{"cve":"CVE-A","epss":"0.97"},{"cve":"CVE-S","epss":"bad"}]}`
		case "services.nvd.nist.gov":
			return 200, `{"vulnerabilities":[` + nvdItem("CVE-A", v31(9.8)) + `,` + strings.Replace(nvdItem("CVE-B", v31(5)), "nginx flaw", "other thing", 1) + `]}`
		}
		return 404, ""
	})
	src := Source{Cfg: config.Config{}, Store: openStore(t), Client: NewClient("k", "ua")}
	if !src.Applicable(core.Target{}) || (Source{}).Applicable(core.Target{}) {
		t.Error("Applicable must follow the store")
	}
	for run := 1; run <= 2; run++ {
		g := graph.New()
		c := core.NewCollector(core.ParseTarget("example.com"), g, nil)
		for i, p := range []map[string]any{{"product": "nginx", "version": "1.18.0"}, {"product": "nginx", "version": "1.18.0"}, {"product": "nginx"}} {
			c.Node(graph.NodeService, fmt.Sprint("s", i), "nginx", p)
		}
		c.Node(graph.NodeCVE, "CVE-S", "CVE-S", nil) // reported by Shodan
		if err := src.Run(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		a, ok := c.GetNode(graph.NodeCVE, "CVE-A")
		if !ok || a.Props["known_exploited"] != true || a.Props["epss"] != 0.97 || a.Props["severity"] != "CRITICAL" {
			b, _ := json.Marshal(a)
			t.Fatalf("run %d: %s", run, b)
		}
		if _, ok := c.GetNode(graph.NodeCVE, "CVE-B"); ok {
			t.Error("a CVE of another product was attached")
		}
		if s, _ := c.GetNode(graph.NodeCVE, "CVE-S"); s.Props["known_exploited"] != true {
			t.Error("a CVE of another source has no KEV mark")
		}
		if n := len(g.Snapshot().Edges); n != 2 {
			t.Errorf("run %d: %d edges, want 2", run, n)
		}
	}
	if calls["services.nvd.nist.gov"] != 1 || calls["www.cisa.gov"] != 1 {
		t.Errorf("requests: %v", calls)
	}
}
