package scan

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/graph"
)

// crawlSite serves a small linked site: the root links to two pages, a
// query-string URL, an out-of-scope host, a mail link and a script asset; /b/
// links one level deeper to /b/deep.
func crawlSite() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><title>home</title><body>
				<a href="/a">a</a>
				<a href="/a?id=1">a with id</a>
				<a href="/b/">b dir</a>
				<a href="http://evil.example/x">offsite</a>
				<a href="mailto:x@y.z">mail</a>
				<a href="/assets/app.js">script</a>
			</body></html>`)
		case "/a":
			fmt.Fprint(w, `<html><title>a</title><body>leaf a</body></html>`)
		case "/b/":
			fmt.Fprint(w, `<html><title>b</title><body><a href="/b/deep">deep</a></body></html>`)
		case "/b/deep":
			fmt.Fprint(w, `<html><title>deep</title><body>the deep page</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}
}

func crawlCfg(depth, max int) config.Config {
	return config.Config{Crawl: true, CrawlDepth: depth, CrawlMaxURLs: max, HTTPUserAgent: "test"}
}

// urlSet returns the set of URL node keys currently in the graph.
func urlSet(l lab) map[string]bool {
	set := map[string]bool{}
	for _, u := range l.c.ListByType(graph.NodeURL) {
		set[u] = true
	}
	return set
}

func TestCrawlDiscoversNestedPagesAndParams(t *testing.T) {
	l := newLab(t, crawlSite())
	l.run(CrawlSource{Cfg: crawlCfg(2, 200)})
	set := urlSet(l)

	for _, want := range []string{"/a", "/a?id=1", "/b/", "/b/deep"} {
		if !set[l.base+want] {
			t.Errorf("crawler did not record %s (have %v)", want, keysOf(set))
		}
	}
	// Out-of-scope, mail and asset links must not be recorded.
	for _, bad := range []string{"http://evil.example/x", "mailto:x@y.z", l.base + "/assets/app.js"} {
		if set[bad] {
			t.Errorf("crawler recorded a link it should have skipped: %s", bad)
		}
	}
	// The deep page must carry a status so the injector will mine it for forms.
	if n, ok := l.c.GetNode(graph.NodeURL, l.base+"/b/deep"); !ok {
		t.Fatal("no node for /b/deep")
	} else if _, has := n.Props["status"]; !has {
		t.Error("/b/deep was recorded without a status")
	}
}

func TestCrawlRespectsDepth(t *testing.T) {
	l := newLab(t, crawlSite())
	l.run(CrawlSource{Cfg: crawlCfg(1, 200)})
	set := urlSet(l)

	if !set[l.base+"/b/"] {
		t.Error("depth 1 crawl should still reach /b/ (one level down)")
	}
	if set[l.base+"/b/deep"] {
		t.Error("depth 1 crawl must not reach /b/deep (two levels down)")
	}
}

func TestCrawlSkipsLogoutLinks(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>
			<a href="/dashboard">dash</a>
			<a href="/logout.php">logout</a>
			<a href="/account?action=signout">sign out</a>
		</body></html>`)
	}
	l := newLab(t, http.HandlerFunc(h))
	l.run(CrawlSource{Cfg: crawlCfg(2, 200)})
	set := urlSet(l)

	if !set[l.base+"/dashboard"] {
		t.Error("crawler should follow the ordinary /dashboard link")
	}
	for _, bad := range []string{l.base + "/logout.php", l.base + "/account?action=signout"} {
		if set[bad] {
			t.Errorf("crawler recorded a session-ending link: %s", bad)
		}
	}
}

func TestCrawlHonoursBudget(t *testing.T) {
	var reqs int64
	h := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&reqs, 1)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			var b strings.Builder
			for i := 0; i < 40; i++ {
				fmt.Fprintf(&b, `<a href="/p%d">p%d</a>`, i, i)
			}
			fmt.Fprintf(w, "<html><body>%s</body></html>", b.String())
			return
		}
		fmt.Fprint(w, "<html><body>leaf</body></html>")
	}
	l := newLab(t, http.HandlerFunc(h))
	l.run(CrawlSource{Cfg: crawlCfg(3, 5)})

	if got := atomic.LoadInt64(&reqs); got > 5 {
		t.Errorf("crawler fetched %d pages, over its budget of 5", got)
	}
	if !hasLogContaining(l, "предел") {
		t.Error("crawler should log that it hit its page budget")
	}
}

func hasLogContaining(l lab, sub string) bool {
	for _, line := range *l.logs {
		if strings.Contains(line, sub) {
			return true
		}
	}
	return false
}
