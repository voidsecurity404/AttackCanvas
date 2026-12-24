package scan

import (
	stdhtml "html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// Time-based checks use a short unit in tests so SLEEP(5) costs ~0.6s, not 5s,
// while exercising the exact same scaling logic.
func init() {
	sleepUnit = 120 * time.Millisecond
	// Tests run against loopback servers, so pace fast and allow more
	// concurrency — the polite production defaults would make them crawl.
	activeThrottle.base = time.Millisecond
	activeThrottle.maxConc = 32
}

// injLab seeds one discovered URL (with a query) and runs the injection source.
func injLab(t *testing.T, h http.HandlerFunc, query string) lab {
	t.Helper()
	l := newLab(t, h)
	u := l.base + "/app?" + query
	l.c.Node(graph.NodeURL, u, u, map[string]any{"status": 200, "source": "wayback"})
	l.run(InjectionSource{Cfg: config.Default()})
	return l
}

// findingByKind returns the first finding whose id kind matches.
func (l lab) findingByKind(kind string) *graph.Node {
	for _, id := range l.c.ListByType(graph.NodeFinding) {
		if strings.HasPrefix(id, kind+":") {
			if n, ok := l.c.GetNode(graph.NodeFinding, id); ok {
				return n
			}
		}
	}
	return nil
}

func (l lab) hasKind(kind string) bool { return l.findingByKind(kind) != nil }

// ------------------------------------------------------------------- XSS

func TestXSSReflectedConfirmed(t *testing.T) {
	cases := map[string]func(string) string{
		"html text":        func(v string) string { return "<html><body>Привет, " + v + "!</body></html>" },
		"double attribute": func(v string) string { return `<html><input type="text" value="` + v + `"></html>` },
		"single attribute": func(v string) string { return `<html><input type='text' value='` + v + `'></html>` },
		"script block":     func(v string) string { return "<html><script>var q = \"" + v + "\";</script></html>" },
		"html comment":     func(v string) string { return "<html><!-- " + v + " --></html>" },
	}
	for name, render := range cases {
		l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, render(r.URL.Query().Get("q")))
		}, "q=hello")
		if !l.hasKind("xss") {
			t.Errorf("%s: reflected XSS was missed", name)
		}
	}
}

func TestXSSNoFalsePositiveWhenEncoded(t *testing.T) {
	// The app reflects the value but HTML-encodes it: NOT exploitable.
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><body>Hello "+stdhtml.EscapeString(r.URL.Query().Get("q"))+"</body></html>")
	}, "q=hello")
	if l.hasKind("xss") {
		t.Error("encoded reflection must not be reported as XSS")
	}
}

func TestXSSNotReportedForJSON(t *testing.T) {
	// A JSON API that echoes the value raw is not an HTML sink.
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"q":"`+r.URL.Query().Get("q")+`"}`)
	}, "q=hello")
	if l.hasKind("xss") {
		t.Error("a JSON reflection must not be reported as XSS")
	}
}

// ------------------------------------------------------------------- SQLi

func TestSQLiErrorBased(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.ContainsAny(id, "'\"`\\") {
			w.WriteHeader(500)
			io.WriteString(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near ''")
			return
		}
		io.WriteString(w, "<html>product 1</html>")
	}, "id=1")
	n := l.findingByKind("sqli")
	if n == nil {
		t.Fatal("error-based SQLi was missed")
	}
	if !strings.Contains(strings.ToLower(n.Label), "ошибк") {
		t.Errorf("expected an error-based title, got %q", n.Label)
	}
}

func TestSQLiErrorNoFalsePositiveWhenPageAlwaysShowsError(t *testing.T) {
	// The normal page already contains the words — proves nothing.
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "SQL syntax MySQL manual: welcome. id="+stdhtml.EscapeString(r.URL.Query().Get("id")))
	}, "id=1")
	if l.hasKind("sqli") {
		t.Error("a page that always prints the error text must not be flagged")
	}
}

func TestSQLiBooleanBased(t *testing.T) {
	trueRe := regexp.MustCompile(`(?i)(and|')\s*'?1'?\s*=\s*'?1|'?7'?\s*=\s*'?7|1=1|7=7`)
	falseRe := regexp.MustCompile(`(?i)1=2|7=8|'1'='2|'7'='8`)
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		full := "<html><body><h1>Product</h1><p>Name: Widget</p><p>Price: 42</p><p>In stock: yes</p></body></html>"
		empty := "<html><body><h1>Product</h1><p>Not found</p></body></html>"
		if falseRe.MatchString(id) {
			io.WriteString(w, empty)
			return
		}
		_ = trueRe
		io.WriteString(w, full) // baseline and true conditions
	}, "id=1")
	n := l.findingByKind("sqli")
	if n == nil {
		t.Fatal("boolean-based SQLi was missed")
	}
	if !strings.Contains(strings.ToLower(n.Label), "булев") {
		t.Errorf("expected a boolean title, got %q", n.Label)
	}
}

func TestSQLiBooleanNoFalsePositiveOnStablePage(t *testing.T) {
	// The page never changes with the condition: must not be flagged.
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<html><body>static content, id shown: "+stdhtml.EscapeString(r.URL.Query().Get("id"))+"</body></html>")
	}, "id=1")
	if l.hasKind("sqli") {
		t.Error("a page that ignores the condition must not be flagged as boolean SQLi")
	}
}

var sqlSleepRe = regexp.MustCompile(`(?i)(?:sleep|pg_sleep)\((\d+)\)|delay '0:0:(\d+)'`)

func TestSQLiTimeBased(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if m := sqlSleepRe.FindStringSubmatch(id); m != nil {
			n := m[1]
			if n == "" {
				n = m[2]
			}
			if secs, _ := strconv.Atoi(n); secs > 0 {
				time.Sleep(time.Duration(secs) * sleepUnit)
			}
		}
		io.WriteString(w, "<html>ok</html>")
	}, "id=1")
	n := l.findingByKind("sqli")
	if n == nil {
		t.Fatal("time-based blind SQLi was missed")
	}
	if !strings.Contains(strings.ToLower(n.Label), "времен") {
		t.Errorf("expected a time-based title, got %q", n.Label)
	}
}

// ------------------------------------------------------------------- LFI

func TestLFIPathTraversal(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("file")
		if strings.Contains(p, "etc/passwd") {
			io.WriteString(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
			return
		}
		io.WriteString(w, "<html>page "+stdhtml.EscapeString(p)+"</html>")
	}, "file=home")
	if !l.hasKind("lfi") {
		t.Error("path traversal / LFI was missed")
	}
}

func TestLFINoFalsePositive(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<html>you asked for "+stdhtml.EscapeString(r.URL.Query().Get("file"))+"</html>")
	}, "file=home")
	if l.hasKind("lfi") {
		t.Error("reflecting the path without reading the file must not be flagged")
	}
}

// ------------------------------------------------------------------- open redirect

func TestOpenRedirect(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		to := r.URL.Query().Get("next")
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	}, "next=/home")
	if !l.hasKind("open-redirect") {
		t.Error("open redirect was missed")
	}
}

func TestOpenRedirectNoFalsePositive(t *testing.T) {
	// Redirects, but always to its own fixed path regardless of the parameter.
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/dashboard")
		w.WriteHeader(http.StatusFound)
	}, "next=/home")
	if l.hasKind("open-redirect") {
		t.Error("a fixed internal redirect must not be flagged")
	}
}

// ------------------------------------------------------------------- SSTI

var mulRe = regexp.MustCompile(`(\d+)\*(\d+)`)

func TestSSTI(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		// A vulnerable template engine evaluates the expression.
		out := mulRe.ReplaceAllStringFunc(name, func(s string) string {
			m := mulRe.FindStringSubmatch(s)
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			return strconv.Itoa(a * b)
		})
		// strip the template delimiters so only the evaluated value remains
		out = strings.NewReplacer("{{", "", "}}", "", "${", "", "}", "", "#{", "", "<%=", "", "%>", "").Replace(out)
		// Encode output so the server is NOT also XSS-vulnerable: only the
		// evaluated arithmetic (digits) proves template injection here.
		io.WriteString(w, "<html>Hello "+stdhtml.EscapeString(out)+"</html>")
	}, "name=bob")
	if !l.hasKind("ssti") {
		t.Error("server-side template injection was missed")
	}
}

func TestSSTINoFalsePositive(t *testing.T) {
	// Reflects the expression literally without evaluating it.
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<html>Hello "+stdhtml.EscapeString(r.URL.Query().Get("name"))+"</html>")
	}, "name=bob")
	if l.hasKind("ssti") {
		t.Error("an un-evaluated expression must not be flagged as SSTI")
	}
}

// ------------------------------------------------------------------- CRLF

func TestCRLFInjection(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("lang")
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(500)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// Vulnerable: writes the value into a header with no sanitisation.
		io.WriteString(bufrw, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Language: "+v+"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
		bufrw.Flush()
	}, "lang=en")
	if !l.hasKind("crlf") {
		t.Error("CRLF header injection was missed")
	}
}

// ------------------------------------------------------------------- command injection

var shellSleepRe = regexp.MustCompile(`sleep (\d+)`)

func TestCommandInjectionTimeBased(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if m := shellSleepRe.FindStringSubmatch(host); m != nil {
			if secs, _ := strconv.Atoi(m[1]); secs > 0 {
				time.Sleep(time.Duration(secs) * sleepUnit)
			}
		}
		io.WriteString(w, "<html>ping ok</html>")
	}, "host=127.0.0.1")
	if !l.hasKind("cmdi") {
		t.Error("OS command injection was missed")
	}
}

// ------------------------------------------------------------------- forms & negative whole-app

func TestFormParameterDiscovered(t *testing.T) {
	// No query-string URL at all: the candidate comes from a POST form.
	l := newLab(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "text/html")
			r.ParseForm()
			io.WriteString(w, "<html><body>Search: "+r.PostFormValue("q")+"</body></html>")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><body><form method="post" action="/app"><input name="q" value="x"></form></body></html>`)
	})
	l.run(InjectionSource{Cfg: config.Default()})
	if !l.hasKind("xss") {
		t.Error("a reflected XSS reachable only through a POST form was missed")
	}
}

// A realistic safe application: it reflects input but encodes it, uses
// parameterized queries (never errors, never changes on a condition), and does
// no redirects. Nothing at all must be reported.
func TestSafeAppHasNoFindings(t *testing.T) {
	l := injLab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query()
		io.WriteString(w, "<html><body><h1>Results</h1><p>You searched for: "+
			stdhtml.EscapeString(q.Get("id"))+"</p><p>3 items found</p></body></html>")
	}, "id=42&q=laptop")
	for _, kind := range []string{"xss", "sqli", "lfi", "open-redirect", "ssti", "crlf", "cmdi"} {
		if l.hasKind(kind) {
			t.Errorf("safe app wrongly flagged: %s", kind)
		}
	}
}

func TestVulnScanOffByConfig(t *testing.T) {
	if (InjectionSource{Cfg: config.Config{VulnScan: false}}).Applicable(core.ParseTarget("x.com")) {
		t.Error("the source must be inapplicable when VulnScan is off")
	}
}
