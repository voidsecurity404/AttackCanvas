package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

const mysqlErr = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"

// apiLab builds a collector scoped to the test server with one seeded URL, runs
// the injection scanner, and returns the finding kinds it produced.
func apiLab(t *testing.T, srv *httptest.Server, seedURL string, seedProps map[string]any) map[string]bool {
	t.Helper()
	g := graph.New()
	host := strings.TrimPrefix(srv.URL, "http://")
	tg := core.ParseTarget(host)
	logs := &[]string{}
	c := core.NewCollector(tg, g, newLogSink(logs))
	c.SetScope(core.NewScope(tg, true, nil))
	c.Node(graph.NodeURL, seedURL, seedURL, seedProps)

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

// TestInjectJSONBody proves injection into a JSON request body: the endpoint
// errors only when the payload arrives as a JSON value, so a detection proves
// the JSON encoding path, not the query string, reached the parser.
func TestInjectJSONBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.Header.Get("Content-Type"), "json") {
			var m map[string]any
			json.NewDecoder(r.Body).Decode(&m)
			if q, _ := m["q"].(string); strings.Contains(q, "'") {
				w.Write([]byte(mysqlErr))
				return
			}
		}
		w.Write([]byte("<html>ok</html>")) // query/form input never errors
	}))
	defer srv.Close()

	kinds := apiLab(t, srv, srv.URL+"/api/search?q=1", map[string]any{"status": 200})
	if !kinds["sqli"] {
		t.Error("SQL injection in a JSON body was not detected")
	}
}

// TestInjectPathParam proves injection into an id-like path segment: the
// endpoint errors only when the segment carries a broken quote.
func TestInjectPathParam(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		seg := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		if strings.Contains(seg, "'") {
			w.Write([]byte(mysqlErr))
			return
		}
		w.Write([]byte("<html>user page</html>"))
	}))
	defer srv.Close()

	kinds := apiLab(t, srv, srv.URL+"/user/1", map[string]any{"status": 200})
	if !kinds["sqli"] {
		t.Error("SQL injection in a path segment was not detected")
	}
}

// TestInjectPathIgnoresWords makes sure ordinary word segments are not treated
// as injectable ids (no wasted requests, no odd findings).
func TestInjectPathIgnoresWords(t *testing.T) {
	u, _ := url.Parse("http://h.test/vulnerabilities/sqli/")
	if got := pathCandidates(u); len(got) != 0 {
		t.Errorf("expected no path candidates for a wordy URL, got %d", len(got))
	}
	u2, _ := url.Parse("http://h.test/users/42/posts/7")
	if got := pathCandidates(u2); len(got) != 2 {
		t.Errorf("expected 2 path candidates (42 and 7), got %d", len(got))
	}
}

// TestInjectGraphQLIntrospection proves the scanner finds a GraphQL endpoint
// with introspection enabled by probing the conventional paths under a root.
func TestInjectGraphQLIntrospection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()

	kinds := apiLab(t, srv, srv.URL, map[string]any{"status": 200})
	if !kinds["graphql"] {
		t.Error("GraphQL introspection endpoint was not detected")
	}
}

// TestInjectGraphQLArgInjection proves error-based injection into a GraphQL
// query argument: with introspection on, the scanner reads the schema, finds a
// String argument, and a broken quote makes the resolver emit a database error.
func TestInjectGraphQLArgInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		q := string(body)
		switch {
		case strings.Contains(q, "args"): // schema: one query field with a String arg
			w.Write([]byte(`{"data":{"__schema":{"queryType":{"fields":[{"name":"user","args":[{"name":"name","type":{"kind":"SCALAR","name":"String","ofType":null}}]}]}}}}`))
		case strings.Contains(q, "user("):
			if strings.Contains(q, "'") { // the broken quote reached a SQL backend
				w.Write([]byte(`{"errors":[{"message":"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near"}]}`))
				return
			}
			w.Write([]byte(`{"data":{"user":{"__typename":"User"}}}`))
		case strings.Contains(q, "__schema"): // introspection enabled
			w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
		default:
			w.Write([]byte(`{"data":{}}`))
		}
	}))
	defer srv.Close()

	kinds := apiLab(t, srv, srv.URL, map[string]any{"status": 200})
	if !kinds["graphql-inject"] {
		t.Error("GraphQL argument injection was not detected")
	}
}

// TestInjectGraphQLSilent makes sure a closed introspection endpoint is NOT
// reported (no false positive).
func TestInjectGraphQLSilent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			w.Write([]byte(`{"errors":[{"message":"introspection is disabled"}]}`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()

	if kinds := apiLab(t, srv, srv.URL, map[string]any{"status": 200}); kinds["graphql"] {
		t.Error("a disabled-introspection endpoint must not be reported")
	}
}

// TestInjectNoSQLi proves NoSQL injection is confirmed from an engine error
// that only an operator payload (a brace or $-operator) provokes.
func TestInjectNoSQLi(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		if strings.ContainsAny(q, "{[$") {
			w.Write([]byte("MongoServerError: unknown operator: $gt"))
			return
		}
		w.Write([]byte("<html>ok</html>")) // plain quotes never error (not SQL)
	}))
	defer srv.Close()

	kinds := apiLab(t, srv, srv.URL+"/search?q=1", map[string]any{"status": 200})
	if !kinds["nosqli"] {
		t.Error("NoSQL injection was not detected")
	}
	if kinds["sqli"] {
		t.Error("a NoSQL error was mis-reported as SQL injection")
	}
}

// TestInjectNoSQLiNoFalsePositiveOnErrmsg guards against a generic JSON error
// body (one that merely contains "errmsg") being mis-reported as a critical
// NoSQL injection. An ordinary REST API that rejects odd input with such a
// payload-independent error must produce no finding.
func TestInjectNoSQLiNoFalsePositiveOnErrmsg(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("q") != "1" { // any non-default input → a generic error
			w.Write([]byte(`{"errmsg":"invalid query parameter","status":"error"}`))
			return
		}
		w.Write([]byte(`{"ok":true,"result":"hello"}`))
	}))
	defer srv.Close()

	kinds := apiLab(t, srv, srv.URL+"/search?q=1", map[string]any{"status": 200})
	if kinds["nosqli"] {
		t.Error("a generic JSON error containing \"errmsg\" must NOT be reported as NoSQL injection")
	}
}

// TestInjectNoSQLOperator proves error-free NoSQL operator injection: a backend
// that parses q[$ne]/q[$eq] answers a match-all and a match-none query
// differently and reproducibly, which the differential check confirms.
func TestInjectNoSQLOperator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query()
		switch {
		case q.Get("q[$ne]") != "": // match-all → the whole list
			w.Write([]byte(pad("<html><body>results alice bob carol dave erin</body></html>")))
		case q.Get("q[$eq]") != "": // match-none → nothing
			w.Write([]byte(pad("<html><body>no results found</body></html>")))
		default:
			w.Write([]byte(pad("<html><body>results alice</body></html>")))
		}
	}))
	defer srv.Close()

	kinds := apiLab(t, srv, srv.URL+"/search?q=1", map[string]any{"status": 200})
	if !kinds["nosqli"] {
		t.Error("NoSQL operator injection was not detected")
	}
}

// TestInjectNoSQLOperatorIgnored makes sure a backend that ignores unknown
// bracketed keys (answering match-all and match-none the same) is NOT flagged.
func TestInjectNoSQLOperatorIgnored(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(pad("<html><body>results alice</body></html>"))) // same for every input
	}))
	defer srv.Close()

	if kinds := apiLab(t, srv, srv.URL+"/search?q=1", map[string]any{"status": 200}); kinds["nosqli"] {
		t.Error("a backend that ignores bracketed keys must NOT be flagged for NoSQL operators")
	}
}
