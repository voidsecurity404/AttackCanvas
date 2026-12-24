package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

func pad(s string) string { return s + strings.Repeat(" ", 256) } // keep bodies well over the 128-byte floor

// accessSite serves one resource with no access control (/account/42 is the
// same with or without a session) and one that is properly protected
// (/account/99 bounces an anonymous request to a login page).
func accessSite() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		authed := false
		if ck, err := r.Cookie("session"); err == nil && ck.Value == "valid" {
			authed = true
		}
		switch r.URL.Path {
		case "/account/42":
			w.Write([]byte(pad("<html><body>account 42: balance $1000, email a@b.c</body></html>")))
		case "/account/99":
			if authed {
				w.Write([]byte(pad("<html><body>account 99: balance $9999, secret</body></html>")))
			} else {
				w.Write([]byte(pad(`<html><body>please log in <input type="password" name="password"></body></html>`)))
			}
		default:
			http.NotFound(w, r)
		}
	}
}

func accessFindings(t *testing.T, srv *httptest.Server, urls []string) map[string]bool {
	t.Helper()
	g := graph.New()
	host := strings.TrimPrefix(srv.URL, "http://")
	tg := core.ParseTarget(host)
	c := core.NewCollector(tg, g, newLogSink(&[]string{}))
	c.SetScope(core.NewScope(tg, true, nil))
	for _, u := range urls {
		c.Node(graph.NodeURL, u, u, map[string]any{"status": 200})
	}
	cfg := config.Default()
	cfg.HTTPUserAgent = "test"
	cfg.RequestHeaders = []string{"Cookie: session=valid"}
	if err := (AccessSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, id := range c.ListByType(graph.NodeFinding) {
		keys[id] = true
	}
	return keys
}

func TestAccessControlBrokenAndProtected(t *testing.T) {
	srv := httptest.NewServer(accessSite())
	defer srv.Close()

	keys := accessFindings(t, srv, []string{srv.URL + "/account/42", srv.URL + "/account/99"})
	if !keys["access:"+srv.URL+"/account/42"] {
		t.Error("missing access control on /account/42 was not reported")
	}
	if keys["access:"+srv.URL+"/account/99"] {
		t.Error("the properly-protected /account/99 must NOT be reported")
	}
}

// TestAccessControlCatchAllNotFlagged guards against the single-page-app / soft
// 404 false positive: a host that returns the same 200 page for every path
// (including a definitely-absent one) must not be reported as broken access
// control just because the authenticated and anonymous bodies happen to match.
func TestAccessControlCatchAllNotFlagged(t *testing.T) {
	shell := pad("<html><body>app shell — data is loaded later via an API call</body></html>")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(shell)) // same page for any path, with or without a session
	}))
	defer srv.Close()

	keys := accessFindings(t, srv, []string{srv.URL + "/account/42"})
	if keys["access:"+srv.URL+"/account/42"] {
		t.Error("a catch-all/SPA host must NOT be reported as broken access control")
	}
}

// idorSite logs in two users (admin, bob) and serves /account/42. loginBug
// decides whether /account/42 leaks across users: when true, any logged-in user
// sees the same data (the IDOR); when false, only the owner does.
func idorSite(loginBug bool) http.HandlerFunc {
	users := map[string]string{"sadmin": "admin", "sbob": "bob"}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		user := ""
		if ck, err := r.Cookie("SESSION"); err == nil {
			user = users[ck.Value]
		}
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodPost {
				r.ParseForm()
				switch u, p := r.PostForm.Get("username"), r.PostForm.Get("password"); {
				case u == "admin" && p == "adminpass":
					http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: "sadmin", Path: "/"})
					w.Write([]byte("<html><body>welcome admin</body></html>"))
				case u == "bob" && p == "bobpass":
					http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: "sbob", Path: "/"})
					w.Write([]byte("<html><body>welcome bob</body></html>"))
				default:
					w.Write([]byte("<html><body>bad " + loginFormHTML("tk") + "</body></html>"))
				}
				return
			}
			w.Write([]byte("<html><body>" + loginFormHTML("tk") + "</body></html>"))
		case "/account/42":
			switch {
			case user == "":
				w.Write([]byte(pad(`<html><body>please log in <input type="password" name="password"></body></html>`)))
			case loginBug || user == "admin":
				w.Write([]byte(pad("<html><body>account 42: balance $1000, owner admin, email a@b.c</body></html>")))
			default:
				w.Write([]byte(pad("<html><body>403 — account 42 is not yours, " + user + "</body></html>")))
			}
		default:
			http.NotFound(w, r)
		}
	}
}

func idorFindings(t *testing.T, srv *httptest.Server) map[string]bool {
	t.Helper()
	g := graph.New()
	host := strings.TrimPrefix(srv.URL, "http://")
	tg := core.ParseTarget(host)
	c := core.NewCollector(tg, g, newLogSink(&[]string{}))
	c.SetScope(core.NewScope(tg, true, nil))
	c.Node(graph.NodeURL, srv.URL+"/account/42", "/account/42", map[string]any{"status": 200})
	cfg := config.Default()
	cfg.HTTPUserAgent = "test"
	cfg.RateLimitPerHost = 50
	cfg.LoginURL = srv.URL + "/login"
	cfg.LoginUsername, cfg.LoginPassword = "admin", "adminpass"
	cfg.LoginUsername2, cfg.LoginPassword2 = "bob", "bobpass"
	(LoginSource{Cfg: cfg}).Run(context.Background(), c) // establish session A (admin)
	if err := (AccessSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, id := range c.ListByType(graph.NodeFinding) {
		keys[id] = true
	}
	return keys
}

func TestTwoUserIDOR(t *testing.T) {
	srv := httptest.NewServer(idorSite(true))
	defer srv.Close()
	keys := idorFindings(t, srv)
	if !keys["idor:"+srv.URL+"/account/42"] {
		t.Error("two-user IDOR on /account/42 was not reported")
	}
}

func TestTwoUserIDORProperAuthz(t *testing.T) {
	srv := httptest.NewServer(idorSite(false))
	defer srv.Close()
	keys := idorFindings(t, srv)
	if keys["idor:"+srv.URL+"/account/42"] {
		t.Error("a resource with proper per-user authorization must NOT be reported as IDOR")
	}
}

func TestAccessControlInapplicableWithoutAuth(t *testing.T) {
	// No login and no request headers: nothing to compare against.
	if (AccessSource{Cfg: config.Default()}).Applicable(core.Target{}) {
		t.Error("access-control check should be inapplicable without an auth context")
	}
	cfg := config.Default()
	cfg.LoginURL = "http://x/login"
	if !(AccessSource{Cfg: cfg}).Applicable(core.Target{}) {
		t.Error("access-control check should apply once a login is configured")
	}
}

func TestProtectedLooking(t *testing.T) {
	yes := []string{"http://h/account/42", "http://h/users/7", "http://h/profile", "http://h/api/order?id=1", "http://h/x/550e8400-e29b-41d4-a716-446655440000"}
	no := []string{"http://h/about", "http://h/blog/hello-world", "http://h/static/app.css"}
	for _, u := range yes {
		pu, _ := url.Parse(u)
		if !protectedLooking(pu) {
			t.Errorf("%s should look protected", u)
		}
	}
	for _, u := range no {
		pu, _ := url.Parse(u)
		if protectedLooking(pu) {
			t.Errorf("%s should NOT look protected", u)
		}
	}
}
