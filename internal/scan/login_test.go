package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// loginSite serves a login form with a CSRF token and a protected area. The
// POST only succeeds with the right token + credentials, and only then sets a
// session cookie; with the session, the login page shows "welcome" (no password
// field), which is how the scanner verifies it is in.
func loginSite() http.HandlerFunc {
	const token = "tok-123abc"
	return func(w http.ResponseWriter, r *http.Request) {
		authed := false
		if ck, err := r.Cookie("SESSION"); err == nil && ck.Value == "ok" {
			authed = true
		}
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodPost {
				r.ParseForm()
				if r.PostForm.Get("user_token") == token &&
					r.PostForm.Get("username") == "admin" &&
					r.PostForm.Get("password") == "s3cret" {
					http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: "ok", Path: "/"})
					w.Write([]byte("<html><body>welcome admin</body></html>"))
					return
				}
				w.Write([]byte("<html><body>bad credentials" + loginFormHTML(token) + "</body></html>"))
				return
			}
			if authed {
				w.Write([]byte("<html><body>welcome admin</body></html>"))
				return
			}
			w.Write([]byte("<html><body>" + loginFormHTML(token) + "</body></html>"))
		default:
			http.NotFound(w, r)
		}
	}
}

func loginFormHTML(token string) string {
	return `<form method="post" action="/login">
		<input type="hidden" name="user_token" value="` + token + `">
		<input type="text" name="username">
		<input type="password" name="password">
		<input type="submit" value="Login">
	</form>`
}

func runLogin(t *testing.T, srv *httptest.Server, cfg config.Config) *core.Collector {
	t.Helper()
	g := graph.New()
	host := strings.TrimPrefix(srv.URL, "http://")
	tg := core.ParseTarget(host)
	c := core.NewCollector(tg, g, newLogSink(&[]string{}))
	c.SetScope(core.NewScope(tg, true, nil))
	if err := (LoginSource{Cfg: cfg}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLoginSucceeds(t *testing.T) {
	srv := httptest.NewServer(loginSite())
	defer srv.Close()
	cfg := config.Default()
	cfg.HTTPUserAgent = "test"
	cfg.LoginURL = srv.URL + "/login"
	cfg.LoginUsername = "admin"
	cfg.LoginPassword = "s3cret"

	c := runLogin(t, srv, cfg)
	cookie := c.AuthCookie()
	if !strings.Contains(cookie, "SESSION=ok") {
		t.Errorf("login did not establish a session cookie, got %q", cookie)
	}
}

func TestLoginWrongPasswordSetsNoCookie(t *testing.T) {
	srv := httptest.NewServer(loginSite())
	defer srv.Close()
	cfg := config.Default()
	cfg.HTTPUserAgent = "test"
	cfg.LoginURL = srv.URL + "/login"
	cfg.LoginUsername = "admin"
	cfg.LoginPassword = "wrong"

	c := runLogin(t, srv, cfg)
	if cookie := c.AuthCookie(); cookie != "" {
		t.Errorf("a failed login must not set an auth cookie, got %q", cookie)
	}
}

// TestLoginGETFormWithActionQuery exercises a GET login form whose action
// carries its own query string. The scanner must submit to the bare action
// (a GET submit replaces the action's query), not produce a malformed
// "...?next=/home?username=..." URL.
func TestLoginGETFormWithActionQuery(t *testing.T) {
	const token = "tok-xyz"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if q.Get("user_token") == token && q.Get("username") == "admin" && q.Get("password") == "s3cret" {
			http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: "ok", Path: "/"})
			w.Write([]byte("<html><body>welcome admin</body></html>"))
			return
		}
		w.Write([]byte(`<html><body><form method="get" action="/login?next=/home">
			<input type="hidden" name="user_token" value="` + token + `">
			<input type="text" name="username">
			<input type="password" name="password">
			<input type="submit" value="Login"></form></body></html>`))
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.HTTPUserAgent = "test"
	cfg.LoginURL = srv.URL + "/login"
	cfg.LoginUsername = "admin"
	cfg.LoginPassword = "s3cret"

	c := runLogin(t, srv, cfg)
	if cookie := c.AuthCookie(); !strings.Contains(cookie, "SESSION=ok") {
		t.Errorf("GET login with a query in the form action did not establish a session, got %q", cookie)
	}
}

func TestLoginDisabledWhenNoURL(t *testing.T) {
	// LoginSource must not be applicable without a login URL.
	if (LoginSource{Cfg: config.Default()}).Applicable(core.Target{}) {
		t.Error("login should be inapplicable when no LoginURL is configured")
	}
}

func TestWithAuthCookieMerges(t *testing.T) {
	got := withAuthCookie(map[string]string{"Cookie": "a=1"}, "b=2")
	if got["Cookie"] != "a=1; b=2" {
		t.Errorf("expected merged cookie, got %q", got["Cookie"])
	}
	if got := withAuthCookie(nil, ""); got != nil {
		t.Error("no cookie should leave headers untouched")
	}
}
