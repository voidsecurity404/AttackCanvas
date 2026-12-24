package scan

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

// TestCredentialChangeForm unit-tests the change-password form detector.
func TestCredentialChangeForm(t *testing.T) {
	cases := []struct {
		name string
		f    htmlForm
		want bool
	}{
		{"two password fields", htmlForm{params: url.Values{"password_new": {"1"}, "password_conf": {"1"}}, password: 2}, true},
		{"new-password by name", htmlForm{params: url.Values{"new_password": {"1"}, "token": {"x"}}}, true},
		{"confirm by name", htmlForm{params: url.Values{"pwd": {"1"}, "pwd_confirm": {"1"}}}, true},
		{"plain login (one password)", htmlForm{params: url.Values{"username": {"a"}, "password": {"b"}}, password: 1}, false},
		{"search form", htmlForm{params: url.Values{"q": {"x"}}}, false},
	}
	for _, c := range cases {
		if got := credentialChangeForm(c.f); got != c.want {
			t.Errorf("%s: credentialChangeForm = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestChangePasswordFormNotSubmitted proves the injector never submits a
// change-password form — submitting it (even with defaults) could change the
// target's credentials and lock the tester out. This mirrors DVWA's GET-based
// CSRF "change password" form.
func TestChangePasswordFormNotSubmitted(t *testing.T) {
	var changed int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("password_new") != "" {
			atomic.AddInt32(&changed, 1) // the password-change endpoint was hit with a value
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><body><form action="/" method="GET">`+
			`<input type="password" name="password_new">`+
			`<input type="password" name="password_conf">`+
			`<input type="submit" name="Change" value="Change"></form></body></html>`)
	}))
	defer srv.Close()

	apiLab(t, srv, srv.URL, map[string]any{"status": 200})
	if n := atomic.LoadInt32(&changed); n != 0 {
		t.Errorf("injector submitted a change-password form %d time(s); it must never be submitted", n)
	}
}
