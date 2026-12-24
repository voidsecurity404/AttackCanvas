package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"

	htmlpkg "golang.org/x/net/html"
)

// LoginSource performs a form login before the rest of the scan, so that the
// crawler and the injection scanner reach pages behind authentication. It
// fetches the login form (carrying across any hidden/CSRF fields), submits the
// configured credentials, and stores the resulting session cookie on the shared
// collector for every later source to use. It runs in the first stage, so the
// cookie is set before probing, crawling or injection.
type LoginSource struct {
	Cfg config.Config
}

func (LoginSource) Name() string                  { return "login" }
func (LoginSource) Stage() core.Stage             { return core.StageDiscovery }
func (s LoginSource) Applicable(core.Target) bool { return s.Cfg.LoginURL != "" }

func (s LoginSource) Run(ctx context.Context, c *core.Collector) error {
	ctx = withScope(ctx, c)
	if cookie, ok := s.login(ctx, c, s.Cfg.LoginUsername, s.Cfg.LoginPassword); ok {
		c.SetAuthCookie(cookie)
	}
	return nil
}

// login performs one form login with the given credentials and returns the
// resulting session cookie, or ("", false) if the login did not take. It does
// not store the cookie on the collector — the caller decides what to do with
// it — so it can be reused to establish a second session (two-user IDOR). The
// caller is expected to have scoped ctx with withScope.
func (s LoginSource) login(ctx context.Context, c *core.Collector, username, password string) (string, bool) {
	loginURL := s.Cfg.LoginURL
	if !inScopeURL(c, loginURL) {
		c.Log(core.LogWarn, "вход: URL формы логина вне области сканирования — пропуск")
		return "", false
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", false
	}
	client := &http.Client{
		Timeout:   20 * time.Second,
		Transport: baseTransport, // scoped dialer via ctx; follows redirects to keep the session
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	// 1. Fetch the login page and read its form (hidden fields included).
	form, err := s.fetchLoginForm(ctx, client, loginURL)
	if err != nil {
		c.Log(core.LogWarn, "вход: не удалось получить форму логина: "+err.Error())
		return "", false
	}

	// 2. Fill the credentials into the form's own fields.
	userField, passField := s.pickFields(form)
	if passField == "" {
		c.Log(core.LogWarn, "вход: на странице не найдено поле пароля — пропуск")
		return "", false
	}
	form.values.Set(userField, username)
	form.values.Set(passField, password)

	// 3. Submit the form and read where it landed.
	landing, finalURL, err := s.submit(ctx, client, form)
	if err != nil {
		c.Log(core.LogWarn, "вход: отправка формы не удалась: "+err.Error())
		return "", false
	}

	// 4. Collect the session cookies the server set. Gather from the login URL,
	// the form action, and wherever the submit finally landed (a login that
	// redirects may set its cookie for the landing host or path), de-duplicated.
	seenCookie := map[string]bool{}
	var parts []string
	collect := func(raw string, u *url.URL) {
		if u == nil {
			if pu, err := url.Parse(raw); err == nil {
				u = pu
			} else {
				return
			}
		}
		for _, ck := range jar.Cookies(u) {
			if seenCookie[ck.Name] {
				continue
			}
			seenCookie[ck.Name] = true
			parts = append(parts, ck.Name+"="+ck.Value)
		}
	}
	collect(loginURL, nil)
	collect(form.action, nil)
	collect("", finalURL)
	if len(parts) == 0 {
		c.Log(core.LogWarn, "вход: сервер не выдал cookie сессии — вход, вероятно, не удался")
		return "", false
	}
	cookie := strings.Join(parts, "; ")

	// 5. Verify the login took: the page the submit landed on should no longer
	// show a password field (a failed login re-renders the form). We check the
	// submit's own response, not a fresh GET of the login URL — many sites keep
	// serving the login form at that URL even to an authenticated session.
	if doc, perr := htmlpkg.Parse(strings.NewReader(landing)); perr == nil && hasPasswordInput(doc) {
		c.Log(core.LogWarn, "вход: после отправки всё ещё видна форма логина — проверьте логин/пароль")
		return "", false
	}
	c.Log(core.LogInfo, fmt.Sprintf("вход выполнен: сессия установлена (cookie: %d)", len(parts)))
	return cookie, true
}

// loginForm is a login form found on the page: where to submit it, how, and the
// values of all its fields (so hidden CSRF tokens are carried back unchanged).
type loginForm struct {
	action string
	method string
	values url.Values
	fields []formField
}

type formField struct {
	name string
	typ  string
}

func (s LoginSource) fetchLoginForm(ctx context.Context, client *http.Client, loginURL string) (*loginForm, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loginURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	for name, value := range parseHeaders(s.Cfg.RequestHeaders) {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, injBodyLimit))
	doc, err := htmlpkg.Parse(strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	base := resp.Request.URL // final URL after redirects, for resolving the action

	var found *loginForm
	var walk func(*htmlpkg.Node)
	walk = func(n *htmlpkg.Node) {
		if found != nil {
			return
		}
		if n.Type == htmlpkg.ElementNode && n.Data == "form" {
			if f := collectLoginForm(n, base); f != nil {
				found = f
				return
			}
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	walk(doc)
	if found == nil {
		return nil, fmt.Errorf("форма логина не найдена")
	}
	return found, nil
}

// collectLoginForm reads a <form> into a loginForm, but only if it holds a
// password field (that is what makes it a login form).
func collectLoginForm(n *htmlpkg.Node, base *url.URL) *loginForm {
	f := &loginForm{method: "POST", values: url.Values{}}
	if m := strings.ToUpper(attr(n, "method")); m == "GET" || m == "POST" {
		f.method = m
	}
	resolved := base
	if action := attr(n, "action"); action != "" {
		if ref, err := url.Parse(action); err == nil {
			resolved = base.ResolveReference(ref)
		}
	}
	au := *resolved
	au.RawQuery, au.Fragment = "", "" // a GET submit replaces the action's query; drop it so action+"?"+encode is well-formed
	f.action = au.String()

	hasPassword := false
	var walk func(*htmlpkg.Node)
	walk = func(x *htmlpkg.Node) {
		if x.Type == htmlpkg.ElementNode && (x.Data == "input" || x.Data == "textarea" || x.Data == "select") {
			name := attr(x, "name")
			typ := strings.ToLower(attr(x, "type"))
			if name != "" {
				f.fields = append(f.fields, formField{name: name, typ: typ})
				f.values.Set(name, attr(x, "value")) // default/hidden value (CSRF token etc.)
				if typ == "password" {
					hasPassword = true
				}
			}
		}
		for ch := x.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	walk(n)
	if !hasPassword {
		return nil
	}
	return f
}

// pickFields chooses which form fields receive the username and password,
// honouring the configured names and otherwise autodetecting them.
func (s LoginSource) pickFields(f *loginForm) (userField, passField string) {
	passField = s.Cfg.LoginPassField
	userField = s.Cfg.LoginUserField
	for _, fl := range f.fields {
		if passField == "" && fl.typ == "password" {
			passField = fl.name
		}
	}
	if userField == "" {
		// The text/email field that is not the password — prefer a telling name.
		for _, fl := range f.fields {
			if fl.name == passField {
				continue
			}
			if fl.typ == "text" || fl.typ == "email" || fl.typ == "" {
				n := strings.ToLower(fl.name)
				if strings.Contains(n, "user") || strings.Contains(n, "email") || strings.Contains(n, "login") || strings.Contains(n, "name") {
					userField = fl.name
					break
				}
				if userField == "" {
					userField = fl.name // fall back to the first such field
				}
			}
		}
	}
	if userField == "" {
		userField = "username"
	}
	return userField, passField
}

// submit sends the filled login form and returns the body of the page it landed
// on (after any redirects), so the caller can tell a successful login from a
// re-rendered login form.
func (s LoginSource) submit(ctx context.Context, client *http.Client, f *loginForm) (string, *url.URL, error) {
	var req *http.Request
	var err error
	if f.method == "GET" {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, f.action+"?"+f.values.Encode(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, f.action, strings.NewReader(f.values.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, injBodyLimit))
	resp.Body.Close()
	return string(body), resp.Request.URL, nil
}

func hasPasswordInput(n *htmlpkg.Node) bool {
	if n.Type == htmlpkg.ElementNode && n.Data == "input" && strings.ToLower(attr(n, "type")) == "password" {
		return true
	}
	for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
		if hasPasswordInput(ch) {
			return true
		}
	}
	return false
}

// withAuthCookie merges a session cookie (from the login step) into a header
// map, appending to any Cookie the user already set.
func withAuthCookie(headers map[string]string, cookie string) map[string]string {
	if cookie == "" {
		return headers
	}
	if headers == nil {
		headers = map[string]string{}
	}
	if existing := headers["Cookie"]; existing != "" {
		headers["Cookie"] = existing + "; " + cookie
	} else {
		headers["Cookie"] = cookie
	}
	return headers
}
