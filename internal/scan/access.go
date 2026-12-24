package scan

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

const accessMaxResources = 40 // how many protected-looking resources to test

// protectedWords in a path suggest a resource that should require a session.
var protectedWords = []string{"account", "profile", "/user", "/users", "admin", "order", "invoice",
	"dashboard", "setting", "document", "/doc", "download", "private", "/me/", "billing", "wallet"}

// protectedParams name an object reference an attacker would tamper with.
var protectedParams = map[string]bool{
	"id": true, "uid": true, "user": true, "user_id": true, "userid": true, "account": true,
	"account_id": true, "order": true, "order_id": true, "doc": true, "document": true,
	"file": true, "pid": true, "number": true, "invoice": true, "profile": true,
}

// AccessSource looks for broken access control: a protected-looking resource
// that returns the same data with and without the scan's session. It compares
// two contexts — authenticated (the login/cookie the scan carries) and
// anonymous — so a resource that should require a session but does not is
// flagged (forced browsing / missing authorization, the basis of IDOR). It runs
// only when the scan has an authenticated context to compare against.
type AccessSource struct {
	Cfg config.Config
}

func (AccessSource) Name() string      { return "access-control" }
func (AccessSource) Stage() core.Stage { return core.StagePost }
func (s AccessSource) Applicable(core.Target) bool {
	return s.Cfg.VulnScan && (s.Cfg.LoginURL != "" || len(s.Cfg.RequestHeaders) > 0)
}

func (s AccessSource) Run(ctx context.Context, c *core.Collector) error {
	ctx = withScope(ctx, c)
	authHeaders := withAuthCookie(parseHeaders(s.Cfg.RequestHeaders), c.AuthCookie())
	cookie := authHeaders["Cookie"]
	if cookie == "" {
		return nil // no session was established — nothing to compare against
	}

	// Optional second account, for two-user (horizontal) IDOR. It must be a
	// DIFFERENT user than the primary, or it would trivially "see its own" data.
	var cookieB string
	if s.Cfg.LoginURL != "" && s.Cfg.LoginUsername2 != "" && s.Cfg.LoginUsername2 != s.Cfg.LoginUsername {
		if cb, ok := LoginSource(s).login(ctx, c, s.Cfg.LoginUsername2, s.Cfg.LoginPassword2); ok && cb != "" && cb != cookie {
			cookieB = cb
		}
	}

	seen := map[string]bool{}
	// A host that serves the same 200 page for any path (a single-page-app shell
	// or a soft 404) would make every protected-looking URL appear "accessible
	// without a session". catchAllBody fetches, once per host, what a
	// definitely-absent path returns anonymously; a resource whose anonymous body
	// merely matches that catch-all page is not a real finding.
	controlBody := map[string]string{}
	controlDone := map[string]bool{}
	catchAllBody := func(pu *url.URL) (string, bool) {
		h := pu.Host
		if !controlDone[h] {
			controlDone[h] = true
			ctrl := s.get(ctx, pu.Scheme+"://"+pu.Host+"/attackcanvas-absent-"+randAlnum(10), "")
			if ctrl.ok && ctrl.status == 200 && len(ctrl.body) >= 128 {
				controlBody[h] = ctrl.body
			}
		}
		b := controlBody[h]
		return b, b != ""
	}
	isCatchAll := func(pu *url.URL, body string) bool {
		ctrl, ok := catchAllBody(pu)
		return ok && bodySimilarity(body, ctrl) >= 0.95
	}
	tested := 0
	for _, u := range c.ListByType(graph.NodeURL) {
		if ctx.Err() != nil || tested >= accessMaxResources {
			break
		}
		pu, err := url.Parse(u)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || !inScopeURL(c, u) {
			continue
		}
		n, ok := c.GetNode(graph.NodeURL, u)
		if !ok {
			continue
		}
		if _, has := n.Props["status"]; !has {
			continue
		}
		if seen[u] || !protectedLooking(pu) {
			continue
		}
		seen[u] = true

		// Authenticated request: must be real, served content.
		authed := s.get(ctx, u, cookie)
		if !authed.ok || authed.status != 200 || len(authed.body) < 128 {
			continue
		}
		if isCatchAll(pu, authed.body) {
			continue // even the authenticated body is the host's catch-all page
		}
		tested++

		// Anonymous request to the same resource.
		anon := s.get(ctx, u, "")
		anonSees := anon.ok && anon.status == 200 && !looksLikeLoginPage(anon.body) && !isCatchAll(pu, anon.body)
		if anonSees && bodySimilarity(authed.body, anon.body) >= 0.95 {
			key := "access:" + u
			c.Finding("medium", key,
				"Нарушение контроля доступа (ресурс доступен без авторизации)",
				"Защищённый ресурс возвращает те же данные без сессии — проверка авторизации отсутствует (forced browsing, основа IDOR).",
				c.HostID(hostOf(u)))
			c.Evidence(key, "GET "+u+"\nwith session:    HTTP "+itoa(authed.status)+", "+itoa(len(authed.body))+" bytes\nwithout session: HTTP "+itoa(anon.status)+", "+itoa(len(anon.body))+" bytes\nbodies are the same: the resource is served without authentication.")
			c.Flush()
			continue
		}

		// Two-user IDOR: the resource is protected from anonymous access, yet a
		// DIFFERENT authenticated user is served the same data — object-level
		// authorization is missing (horizontal privilege escalation).
		if cookieB != "" && !anonSees {
			other := s.get(ctx, u, cookieB)
			if other.ok && other.status == 200 && !looksLikeLoginPage(other.body) &&
				!isCatchAll(pu, other.body) && bodySimilarity(authed.body, other.body) >= 0.95 {
				key := "idor:" + u
				c.Finding("high", key,
					"IDOR: доступ к чужому объекту (горизонтальное повышение привилегий)",
					"Защищённый ресурс одного пользователя полностью доступен другому пользователю: объектная авторизация не проверяется (IDOR).",
					c.HostID(hostOf(u)))
				c.Evidence(key, "GET "+u+"\nuser A session: HTTP "+itoa(authed.status)+", "+itoa(len(authed.body))+" bytes\nuser B session: HTTP "+itoa(other.status)+", "+itoa(len(other.body))+" bytes\nanonymous: denied\nuser B is served user A's data: object-level authorization is missing.")
				c.Flush()
			}
		}
	}
	return nil
}

// get fetches u, optionally with a Cookie header, through the throttled client.
func (s AccessSource) get(ctx context.Context, u, cookie string) injResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return injResult{}
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return injResult{}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, injBodyLimit))
	return injResult{ok: true, status: resp.StatusCode, header: resp.Header, body: string(body)}
}

// protectedLooking reports whether a URL names a resource that should normally
// require a session: an id-like path segment, a protected-sounding path, or an
// object-reference query parameter.
func protectedLooking(pu *url.URL) bool {
	for _, seg := range strings.Split(pu.Path, "/") {
		if idLikeSegment(seg) {
			return true
		}
	}
	lp := strings.ToLower(pu.Path)
	for _, w := range protectedWords {
		if strings.Contains(lp, w) {
			return true
		}
	}
	for name := range pu.Query() {
		if protectedParams[strings.ToLower(name)] {
			return true
		}
	}
	return false
}

// looksLikeLoginPage reports whether a body is a login/sign-in page (a password
// field is the reliable tell) — i.e. the anonymous request was bounced to login.
func looksLikeLoginPage(body string) bool {
	b := strings.ToLower(body)
	return strings.Contains(b, `type="password"`) || strings.Contains(b, `type='password'`)
}
