package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	htmlpkg "golang.org/x/net/html"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// InjectionSource actively tests discovered parameters and HTML forms for
// injection vulnerabilities: reflected XSS, SQL injection, path traversal / LFI,
// open redirect, server-side template injection, CRLF/header injection and OS
// command injection.
//
// Every finding is CONFIRMED before it is reported — a differential comparison,
// an out-of-context content match, a scaling time delay or an exact reflected
// break-out — so the false-positive rate is kept very low. A single reflection
// or a single error string is never enough on its own.
//
// The payloads are strictly read-only: they prove a vulnerability (a boolean
// comparison, a short sleep, a file read of /etc/passwd, an arithmetic result)
// without changing data or running a destructive statement. Active; gated on
// consent, the VulnScan toggle and the scan scope.
type InjectionSource struct{ Cfg config.Config }

func (InjectionSource) Name() string      { return "vuln-scan" }
func (InjectionSource) Stage() core.Stage { return core.StagePost }

func (s InjectionSource) Applicable(core.Target) bool { return s.Cfg.VulnScan }

// Budget caps for one scan, so a target with thousands of parameters can never
// turn the scanner into a flood.
const (
	injMaxCandidates = 160  // distinct (endpoint, parameter) pairs tested
	injMaxRequests   = 6000 // hard ceiling on requests across the whole source
	injWorkers       = 6    // candidates tested in parallel
	injFormPages     = 25   // pages fetched to harvest <form> inputs
	injBodyLimit     = 512 << 10
)

func (s InjectionSource) Run(ctx context.Context, c *core.Collector) error {
	ctx = withScope(ctx, c) // redirects and dials never leave the scope
	in := &injector{
		c:       c,
		ua:      s.Cfg.HTTPUserAgent,
		headers: withAuthCookie(parseHeaders(s.Cfg.RequestHeaders), c.AuthCookie()),
	}
	// GraphQL introspection is independent of parameter candidates, so probe it
	// first — an API may expose a GraphQL endpoint and no classic parameters.
	in.checkGraphQL(ctx)

	cands := in.discover(ctx)
	if len(cands) == 0 {
		return nil
	}
	c.Log(core.LogInfo, fmt.Sprintf("проверка уязвимостей: параметров к проверке %d", len(cands)))

	sem := make(chan struct{}, injWorkers)
	var wg sync.WaitGroup
	for _, cand := range cands {
		if ctx.Err() != nil || in.overBudget() {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(cand injCandidate) {
			defer wg.Done()
			defer func() { <-sem }()
			defer core.Recover(c)
			if ctx.Err() == nil && !in.overBudget() {
				in.test(ctx, cand)
				c.Flush()
			}
		}(cand)
	}
	wg.Wait()
	// Stored/second-order XSS is a whole-site pass, not a per-candidate one, so
	// it runs after the parameter tests finish.
	if ctx.Err() == nil && !in.overBudget() {
		in.checkStoredXSS(ctx, cands)
		c.Flush()
	}
	c.Log(core.LogInfo, fmt.Sprintf("проверка уязвимостей: отправлено запросов %d", in.requests.Load()))
	return nil
}

// checkStoredXSS confirms stored (persistent / second-order) XSS. It seeds each
// form/query parameter with a unique, complete script tag, then re-fetches the
// site's pages and reports a parameter whose exact tag comes back UNENCODED on
// any page. Because the pages are fetched fresh (the marker is not in their
// request), a value that is merely reflected in its own response can never
// match — only a value that was actually stored and served — so this never
// double-counts a reflected XSS and never fires on a coincidence.
func (in *injector) checkStoredXSS(ctx context.Context, cands []injCandidate) {
	type seed struct {
		cand  injCandidate
		proof string
	}
	var seeds []seed
	for _, cand := range cands {
		if cand.enc != encForm {
			continue
		}
		if ctx.Err() != nil || in.overBudget() {
			break
		}
		payload := "<svg onload=alert(sx" + randAlnum(10) + ")>"
		if res := in.send(ctx, cand, payload); res.ok {
			seeds = append(seeds, seed{cand, payload})
		}
	}
	if len(seeds) == 0 {
		return
	}

	reported := make([]bool, len(seeds))
	for _, page := range in.candidatePages(injFormPages) {
		if ctx.Err() != nil || in.overBudget() {
			break
		}
		res := in.get(ctx, page)
		if !res.ok {
			continue
		}
		if ct := strings.ToLower(res.header.Get("Content-Type")); ct != "" && !strings.Contains(ct, "html") {
			continue
		}
		for i := range seeds {
			if reported[i] || !strings.Contains(res.body, seeds[i].proof) {
				continue
			}
			reported[i] = true
			in.report(seeds[i].cand, "xss-stored", "high",
				"Хранимый XSS",
				"Значение параметра «"+seeds[i].cand.test+"» сохраняется и позже отдаётся на странице без экранирования — внедрённый скрипт выполнится у каждого, кто её откроет.",
				"stored via "+seeds[i].cand.method+" "+seeds[i].cand.action+" ("+seeds[i].cand.test+")\nsurfaced unencoded at: "+page+"\n"+reflectionSnippet(res.body, seeds[i].proof))
		}
	}
}

// injector carries the shared state of one run.
type injector struct {
	c        *core.Collector
	ua       string
	headers  map[string]string // extra request headers (e.g. a session cookie)
	requests atomic.Int64
	mu       sync.Mutex // serialises Finding/Evidence writes to the collector
	timeMu   sync.Mutex // serialises time-based measurements across workers
}

// injClient is the injector's own client: the shared base transport (so it is
// still scope-guarded and keep-alive-free) but NOT wrapped by throttleTransport.
// The injector paces itself through activeThrottle BEFORE it starts timing a
// request, so a time-based check measures the server, not the throttle's wait.
var injClient = &http.Client{
	Timeout:   probeClient.Timeout,
	Transport: baseTransport,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // report each path's own status
	},
}

// measureDelay runs one time-based payload family's probes under the global
// timing lock and reports whether the delay scaled with the requested sleep:
// a zero-second control is fast, a 5-second sleep is slow on two tries, and a
// 2-second sleep sits clearly between them. make(secs) builds the payload for a
// given sleep length; it is appended to the parameter's original value.
//
// The lock matters for correctness, not just speed: the scanner runs several
// workers, and a real SLEEP() on one of them holds a backend connection so
// that unrelated requests queue behind it. Without this lock a payload that
// does nothing (say PG_SLEEP on MySQL) could be timed while another worker's
// real sleep is inflating every response, and be misread as a vulnerability.
// Serialising the measurements means the only thing that can slow a probe is
// that probe's own payload.
func (in *injector) measureDelay(ctx context.Context, cand injCandidate, make func(int) string) (confirmed bool, control, long, short time.Duration) {
	in.timeMu.Lock()
	defer in.timeMu.Unlock()
	c := in.send(ctx, cand, cand.orig()+make(0))
	if !c.ok || c.ttfb > 3*time.Second {
		return false, 0, 0, 0
	}
	long1 := in.timedSend(ctx, cand, make(sqlSleepLong))
	if long1 < delayFloor(c.ttfb, sqlSleepLong) {
		return false, 0, 0, 0 // the long sleep did not land: not injectable
	}
	long2 := in.timedSend(ctx, cand, make(sqlSleepLong))
	sh := in.timedSend(ctx, cand, make(sqlSleepShort))
	ok := long2 >= delayFloor(c.ttfb, sqlSleepLong) &&
		sh >= c.ttfb+sleepUnit &&
		long2-sh >= gapFloor()
	return ok, c.ttfb, long2, sh
}

// parseHeaders turns "Name: value" lines into a header map.
func parseHeaders(lines []string) map[string]string {
	if len(lines) == 0 {
		return nil
	}
	m := map[string]string{}
	for _, line := range lines {
		if name, value, ok := strings.Cut(line, ":"); ok {
			name = strings.TrimSpace(name)
			if name != "" {
				m[name] = strings.TrimSpace(value)
			}
		}
	}
	return m
}

func (in *injector) overBudget() bool { return in.requests.Load() >= injMaxRequests }

// sleepUnit is how long one unit of a time-based payload's requested delay takes
// on the server. It is time.Second in production; tests shrink it so the
// time-based SQLi/command-injection checks run in a fraction of a second while
// exercising the exact same scaling logic.
var sleepUnit = time.Second

// gapFloor is the minimum difference between the long and short time-based
// probes that still counts as "the delay scaled with the request".
func gapFloor() time.Duration { return 18 * sleepUnit / 10 }

// injCandidate is one parameter of one endpoint to test. params holds every
// field with its original value; test names the one field being varied.
// injection encodings: how send() places the payload in the request.
const (
	encForm = iota // query string (GET) or x-www-form-urlencoded body (POST)
	encJSON        // application/json body, payload in a JSON string value
	encPath        // payload substituted into a URL path segment
)

// pathMark is the sentinel in a path candidate's template that send() replaces
// with the (escaped) payload. It is a character no real URL path contains.
const pathMark = "\x00"

type injCandidate struct {
	method string // GET or POST
	action string // scheme://host/path (no query)
	params url.Values
	test   string
	kinds  map[string]bool // candidate kinds from the parameter name (hint only)
	enc    int             // encForm (default), encJSON or encPath
	tmpl   string          // for encPath: the full URL with pathMark where the payload goes
}

func (cand injCandidate) host() string { return hostOf(cand.action) }

// orig is the parameter's original value.
func (cand injCandidate) orig() string { return cand.params.Get(cand.test) }

// ----------------------------------------------------------------- discovery

// discover gathers candidates from query strings of discovered URLs and from
// HTML forms on live pages, de-duplicated and capped.
func (in *injector) discover(ctx context.Context) []injCandidate {
	seen := map[string]bool{}
	var out []injCandidate
	add := func(cand injCandidate) bool {
		names := make([]string, 0, len(cand.params))
		for n := range cand.params {
			names = append(names, n)
		}
		sort.Strings(names)
		key := fmt.Sprintf("%d|%s|%s|%s|%s|%s", cand.enc, cand.method, cand.action, cand.tmpl, strings.Join(names, ","), cand.test)
		if seen[key] {
			return true
		}
		seen[key] = true
		out = append(out, cand)
		return len(out) < injMaxCandidates
	}

	// 1. Query parameters of every discovered URL.
	for _, u := range in.c.ListByType(graph.NodeURL) {
		pu, err := url.Parse(u)
		if err != nil || pu.RawQuery == "" {
			continue
		}
		if (pu.Scheme != "http" && pu.Scheme != "https") || !inScopeURL(in.c, u) {
			continue
		}
		q := pu.Query()
		action := pu.Scheme + "://" + pu.Host + pu.Path
		for name := range q {
			if !validParamName(name) {
				continue
			}
			if !add(injCandidate{method: "GET", action: action, params: q, test: name, kinds: kindSet(name)}) {
				return out
			}
			// An API-style endpoint may take the same input as a JSON body.
			if apiLike(action) && !add(injCandidate{method: "POST", action: action, params: q, test: name, kinds: kindSet(name), enc: encJSON}) {
				return out
			}
		}
	}

	// 2. HTML forms on live pages.
	for _, f := range in.discoverForms(ctx) {
		for name := range f.params {
			if !validParamName(name) || f.submit[name] {
				continue
			}
			if !add(injCandidate{method: f.method, action: f.action, params: f.params, test: name, kinds: kindSet(name)}) {
				return out
			}
			if apiLike(f.action) && !add(injCandidate{method: "POST", action: f.action, params: f.params, test: name, kinds: kindSet(name), enc: encJSON}) {
				return out
			}
		}
	}

	// 3. Path parameters: an id-like segment (/users/42, /item/<uuid>) is a
	// common injection point that carries no query string.
	for _, u := range in.c.ListByType(graph.NodeURL) {
		pu, err := url.Parse(u)
		if err != nil || pu.RawQuery != "" {
			continue
		}
		if (pu.Scheme != "http" && pu.Scheme != "https") || !inScopeURL(in.c, u) {
			continue
		}
		for _, pc := range pathCandidates(pu) {
			if !add(pc) {
				return out
			}
		}
	}
	return out
}

// apiLike reports whether an endpoint looks like a machine API (so a JSON body
// is worth trying) from its path alone.
func apiLike(action string) bool {
	pu, err := url.Parse(action)
	if err != nil {
		return false
	}
	p := strings.ToLower(pu.Path)
	if strings.HasSuffix(p, ".json") {
		return true
	}
	for _, seg := range []string{"/api/", "/api.", "/rest/", "/graphql", "/v1/", "/v2/", "/v3/", "/rpc/", "/jsonrpc"} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	return false
}

// pathCandidates returns one encPath candidate per id-like segment of the URL,
// each a template with the segment replaced by the payload marker.
func pathCandidates(pu *url.URL) []injCandidate {
	segs := strings.Split(pu.Path, "/")
	var out []injCandidate
	for i, seg := range segs {
		if !idLikeSegment(seg) {
			continue
		}
		marked := append(append([]string{}, segs[:i]...), pathMark)
		marked = append(marked, segs[i+1:]...)
		tmpl := pu.Scheme + "://" + pu.Host + strings.Join(marked, "/")
		action := pu.Scheme + "://" + pu.Host + pu.Path
		out = append(out, injCandidate{
			method: "GET",
			action: action,
			params: url.Values{"path": {seg}},
			test:   "path",
			kinds:  map[string]bool{"id": true},
			enc:    encPath,
			tmpl:   tmpl,
		})
	}
	return out
}

var reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var reObjectID = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)

// idLikeSegment reports whether a path segment looks like a record identifier
// worth fuzzing: a number, a UUID or a Mongo ObjectId. Narrow on purpose, so
// the crawler's ordinary pages (/about, /vulnerabilities/sqli) are left alone.
func idLikeSegment(seg string) bool {
	if seg == "" {
		return false
	}
	if reUUID.MatchString(seg) || reObjectID.MatchString(seg) {
		return true
	}
	for _, r := range seg {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true // all digits
}

func kindSet(name string) map[string]bool {
	m := map[string]bool{}
	for _, k := range classifyParam(name) {
		m[k] = true
	}
	return m
}

// htmlForm is a parsed <form> with its default field values. submit holds the
// names of submit/button fields: they are sent (many handlers only act when the
// submit button is present) but are not themselves injection candidates.
type htmlForm struct {
	method   string
	action   string
	params   url.Values
	submit   map[string]bool
	password int // count of type=password fields (a change-password form has ≥2)
}

// discoverForms fetches live pages and extracts their forms. Pages are the live
// web roots plus a capped number of discovered same-scope HTML pages.
func (in *injector) discoverForms(ctx context.Context) []htmlForm {
	pages := in.candidatePages(injFormPages)

	seen := map[string]bool{}
	var forms []htmlForm
	for _, page := range pages {
		if ctx.Err() != nil || len(forms) >= injFormPages {
			break
		}
		if !inScopeURL(in.c, page) {
			continue
		}
		res := in.get(ctx, page)
		if !res.ok || !strings.Contains(strings.ToLower(res.header.Get("Content-Type")), "html") && res.header.Get("Content-Type") != "" {
			continue
		}
		for _, f := range parseForms(page, res.body) {
			if credentialChangeForm(f) {
				continue // submitting it could change a password/credential (see below)
			}
			names := make([]string, 0, len(f.params))
			for n := range f.params {
				names = append(names, n)
			}
			sort.Strings(names)
			key := f.method + "|" + f.action + "|" + strings.Join(names, ",")
			if seen[key] || len(f.params) == 0 {
				continue
			}
			seen[key] = true
			forms = append(forms, f)
		}
	}
	return forms
}

// candidatePages returns the live web roots plus a capped number of discovered,
// same-scope, parameter-free pages that look like HTML (not static assets).
func (in *injector) candidatePages(limit int) []string {
	pages := liveBaseURLs(in.c)
	for _, u := range in.c.ListByType(graph.NodeURL) {
		if len(pages) >= limit {
			break
		}
		n, ok := in.c.GetNode(graph.NodeURL, u)
		if !ok {
			continue
		}
		if archived, _ := n.Props["archived"].(bool); archived {
			continue
		}
		if _, hasStatus := n.Props["status"]; !hasStatus {
			continue
		}
		pu, err := url.Parse(u)
		if err != nil || pu.RawQuery != "" || !looksLikePage(pu.Path) {
			continue
		}
		pages = append(pages, u)
	}
	return pages
}

// looksLikePage reports whether a path is a fetchable HTML page rather than a
// static asset (image, script, style, font, archive).
func looksLikePage(path string) bool {
	path = strings.ToLower(path)
	dot := strings.LastIndexByte(path, '.')
	slash := strings.LastIndexByte(path, '/')
	if dot <= slash {
		return true // no extension in the last segment
	}
	switch path[dot:] {
	case ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
		".ttf", ".map", ".json", ".xml", ".pdf", ".zip", ".gz", ".mp4", ".webp":
		return false
	}
	return true
}

// parseForms extracts every form of an HTML page with its default inputs.
func parseForms(pageURL, body string) []htmlForm {
	doc, err := htmlpkg.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	var forms []htmlForm
	var walk func(*htmlpkg.Node)
	walk = func(n *htmlpkg.Node) {
		if n.Type == htmlpkg.ElementNode && n.Data == "form" {
			forms = append(forms, collectForm(pageURL, n))
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	walk(doc)
	return forms
}

func collectForm(pageURL string, form *htmlpkg.Node) htmlForm {
	f := htmlForm{method: "GET", action: pageURL, params: url.Values{}, submit: map[string]bool{}}
	for _, a := range form.Attr {
		switch strings.ToLower(a.Key) {
		case "method":
			if strings.EqualFold(a.Val, "post") {
				f.method = "POST"
			}
		case "action":
			if abs := absURL(pageURL, strings.TrimSpace(a.Val)); abs != "" {
				if u, err := url.Parse(abs); err == nil {
					u.RawQuery, u.Fragment = "", ""
					f.action = u.String()
				}
			}
		}
	}
	var walk func(*htmlpkg.Node)
	walk = func(n *htmlpkg.Node) {
		if n.Type == htmlpkg.ElementNode {
			switch n.Data {
			case "input", "textarea", "select":
				name, value, typ := "", "", ""
				for _, a := range n.Attr {
					switch strings.ToLower(a.Key) {
					case "name":
						name = a.Val
					case "value":
						value = a.Val
					case "type":
						typ = strings.ToLower(a.Val)
					}
				}
				if name == "" || typ == "file" || typ == "reset" || typ == "image" {
					break
				}
				if value == "" {
					value = "1"
				}
				f.params.Set(name, value)
				if typ == "password" {
					f.password++
				}
				if typ == "submit" || typ == "button" {
					f.submit[name] = true // sent, but not an injection candidate
				}
			}
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	walk(form)
	return f
}

// credentialChangeForm reports whether submitting a form would change a
// password or credential (DVWA's CSRF "change password", a registration or
// "set new password" form, …). Such a form, submitted even with its default
// values, can match password/confirm fields and silently change the account's
// password — locking the tester out of the target — so the injector must never
// fuzz it. A plain login form (a single password field) is NOT a change form.
func credentialChangeForm(f htmlForm) bool {
	if f.password >= 2 {
		return true
	}
	passish := 0
	for name := range f.params {
		n := strings.ToLower(name)
		isPass := strings.Contains(n, "pass") || strings.Contains(n, "pwd")
		if isPass {
			passish++
		}
		if isPass && (strings.Contains(n, "new") || strings.Contains(n, "conf") ||
			strings.Contains(n, "repeat") || strings.Contains(n, "change") || strings.Contains(n, "again")) {
			return true
		}
	}
	return passish >= 2
}

// ----------------------------------------------------------------- requests

// injResult is one HTTP response captured for analysis.
type injResult struct {
	ok     bool
	status int
	header http.Header
	body   string
	ttfb   time.Duration // time until response headers (for time-based tests)
}

// get performs a plain GET (used for form discovery).
func (in *injector) get(ctx context.Context, rawurl string) injResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return injResult{}
	}
	return in.do(ctx, req)
}

// send issues one request for a candidate with the test parameter set to value.
func (in *injector) send(ctx context.Context, cand injCandidate, value string) injResult {
	switch cand.enc {
	case encJSON:
		return in.sendJSON(ctx, cand, value)
	case encPath:
		return in.sendPath(ctx, cand, value)
	}

	vals := url.Values{}
	for k, vs := range cand.params {
		for _, v := range vs {
			vals.Add(k, v)
		}
	}
	vals.Set(cand.test, value)

	var req *http.Request
	var err error
	if cand.method == "POST" {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, cand.action, strings.NewReader(vals.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, cand.action+"?"+vals.Encode(), nil)
	}
	if err != nil {
		return injResult{}
	}
	return in.do(ctx, req)
}

// sendJSON submits the candidate's parameters as a JSON object, with the tested
// parameter carrying the payload — how a modern API endpoint takes its input.
func (in *injector) sendJSON(ctx context.Context, cand injCandidate, value string) injResult {
	obj := make(map[string]string, len(cand.params))
	for k := range cand.params {
		obj[k] = cand.params.Get(k)
	}
	obj[cand.test] = value
	body, err := json.Marshal(obj)
	if err != nil {
		return injResult{}
	}
	method := cand.method
	if method == "" || method == "GET" {
		method = http.MethodPost // JSON bodies ride on POST
	}
	req, err := http.NewRequestWithContext(ctx, method, cand.action, bytes.NewReader(body))
	if err != nil {
		return injResult{}
	}
	req.Header.Set("Content-Type", "application/json")
	return in.do(ctx, req)
}

// sendPath substitutes the payload into the chosen path segment of the URL. The
// value is path-escaped so the request stays a valid URL; servers decode it
// back before routing, so the payload still reaches the handler.
func (in *injector) sendPath(ctx context.Context, cand injCandidate, value string) injResult {
	raw := strings.Replace(cand.tmpl, pathMark, url.PathEscape(value), 1)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return injResult{}
	}
	return in.do(ctx, req)
}

// sendKeyed sends the candidate's other parameters plus one extra key=value, in
// place of the original test key. It lets a check express a nested key such as
// user[$ne]=x (a NoSQL operator) that a plain value cannot. The bracketed key is
// URL-encoded on the way out and decoded by the target's query parser.
func (in *injector) sendKeyed(ctx context.Context, cand injCandidate, key, value string) injResult {
	vals := url.Values{}
	for k, vs := range cand.params {
		if k == cand.test {
			continue
		}
		for _, v := range vs {
			vals.Add(k, v)
		}
	}
	vals.Set(key, value)
	var req *http.Request
	var err error
	if cand.method == "POST" {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, cand.action, strings.NewReader(vals.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, cand.action+"?"+vals.Encode(), nil)
	}
	if err != nil {
		return injResult{}
	}
	return in.do(ctx, req)
}

func (in *injector) do(ctx context.Context, req *http.Request) injResult {
	if in.overBudget() {
		return injResult{}
	}
	// Pace ourselves through the shared per-host throttle BEFORE the timer, so
	// the throttle's wait is never counted as server response time. The key is
	// host:port, matching the pooled clients' throttle.
	p := activeThrottle.wait(ctx, req.URL.Host)
	if p == nil {
		return injResult{}
	}
	in.requests.Add(1)
	req.Header.Set("User-Agent", in.ua)
	req.Header.Set("Accept", "*/*")
	for name, value := range in.headers {
		req.Header.Set(name, value)
	}
	start := time.Now()
	resp, err := injClient.Do(req) // scoped, does not follow redirects
	ttfb := time.Since(start)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	var retryAfter time.Duration
	if resp != nil {
		retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	activeThrottle.observe(p, status, retryAfter, err != nil)
	if err != nil {
		return injResult{}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, injBodyLimit))
	resp.Body.Close()
	return injResult{ok: true, status: resp.StatusCode, header: resp.Header, body: string(body), ttfb: ttfb}
}

// ----------------------------------------------------------------- per candidate

// injBaseline is what a candidate looks like before any attack.
type injBaseline struct {
	orig      injResult
	stable    bool // two baseline fetches agree (a dynamic page disables differential tests)
	dbError   bool // the normal page already prints a DB error (so error-based proves nothing)
	marker    string
	reflected bool
	reflBody  string
	reflCT    string // content-type of the reflection response
}

func (in *injector) test(ctx context.Context, cand injCandidate) {
	base := in.send(ctx, cand, cand.orig())
	if !base.ok {
		return
	}
	second := in.send(ctx, cand, cand.orig())
	bl := injBaseline{
		orig:    base,
		stable:  second.ok && bodySimilarity(base.body, second.body) >= 0.98 && base.status == second.status,
		dbError: dbErrorKind(base.body) != "",
	}
	// Reflection probe with a neutral alphanumeric marker.
	bl.marker = "zq" + randAlnum(8) + "qz"
	refl := in.send(ctx, cand, bl.marker)
	if refl.ok {
		bl.reflected = strings.Contains(refl.body, bl.marker)
		bl.reflBody = refl.body
		bl.reflCT = refl.header.Get("Content-Type")
	}

	// Order: cheap, highest-signal checks first. Each returns true when it has
	// already confirmed its vulnerability class, so we don't keep hammering.
	if in.checkXSS(ctx, cand, bl) {
		return
	}
	if in.checkSQLi(ctx, cand, bl) {
		return
	}
	if in.checkNoSQLi(ctx, cand, bl) {
		return
	}
	in.checkLFI(ctx, cand, bl)
	in.checkRedirect(ctx, cand, bl)
	in.checkSSTI(ctx, cand, bl)
	in.checkCRLF(ctx, cand, bl)
	in.checkCmdInjection(ctx, cand, bl)
}

// report records a confirmed finding with evidence, once.
func (in *injector) report(cand injCandidate, kind, severity, title, desc, evidence string) {
	sig := kind + ":" + endpointSig(cand) + "#" + cand.test
	targetID := in.c.HostID(cand.host())
	in.mu.Lock()
	defer in.mu.Unlock()
	in.c.Finding(severity, sig, title, desc, targetID)
	in.c.Evidence(sig, evidence)
}

// endpointSig is a short stable id for an endpoint (host+path, method).
func endpointSig(cand injCandidate) string {
	u, err := url.Parse(cand.action)
	if err != nil {
		return cand.action
	}
	return strings.ToLower(cand.method) + " " + u.Host + u.Path
}

// ----------------------------------------------------------------- helpers

func randAlnum(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b)
}

// bodySimilarity is a Dice coefficient over whitespace tokens, in [0,1]. It is
// robust to small dynamic fragments (timestamps, CSRF tokens) while still
// dropping sharply when a page's structure changes (e.g. a result row vanishes).
func bodySimilarity(a, b string) float64 {
	ta, tb := tokenCount(a), tokenCount(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 1
	}
	inter := 0
	for tok, na := range ta {
		if nb, ok := tb[tok]; ok {
			inter += min(na, nb)
		}
	}
	total := 0
	for _, n := range ta {
		total += n
	}
	for _, n := range tb {
		total += n
	}
	if total == 0 {
		return 1
	}
	return 2 * float64(inter) / float64(total)
}

func tokenCount(s string) map[string]int {
	m := map[string]int{}
	for _, tok := range strings.Fields(s) {
		m[tok]++
	}
	return m
}
