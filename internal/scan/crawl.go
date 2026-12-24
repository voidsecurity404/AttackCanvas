package scan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"

	htmlpkg "golang.org/x/net/html"
)

const (
	crawlBodyLimit    = 1 << 20 // at most 1 MiB of HTML is parsed per page
	crawlDefaultDepth = 2
	crawlDefaultMax   = 200
)

// CrawlSource walks the links and form targets of every live web root, in scope
// and bounded by depth and a page budget, so that reachable pages and their
// query parameters land in the graph for the fuzzer and the injection scanner
// to work on. It reuses the shared, throttled probe client, so a crawl is just
// as polite as the rest of the scan and never floods a host.
type CrawlSource struct {
	Cfg config.Config
}

func (CrawlSource) Name() string                  { return "crawl" }
func (CrawlSource) Stage() core.Stage             { return core.StageEnrich }
func (s CrawlSource) Applicable(core.Target) bool { return s.Cfg.Crawl }

func (s CrawlSource) Run(ctx context.Context, c *core.Collector) error {
	roots := liveBaseURLs(c)
	if len(roots) == 0 {
		return nil
	}
	depth := s.Cfg.CrawlDepth
	if depth <= 0 {
		depth = crawlDefaultDepth
	}
	budget := s.Cfg.CrawlMaxURLs
	if budget <= 0 {
		budget = crawlDefaultMax
	}
	nodeCap := budget * 4 // bound how much the crawl can grow the graph
	hdrs := withAuthCookie(parseHeaders(s.Cfg.RequestHeaders), c.AuthCookie())
	ctx = withScope(ctx, c)

	type item struct {
		url    string
		depth  int
		parent string // graph id of the page this URL was linked from
	}
	queued := map[string]bool{}   // every URL ever put on the queue (fetch dedupe)
	recorded := map[string]bool{} // every URL already added as a node (node dedupe)
	var queue []item
	enqueue := func(u string, d int, parent string) {
		if !queued[u] {
			queued[u] = true
			queue = append(queue, item{u, d, parent})
		}
	}
	for _, r := range roots {
		enqueue(r, 0, "")
	}

	// record adds a discovered URL as a node once, with an edge from its parent
	// page, and reports whether the node budget still has room.
	record := func(u, parent string, props map[string]any) string {
		id := graph.NodeID(graph.NodeURL, u)
		if recorded[u] {
			if parent != "" {
				c.Edge(parent, id, "link")
			}
			return id
		}
		if len(recorded) >= nodeCap {
			return ""
		}
		recorded[u] = true
		id = c.Node(graph.NodeURL, u, crawlLabel(u), props)
		if parent != "" {
			c.Edge(parent, id, "link")
		}
		return id
	}

	fetched := 0
	truncated := false
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		cur := queue[0]
		queue = queue[1:]
		if fetched >= budget {
			truncated = true
			break
		}

		links, title, status, base, ok := s.fetch(ctx, cur.url, hdrs)
		fetched++

		// The page itself becomes (or updates) a node. Roots already exist from
		// the HTTP probe, so they keep their own node; we only reuse their id.
		var pageID string
		if cur.depth == 0 {
			pageID = graph.NodeID(graph.NodeURL, cur.url)
			if cur.parent != "" {
				c.Edge(cur.parent, pageID, "link")
			}
		} else {
			// Always upsert the visited page with its status (c.Node merges), so
			// a node first seen as a bare link now gains the status the injector
			// needs to mine it for forms.
			props := map[string]any{"source": "crawl"}
			if ok {
				props["status"] = status
				if title != "" {
					props["title"] = title
				}
			}
			pageID = c.Node(graph.NodeURL, cur.url, crawlLabel(cur.url), props)
			recorded[cur.url] = true
			if cur.parent != "" {
				c.Edge(cur.parent, pageID, "link")
			}
		}

		if !ok || cur.depth >= depth || base == nil {
			continue
		}

		for _, href := range links {
			nu := crawlNormalize(c, base, href)
			if nu == "" || nu == cur.url {
				continue
			}
			pu, err := url.Parse(nu)
			if err != nil {
				continue
			}
			pageLike := looksLikePage(pu.Path)
			// Record links that carry parameters or look like pages; skip plain
			// assets (images, stylesheets, scripts) to keep the graph focused.
			if pu.RawQuery != "" || pageLike {
				if record(nu, pageID, map[string]any{"source": "crawl"}) == "" {
					truncated = true
					break
				}
			}
			// Only descend into page-like URLs, and only within the budget.
			if pageLike && !queued[nu] && fetched+len(queue) < budget {
				enqueue(nu, cur.depth+1, pageID)
			}
		}
	}

	if truncated {
		c.Log(core.LogWarn, fmt.Sprintf("обход: достигнут предел (%d страниц), глубже не идём", budget))
	}
	c.Log(core.LogInfo, fmt.Sprintf("обход: пройдено страниц: %d", fetched))
	return nil
}

// fetch GETs a page and returns the hrefs it links to (anchors and form
// targets), its title, the HTTP status, and the final URL after redirects to
// resolve relative links against. ok is false when the page could not be read
// or was not HTML.
func (s CrawlSource) fetch(ctx context.Context, rawurl string, hdrs map[string]string) (links []string, title string, status int, base *url.URL, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return nil, "", 0, nil, false
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	for name, value := range hdrs {
		req.Header.Set(name, value)
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return nil, "", 0, nil, false
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	base = resp.Request.URL // the final URL, after any in-scope redirects
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct != "" && !strings.Contains(ct, "html") {
		return nil, "", status, base, false
	}
	doc, err := htmlpkg.Parse(io.LimitReader(resp.Body, crawlBodyLimit))
	if err != nil {
		return nil, "", status, base, false
	}
	var walk func(*htmlpkg.Node)
	walk = func(n *htmlpkg.Node) {
		if n.Type == htmlpkg.ElementNode {
			switch n.Data {
			case "a", "area":
				if href := attr(n, "href"); href != "" {
					links = append(links, href)
				}
			case "form":
				if action := attr(n, "action"); action != "" {
					links = append(links, action)
				}
			case "title":
				if title == "" && n.FirstChild != nil && n.FirstChild.Type == htmlpkg.TextNode {
					title = strings.TrimSpace(n.FirstChild.Data)
				}
			}
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			walk(ch)
		}
	}
	walk(doc)
	return links, title, status, base, true
}

// crawlLabel is the short label shown on a URL node: its path and query.
func crawlLabel(u string) string {
	pu, err := url.Parse(u)
	if err != nil {
		return u
	}
	label := pu.Path
	if label == "" {
		label = u
	}
	if pu.RawQuery != "" {
		label += "?" + pu.RawQuery
	}
	return label
}

// attr returns the value of the named attribute, or "".
func attr(n *htmlpkg.Node, name string) string {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

// crawlNormalize resolves href against the page URL and returns an absolute,
// in-scope http(s) URL with its fragment stripped, or "" if it should be
// skipped (another scheme, out of scope, or a non-navigational link).
func crawlNormalize(c *core.Collector, base *url.URL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" {
		return ""
	}
	low := strings.ToLower(href)
	for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "#"} {
		if strings.HasPrefix(low, p) {
			return ""
		}
	}
	ref, err := url.Parse(href)
	if err != nil {
		return ""
	}
	u := base.ResolveReference(ref)
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	u.Fragment = ""
	if !c.InScope(u.Hostname()) {
		return ""
	}
	if isLogoutURL(u) {
		return "" // never follow a link that would end our own session
	}
	return u.String()
}

// isLogoutURL reports whether a URL would log the scanner out or otherwise end
// its session. When scanning an authenticated area, following such a link
// destroys the session cookie and blinds the rest of the scan, so the crawler
// skips these the way a careful human tester would.
func isLogoutURL(u *url.URL) bool {
	s := strings.ToLower(u.Path + "?" + u.RawQuery)
	for _, kw := range []string{"logout", "log-out", "logoff", "signout", "sign-out", "/exit"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}
