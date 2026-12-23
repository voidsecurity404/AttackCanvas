package scan

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// WebChecksSource runs targeted, low-false-positive web security checks against
// each live host: CORS misconfiguration, exposed .git/.env, directory listing,
// and dangerous HTTP methods. Each check verifies response content before
// reporting, so findings are high-confidence.
type WebChecksSource struct{ Cfg config.Config }

func (WebChecksSource) Name() string                { return "webchecks" }
func (WebChecksSource) Stage() core.Stage           { return core.StageEnrich }
func (WebChecksSource) Applicable(core.Target) bool { return true }

func (s WebChecksSource) Run(ctx context.Context, c *core.Collector) error {
	ctx = withScope(ctx, c) // redirects never leave the scope
	for _, base := range s.liveBases(c) {
		if ctx.Err() != nil {
			return nil
		}
		if !inScopeURL(c, base) {
			continue
		}
		baseID := graph.NodeID(graph.NodeURL, base)
		s.checkCORS(ctx, c, base, baseID)
		s.checkGit(ctx, c, base, baseID)
		s.checkEnv(ctx, c, base, baseID)
		s.checkDirListing(ctx, c, base, baseID)
		s.checkMethods(ctx, c, base, baseID)
		c.Flush()
	}
	return nil
}

func (s WebChecksSource) liveBases(c *core.Collector) []string { return liveBaseURLs(c) }

func (s WebChecksSource) do(ctx context.Context, method, url string, headers map[string]string) (*http.Response, []byte) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, method, url, nil)
	if err != nil {
		return nil, nil
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return nil, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	resp.Body.Close()
	return resp, body
}

// checkCORS reflects a foreign Origin and inspects the ACAO/ACAC response.
func (s WebChecksSource) checkCORS(ctx context.Context, c *core.Collector, base, baseID string) {
	evil := "https://attackcanvas-test.example"
	resp, _ := s.do(ctx, http.MethodGet, base, map[string]string{"Origin": evil})
	if resp == nil {
		return
	}
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
	if acao == evil && acac {
		c.Finding("high", "cors:"+base, "CORS настроен неверно (Origin отражается + credentials)",
			"Сервер отражает любой Origin и разрешает credentials — возможна кража данных через другой сайт.", baseID)
		c.Evidence("cors:"+base, httpEvidence("GET", base, "Origin: "+evil, resp, ""))
	} else if acao == evil || acao == "*" && acac {
		c.Finding("medium", "cors:"+base, "Слабая политика CORS",
			"Access-Control-Allow-Origin разрешает доступ любому источнику.", baseID)
		c.Evidence("cors:"+base, httpEvidence("GET", base, "Origin: "+evil, resp, ""))
	}
}

// detachedHeadRe is a HEAD that names a commit instead of a branch.
var detachedHeadRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// checkGit verifies an exposed .git repository by content, not just status.
func (s WebChecksSource) checkGit(ctx context.Context, c *core.Collector, base, baseID string) {
	resp, body := s.do(ctx, http.MethodGet, base+"/.git/HEAD", nil)
	if resp == nil || resp.StatusCode != 200 {
		return
	}
	if head := strings.TrimSpace(string(body)); strings.HasPrefix(head, "ref:") || detachedHeadRe.MatchString(head) {
		c.Finding("high", "git-exposed:"+base, "Открыт репозиторий .git",
			base+"/.git/ открыт — можно скачать исходный код и историю (git-dumper).", baseID)
		c.Evidence("git-exposed:"+base, httpEvidence("GET", base+"/.git/HEAD", "", resp, firstLine(string(body))))
	}
}

// checkEnv verifies an exposed .env file by content.
func (s WebChecksSource) checkEnv(ctx context.Context, c *core.Collector, base, baseID string) {
	resp, body := s.do(ctx, http.MethodGet, base+"/.env", nil)
	if resp == nil || resp.StatusCode != 200 {
		return
	}
	if b := envFile(string(body)); b != "" {
		c.Finding("critical", "env-exposed:"+base, "Открыт файл .env",
			base+"/.env открыт — могут быть раскрыты секретные ключи и пароли.", baseID)
		c.Evidence("env-exposed:"+base, httpEvidence("GET", base+"/.env", "", resp, envKeys(b)))
	}
}

// checkDirListing detects an Apache/nginx autoindex page.
func (s WebChecksSource) checkDirListing(ctx context.Context, c *core.Collector, base, baseID string) {
	resp, body := s.do(ctx, http.MethodGet, base+"/", nil)
	if resp == nil || resp.StatusCode != 200 {
		return
	}
	b := string(body)
	proof := ""
	for _, s := range []string{"<title>Index of /", "Directory listing for"} {
		if strings.Contains(b, s) {
			proof = s
		}
	}
	if proof != "" {
		c.Finding("low", "dirlisting:"+base, "Открыт листинг каталога (directory listing)",
			base+" показывает список файлов — autoindex нужно отключить.", baseID)
		c.Evidence("dirlisting:"+base, httpEvidence("GET", base+"/", "", resp, proof))
	}
}

// checkMethods flags dangerous enabled HTTP methods via OPTIONS.
func (s WebChecksSource) checkMethods(ctx context.Context, c *core.Collector, base, baseID string) {
	resp, _ := s.do(ctx, http.MethodOptions, base, nil)
	if resp == nil {
		return
	}
	allow := map[string]bool{} // whole names: PROPPATCH is not PATCH
	for _, m := range strings.Split(strings.Join(resp.Header.Values("Allow"), ","), ",") {
		allow[strings.ToUpper(strings.TrimSpace(m))] = true
	}
	var risky []string
	for _, m := range []string{"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"} {
		if allow[m] {
			risky = append(risky, m)
		}
	}
	if len(risky) > 0 {
		c.Finding("low", "http-methods:"+base, "Включены опасные HTTP-методы",
			base+" разрешает методы: "+strings.Join(risky, ", "), baseID)
		c.Evidence("http-methods:"+base, httpEvidence("OPTIONS", base, "", resp, ""))
	}
}
