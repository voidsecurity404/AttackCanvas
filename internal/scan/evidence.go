package scan

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// evidenceHeaders are the response headers worth showing as proof. A fixed
// list, so Set-Cookie and similar never leak into a stored report.
var evidenceHeaders = []string{
	"Server", "Content-Type", "Location", "Allow",
	"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Allow-Methods",
}

const maxEvidence = 600

// httpEvidence renders a request/response pair as short plain text. reqHeader
// is one extra request header that mattered; body is an already masked excerpt.
func httpEvidence(method, u, reqHeader string, resp *http.Response, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", method, u)
	if reqHeader != "" {
		b.WriteString(reqHeader + "\n")
	}
	if resp != nil {
		fmt.Fprintf(&b, "\nHTTP %d\n", resp.StatusCode)
		for _, h := range evidenceHeaders {
			if v := resp.Header.Get(h); v != "" {
				fmt.Fprintf(&b, "%s: %s\n", h, clip(v, 200))
			}
		}
	}
	if body = strings.TrimSpace(body); body != "" {
		b.WriteString("\n" + clip(body, maxEvidence))
	}
	return strings.TrimSpace(b.String())
}

// clip shortens s to max runes (never splitting a character).
func clip(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return clip(strings.TrimSpace(line), 120)
}

var envKeyRe = regexp.MustCompile(`(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)

// envFile returns the body of a real .env file without its BOM, or "". Every
// line must be an assignment, a comment or empty: a web page or a script that
// merely contains "API_KEY" and "=" is not one.
func envFile(body string) string {
	body = strings.TrimPrefix(body, "\ufeff")
	keys := 0
	secret := false
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		m := envKeyRe.FindStringSubmatch(line)
		if m == nil {
			// The rest of a quoted multi-line value (a private key) is fine,
			// but only after a first assignment.
			if keys == 0 || strings.HasPrefix(line, "<") {
				return ""
			}
			continue
		}
		keys++
		for _, w := range []string{"APP_", "DB_", "SECRET", "API_KEY", "PASSWORD", "TOKEN"} {
			secret = secret || strings.Contains(strings.ToUpper(m[1]), w)
		}
	}
	if !secret {
		return ""
	}
	return body
}

// envKeys lists the variable NAMES of a .env file; every value is masked.
func envKeys(body string) string {
	var out []string
	for _, m := range envKeyRe.FindAllStringSubmatch(body, 20) {
		out = append(out, m[1]+"=***")
	}
	return strings.Join(out, "\n")
}

var sourceMapRe = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=(\S+)\s*$`)

// sourceMapURL returns the absolute URL of the source map a script refers to,
// or "" (no reference, or the map is embedded in the script itself).
func sourceMapURL(jsURL, js string) string {
	all := sourceMapRe.FindAllStringSubmatch(js, -1)
	if len(all) == 0 {
		return ""
	}
	ref := all[len(all)-1][1] // the last one wins, as in browsers
	if strings.HasPrefix(strings.ToLower(ref), "data:") {
		return ""
	}
	if _, err := url.Parse(ref); err != nil {
		return ""
	}
	return absURL(jsURL, ref)
}

// parseSourceMap verifies that b really is a source map (a catch-all page
// answers 200 to everything) and tells how many source files it names and
// whether it carries their code.
func parseSourceMap(b []byte) (files int, code, ok bool) {
	var m struct {
		Version        int       `json:"version"`
		Sources        []string  `json:"sources"`
		SourcesContent []*string `json:"sourcesContent"`
		Mappings       *string   `json:"mappings"`
	}
	s := strings.TrimPrefix(strings.TrimSpace(string(b)), ")]}'") // optional XSSI prefix
	if json.Unmarshal([]byte(s), &m) != nil || m.Version == 0 || m.Mappings == nil || len(m.Sources) == 0 {
		return 0, false, false
	}
	for _, c := range m.SourcesContent {
		if c != nil && *c != "" {
			code = true
			break
		}
	}
	sort.Strings(m.Sources)
	return len(m.Sources), code, true
}
