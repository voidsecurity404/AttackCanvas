package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"attackcanvas/internal/insight"
	"attackcanvas/internal/kb"
)

func sample() []insight.Finding {
	path := []insight.Step{{Type: "domain", Label: "secret-corp.com"}, {Type: "subdomain", Label: "vpn.secret-corp.com"}, {Type: "url", Label: "https://vpn.secret-corp.com/.env"}}
	return []insight.Finding{
		{ID: "finding:env-exposed:https://vpn.secret-corp.com", Kind: "finding", Severity: "critical", Label: "Открыт .env vpn.secret-corp.com",
			Description: "https://vpn.secret-corp.com/.env", Evidence: "DB_PASSWORD=hunter2", URL: "https://vpn.secret-corp.com/.env", Note: "call Bob", Status: "new", Path: path, Guide: kb.Entry{CWE: "CWE-538"}},
		{ID: "cve:CVE-2021-44228", Kind: "cve", Severity: "critical", CVSS: 10, EPSS: .97, KEV: true, Status: "confirmed", Path: path[:1]},
		{ID: "finding:email-breach:bob@secret-corp.com", Kind: "finding", Severity: "medium", Status: "new", Path: path[:1]},
		{ID: "finding:spf-missing:secret-corp.com", Kind: "finding", Severity: "low", Status: "fp", Path: path[:1]},
	}
}

func TestBriefHidesTheTarget(t *testing.T) {
	b := NewBrief(sample())
	for _, leak := range []string{"secret-corp", "hunter2", "Bob", "bob", ".env ", "https:"} {
		if strings.Contains(b.Text, leak) {
			t.Errorf("brief leaks %q:\n%s", leak, b.Text)
		}
	}
	for _, want := range []string{"Open findings: 3. Already closed: 1.", "[critical] env-exposed on host-1", "CVE-2021-44228 on host-2, CVSS 10.0, EPSS 97%, in CISA KEV", "status confirmed"} {
		if !strings.Contains(b.Text, want) {
			t.Errorf("brief lacks %q:\n%s", want, b.Text)
		}
	}
	if got := b.reveal("Fix host-1, then host-2; host-12 is unknown"); got != "Fix vpn.secret-corp.com, then secret-corp.com; host-12 is unknown" {
		t.Errorf("reveal: %q", got)
	}
	if !NewBrief(nil).Empty() || b.Empty() {
		t.Error("Empty is wrong")
	}
	if b.Digest() == NewBrief(nil).Digest() {
		t.Error("digest does not depend on the text")
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []struct {
		s  Settings
		ok bool
	}{
		{Settings{}, false}, {Settings{Provider: Claude}, true}, {Settings{Provider: Local}, false},
		{Settings{Provider: Local, Model: "m"}, true},
		{Settings{Provider: Local, Model: "m", LocalURL: "http://192.168.1.5:11434"}, true},
		{Settings{Provider: Local, Model: "m", LocalURL: "http://localhost:1"}, true},
		{Settings{Provider: Local, Model: "m", LocalURL: "https://example.com"}, false},
		{Settings{Provider: Local, Model: "m", LocalURL: "http://8.8.8.8"}, false},
		{Settings{Provider: Local, Model: "m", LocalURL: "file:///etc"}, false},
	} {
		if _, err := c.s.Validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.s, err)
		}
	}
}

func claudeServer(t *testing.T, status int, reply string, seen *map[string]any, header *http.Header) Settings {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Errorf("path %s", r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		if seen != nil {
			_ = json.Unmarshal(b, seen)
			*header = r.Header.Clone()
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("x-should-retry", "false")
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return Settings{Provider: Claude, Key: "test-key", claudeURL: srv.URL}
}

func TestClaude(t *testing.T) {
	var body map[string]any
	var h http.Header
	s := claudeServer(t, 200, `{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-6","stop_reason":"end_turn",
		"content":[{"type":"thinking","thinking":"","signature":"x"},{"type":"text","text":"Fix host-1 first."}],"usage":{"input_tokens":1,"output_tokens":1}}`, &body, &h)
	got, err := Summarize(context.Background(), s, NewBrief(sample()), "en")
	if err != nil || got != "Fix vpn.secret-corp.com first." {
		t.Fatalf("got %q, %v", got, err)
	}
	if body["model"] != DefaultModel || body["fallbacks"] != "default" || h.Get("Authorization") != "Bearer test-key" || !strings.Contains(h.Get("anthropic-beta"), "server-side-fallback-2026-07-01") {
		t.Errorf("model %v fallbacks %v headers %v", body["model"], body["fallbacks"], h)
	}
	for _, k := range []string{"temperature", "top_p", "thinking"} {
		if _, ok := body[k]; ok {
			t.Errorf("%s must not be sent", k)
		}
	}
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), "secret-corp") || !strings.Contains(string(raw), "in English") {
		t.Errorf("request body: %s", raw)
	}
}

func TestClaudeFailures(t *testing.T) {
	msg := func(stop string) string {
		return `{"id":"m","type":"message","role":"assistant","model":"x","stop_reason":"` + stop + `","content":[{"type":"text","text":"half"}],"usage":{}}`
	}
	for _, c := range []struct {
		status      int
		reply, want string
	}{
		{200, msg("refusal"), "отказался"}, {200, msg("max_tokens"), "оборван"},
		{200, `{"type":"message","stop_reason":"end_turn","content":[]}`, "пустой"},
		{401, `{"type":"error","error":{"type":"authentication_error","message":"x"}}`, "ключ"},
		{429, `{"type":"error","error":{"type":"rate_limit_error","message":"x"}}`, "лимит"},
		{500, `{"type":"error","error":{"type":"api_error","message":"x"}}`, "HTTP 500"},
	} {
		_, err := Summarize(context.Background(), claudeServer(t, c.status, c.reply, nil, nil), NewBrief(sample()), "ru")
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "test-key") {
			t.Errorf("%d: %v, want %q", c.status, err, c.want)
		}
	}
}

func TestLocal(t *testing.T) {
	status, redirected := 200, false
	away := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer away.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model  string
			Stream *bool
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.URL.Path != "/api/chat" || req.Model != "tiny" || req.Stream == nil || *req.Stream {
			t.Errorf("request %s %+v", r.URL.Path, req)
		}
		if status == 307 {
			http.Redirect(w, r, away.URL, status)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, `{"message":{"role":"assistant","content":" host-2 ok "}}`)
	}))
	defer srv.Close()
	s := Settings{Provider: Local, Model: "tiny", LocalURL: srv.URL + "/"}
	if got, err := Summarize(context.Background(), s, NewBrief(sample()), "ru"); err != nil || got != "secret-corp.com ok" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, status = range []int{404, 307} {
		if _, err := Summarize(context.Background(), s, NewBrief(sample()), "ru"); err == nil {
			t.Errorf("HTTP %d must fail", status)
		}
	}
	if redirected {
		t.Error("the brief followed a redirect off the local address")
	}
}
