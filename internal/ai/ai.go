// Package ai writes an optional plain-language summary of a scan with a
// language model: Claude, or a model served locally by Ollama.
//
// Nothing here runs by itself. The caller shows the user Brief.Text — exactly
// what will be sent — and calls Summarize only after they agree. The brief
// holds finding kinds, severities and CVE ids; hosts are replaced by aliases
// (host-1), and evidence, URLs, e-mails and notes are never included. The
// aliases are resolved again in the answer, on this machine.
package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"attackcanvas/internal/insight"
	"attackcanvas/internal/kb"
)

const (
	Claude = "claude"
	Local  = "local"

	DefaultModel    = "claude-opus-5-6"
	DefaultLocalURL = "http://127.0.0.1:11434"

	claudeURL   = "https://api.anthropic.com"
	maxFindings = 60
	timeout     = 4 * time.Minute
)

// Settings choose the model. An empty Provider means the feature is off.
type Settings struct {
	Provider string
	Key      string // Claude; empty = ANTHROPIC_API_KEY or an `ant auth login` profile
	Model    string
	LocalURL string

	claudeURL string // tests only
}

// Validate reports why the settings cannot be used, and fills in defaults.
func (s Settings) Validate() (Settings, error) {
	switch s.Provider {
	case Claude:
		if s.Model == "" {
			s.Model = DefaultModel
		}
	case Local:
		if s.LocalURL == "" {
			s.LocalURL = DefaultLocalURL
		}
		if s.Model == "" {
			return s, errors.New("укажите имя локальной модели в настройках")
		}
		if !isLocal(s.LocalURL) {
			return s, errors.New("адрес локальной модели должен быть в вашей сети (например, http://127.0.0.1:11434)")
		}
	default:
		return s, errors.New("ИИ-резюме выключено — выберите модель в настройках")
	}
	return s, nil
}

// Destination is where the brief goes, for the consent dialog.
func (s Settings) Destination() string {
	if s.Provider == Local {
		return s.LocalURL
	}
	return claudeURL
}

// isLocal keeps the promise of the word "local": this machine or a private
// network address, never a public name.
func isLocal(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Hostname() == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && (ip.IsLoopback() || ip.IsPrivate())
}

// Brief is what the model gets to see.
type Brief struct {
	Text    string
	aliases []string // aliases[i] is the real name of host-(i+1)
}

// Digest identifies the text, so that what is sent is what was shown.
func (b Brief) Digest() string {
	h := sha256.Sum256([]byte(b.Text))
	return hex.EncodeToString(h[:8])
}

// NewBrief describes the open findings without naming the target.
func NewBrief(findings []insight.Finding) Brief {
	var b Brief
	alias := map[string]string{}
	host := func(path []insight.Step) string {
		for i := len(path) - 1; i >= 0; i-- {
			switch path[i].Type {
			case "domain", "subdomain", "ip":
				name := path[i].Label
				if alias[name] == "" {
					b.aliases = append(b.aliases, name)
					alias[name] = fmt.Sprintf("host-%d", len(b.aliases))
				}
				return alias[name]
			}
		}
		return "unknown host"
	}
	var out strings.Builder
	total, closed := 0, 0
	for _, f := range findings {
		if !f.Open() {
			closed++
			continue
		}
		if total++; total > maxFindings {
			continue
		}
		what := kb.Kind(f.ID)
		if f.Kind == "cve" {
			what = strings.TrimPrefix(f.ID, "cve:")
		}
		fmt.Fprintf(&out, "- [%s] %s on %s", f.Severity, what, host(f.Path))
		if f.CVSS > 0 {
			fmt.Fprintf(&out, ", CVSS %.1f", f.CVSS)
		}
		if f.EPSS > 0 {
			fmt.Fprintf(&out, ", EPSS %.0f%%", f.EPSS*100)
		}
		if f.KEV {
			out.WriteString(", in CISA KEV")
		}
		if f.Guide.CWE != "" {
			out.WriteString(", " + f.Guide.CWE)
		}
		if f.Status != "new" {
			out.WriteString(", status " + f.Status)
		}
		out.WriteString("\n")
	}
	head := fmt.Sprintf("Open findings: %d. Already closed: %d.\n", total, closed)
	if total > maxFindings {
		head += fmt.Sprintf("Only the %d most severe are listed.\n", maxFindings)
	}
	b.Text = head + out.String()
	return b
}

// Empty reports that there is nothing to summarize.
func (b Brief) Empty() bool { return len(b.aliases) == 0 && !strings.Contains(b.Text, "\n- ") }

var aliasRe = regexp.MustCompile(`\bhost-(\d+)\b`)

// reveal puts the real host names back into the answer.
func (b Brief) reveal(s string) string {
	return aliasRe.ReplaceAllStringFunc(s, func(m string) string {
		var n int
		fmt.Sscanf(m, "host-%d", &n)
		if n < 1 || n > len(b.aliases) {
			return m
		}
		return b.aliases[n-1]
	})
}

const system = `You write the summary at the top of an authorised external attack-surface assessment. The reader owns the systems and decides what to fix this week; they are not a security specialist.

You get a list of findings from an automated scanner. Hosts are aliases such as host-1: use them exactly as written. The list is all you know: do not invent findings, versions, hosts or impact, and say so when something needs a manual check. An open finding is a scanner result, not a proven breach.

Write three short parts: the overall state in two or three sentences; what to fix first and why, at most five items, most urgent first, grouping findings with one cause; what can wait. Give the fix, not attack steps. Plain text, no Markdown headings or tables, under 250 words.`

// Summarize sends the brief and returns the answer. lang is "ru" or "en".
func Summarize(ctx context.Context, s Settings, b Brief, lang string) (string, error) {
	s, err := s.Validate()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	language := "Russian"
	if lang == "en" {
		language = "English"
	}
	prompt := b.Text + "\nWrite the summary in " + language + "."
	var text string
	if s.Provider == Local {
		text, err = askLocal(ctx, s, prompt)
	} else {
		text, err = askClaude(ctx, s, prompt)
	}
	if err != nil {
		return "", err
	}
	if text = strings.TrimSpace(text); text == "" {
		return "", errors.New("модель вернула пустой ответ")
	}
	return b.reveal(text), nil
}

func askClaude(ctx context.Context, s Settings, prompt string) (string, error) {
	base := claudeURL
	if s.claudeURL != "" {
		base = s.claudeURL
	}
	opts := []option.RequestOption{option.WithBaseURL(base)}
	if s.Key != "" {
		opts = append(opts, option.WithAPIKey(s.Key))
	}
	client := anthropic.NewClient(opts...)
	// Security findings can trip a safety classifier: "default" lets the API
	// hand such a request to another model inside the same call.
	msg, err := client.Beta.Messages.New(ctx, anthropic.BetaMessageNewParams{
		Model:        s.Model,
		MaxTokens:    16000,
		System:       []anthropic.BetaTextBlockParam{{Text: system}},
		Messages:     []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(prompt))},
		OutputConfig: anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffortMedium},
		Fallbacks:    anthropic.BetaFallbacksParamOfDefault(),
		Betas:        []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
	})
	if err != nil {
		var api *anthropic.Error
		if !errors.As(err, &api) {
			return "", fmt.Errorf("Claude не ответил: %w", err)
		}
		switch api.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return "", errors.New("Claude отклонил ключ API — проверьте его в настройках")
		case http.StatusTooManyRequests:
			return "", errors.New("Claude: превышен лимит запросов — попробуйте позже")
		}
		return "", fmt.Errorf("Claude вернул ошибку HTTP %d", api.StatusCode)
	}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return "", errors.New("Claude отказался отвечать на этот запрос")
	case anthropic.BetaStopReasonMaxTokens:
		return "", errors.New("ответ модели оборван по длине — попробуйте ещё раз")
	}
	var out strings.Builder
	for _, block := range msg.Content {
		if t, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			out.WriteString(t.Text)
		}
	}
	return out.String(), nil
}

// askLocal talks to Ollama's own chat endpoint.
func askLocal(ctx context.Context, s Settings, prompt string) (string, error) {
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	body, _ := json.Marshal(map[string]any{
		"model": s.Model, "stream": false,
		"messages": []message{{"system", system}, {"user", prompt}},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.LocalURL, "/")+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	// No proxy and no redirects: the brief must not leave the local address.
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("локальная модель не ответила (запущен ли Ollama?): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("локальная модель вернула ошибку HTTP %d (установлена ли модель %s?)", resp.StatusCode, s.Model)
	}
	var out struct {
		Message message `json:"message"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return "", fmt.Errorf("неверный ответ локальной модели: %w", err)
	}
	return out.Message.Content, nil
}
