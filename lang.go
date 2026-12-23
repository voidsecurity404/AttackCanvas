package main

import (
	"errors"
	"net/http"
	"strings"

	"attackcanvas/internal/i18n"
)

// langHeader carries the interface language of the page making the request
// (EventSource cannot set headers, so ?lang= works too).
const langHeader = "X-AttackCanvas-Lang"

func requestLang(r *http.Request) string {
	if l := i18n.Normalize(r.URL.Query().Get("lang")); l != "" {
		return l
	}
	if l := i18n.Normalize(r.Header.Get(langHeader)); l != "" {
		return l
	}
	return i18n.RU
}

// SetLanguage stores the language of notifications, which are sent when no
// page is open to ask.
func (a *App) SetLanguage(tag string) error {
	l := i18n.Normalize(tag)
	if l == "" {
		return errors.New("неизвестный язык")
	}
	cfg := a.GetConfig()
	if cfg.Language == l {
		return nil
	}
	cfg.Language = l
	return a.SaveConfig(cfg)
}

// langWriter translates JSON answers and plain-text errors as they are written.
type langWriter struct {
	http.ResponseWriter
	lang string
	skip []string
}

func (w langWriter) Write(b []byte) (int, error) {
	out := b
	switch ct := w.Header().Get("Content-Type"); {
	case strings.HasPrefix(ct, "application/json"):
		out = i18n.JSON(w.lang, b, w.skip...)
	case strings.HasPrefix(ct, "text/plain"):
		s := string(b)
		body := strings.TrimRight(s, "\n")
		out = []byte(i18n.Text(w.lang, body) + s[len(body):])
	}
	if _, err := w.ResponseWriter.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (w langWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// withLang translates answers for clients that ask for English. Left alone:
// the event stream and exports (they translate themselves), settings (they are
// sent back by the page and must round-trip), and the source of a scanned page.
func withLang(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lang, p := requestLang(r), r.URL.Path
		if lang == i18n.RU || p == "/api/events" || p == "/api/config" || p == "/api/page" || strings.HasPrefix(p, "/api/export/") {
			next.ServeHTTP(w, r)
			return
		}
		lw := langWriter{ResponseWriter: w, lang: lang}
		if strings.HasPrefix(p, "/api/projects") {
			lw.skip = []string{"name", "targets", "scope"} // typed by the user
		}
		next.ServeHTTP(lw, r)
	})
}
