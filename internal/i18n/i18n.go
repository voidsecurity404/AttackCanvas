// Package i18n turns the program's Russian messages into English.
//
// Russian is the source language: scans, logs and errors are produced and
// stored in it, and translated only on their way out (API, exports, terminal).
// That way a stored scan can be read in either language, and comparing two
// scans never reports a difference that is only a change of language.
//
// Messages are matched as templates: "найдено поддоменов: 12" matches the
// catalog entry "найдено поддоменов: %d". Values inside a message are
// translated too when they are messages themselves. Text that matches nothing
// — a page title, a user's note — is returned unchanged.
package i18n

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"attackcanvas/internal/appdir"
	"attackcanvas/internal/graph"
)

const (
	RU = "ru"
	EN = "en"
)

// Normalize maps any language tag to a supported one; "" when unknown.
func Normalize(tag string) string {
	switch tag = strings.ToLower(strings.TrimSpace(tag)); {
	case strings.HasPrefix(tag, "ru"):
		return RU
	case strings.HasPrefix(tag, "en"):
		return EN
	}
	return ""
}

// FromEnv picks the language of terminal output: ATTACKCANVAS_LANG, else the
// system locale (Russian only for a Russian one, like the web interface).
func FromEnv() string {
	if l := Normalize(appdir.Env("LANG")); l != "" {
		return l
	}
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" {
			if Normalize(v) == RU {
				return RU
			}
			return EN
		}
	}
	return EN
}

// placeholder: a fmt verb, or {} where the source builds the text with "+".
var placeholder = regexp.MustCompile(`%%|%[-+#0 ]*\d*(?:\.\d+)?[a-zA-Z]|\{\}`)

type rule struct {
	re     *regexp.Regexp
	head   string   // literal text before the first placeholder
	en     []string // English literals around the placeholders
	weight int      // amount of literal text: specific rules win
}

var (
	exact = map[string]string{}
	rules []rule

	memoMu sync.RWMutex
	memo   = map[string]string{}
)

const maxMemo = 20000

func init() {
	for _, p := range catalog {
		exact[p[0]] = p[1]
		if r, ok := compile(p[0], p[1]); ok {
			rules = append(rules, r)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].weight > rules[j].weight })
}

func literals(s string) []string {
	var out []string
	at := 0
	for _, m := range placeholder.FindAllStringIndex(s, -1) {
		if s[m[0]:m[1]] == "%%" {
			continue
		}
		out = append(out, strings.ReplaceAll(s[at:m[0]], "%%", "%"))
		at = m[1]
	}
	return append(out, strings.ReplaceAll(s[at:], "%%", "%"))
}

func compile(ru, en string) (rule, bool) {
	src, dst := literals(ru), literals(en)
	if len(src) < 2 {
		return rule{}, false // no placeholders: an exact lookup is enough
	}
	var re strings.Builder
	re.WriteString(`(?s)^`)
	w := 0
	for i, l := range src {
		if i > 0 {
			re.WriteString(`(.*?)`)
		}
		re.WriteString(regexp.QuoteMeta(l))
		w += len(l)
	}
	re.WriteString(`$`)
	return rule{regexp.MustCompile(re.String()), src[0], dst, w}, true
}

func hasCyrillic(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0xD0 || s[i] == 0xD1 {
			return true
		}
	}
	return false
}

// Text translates one finished message.
func Text(lang, s string) string {
	if lang != EN || !hasCyrillic(s) {
		return s
	}
	return text(s, 0)
}

func text(s string, depth int) string {
	if en, ok := exact[s]; ok {
		return en
	}
	if depth > 4 || !hasCyrillic(s) {
		return s
	}
	memoMu.RLock()
	en, ok := memo[s]
	memoMu.RUnlock()
	if ok {
		return en
	}
	out := s
	for _, r := range rules {
		if !strings.HasPrefix(s, r.head) {
			continue
		}
		m := r.re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		var b strings.Builder
		b.WriteString(r.en[0])
		for i, v := range m[1:] {
			b.WriteString(text(v, depth+1))
			b.WriteString(r.en[i+1])
		}
		out = b.String()
		break
	}
	memoMu.Lock()
	if len(memo) >= maxMemo {
		clear(memo)
	}
	memo[s] = out
	memoMu.Unlock()
	return out
}

// For returns the translator of source strings, format strings included: the
// English format takes the same arguments in the same order.
func For(lang string) func(string) string {
	return func(s string) string {
		if lang == EN {
			if en, ok := exact[s]; ok {
				return en
			}
		}
		return s
	}
}

// Error translates an error message.
func Error(lang string, err error) string { return Text(lang, err.Error()) }

func tagList(s string) string {
	parts := strings.Split(s, ", ")
	for i := range parts {
		parts[i] = text(parts[i], 0)
	}
	return strings.Join(parts, ", ")
}

// prop translates one node property. What the user wrote is never touched.
func prop(key string, v any) any {
	s, ok := v.(string)
	if !ok || key == "pentester_note" || !hasCyrillic(s) {
		return v
	}
	if key == "pentester_tags" {
		return tagList(s)
	}
	return text(s, 0)
}

// Delta returns d with every message translated; d itself is not modified.
func Delta(lang string, d graph.Delta) graph.Delta {
	if lang != EN {
		return d
	}
	nodes := make([]*graph.Node, len(d.Nodes))
	for i, n := range d.Nodes {
		nodes[i] = n
		if n == nil {
			continue
		}
		cp := *n
		cp.Label = text(n.Label, 0)
		if n.Props != nil {
			cp.Props = make(map[string]any, len(n.Props))
			for k, v := range n.Props {
				cp.Props[k] = prop(k, v)
			}
		}
		nodes[i] = &cp
	}
	d.Nodes = nodes
	return d
}

// userKeys hold what the user typed; ids must stay what the server knows.
var userKeys = map[string]bool{"text": true, "note": true, "notes": true, "pentester_note": true, "id": true, "source": true, "target": true}

// JSON translates every message inside an encoded JSON document. skip lists
// further keys to leave alone.
func JSON(lang string, doc []byte, skip ...string) []byte {
	if lang != EN || !hasCyrillic(string(doc)) {
		return doc
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber() // large numbers must survive the round trip
	var v any
	if dec.Decode(&v) != nil {
		return doc
	}
	skipped := map[string]bool{}
	for _, k := range skip {
		skipped[k] = true
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string:
			return text(x, 0)
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
		case map[string]any:
			for k, e := range x {
				// "source" is a plain word in a log line, but an id in an edge.
				if userKeys[k] || skipped[k] {
					continue
				}
				if s, ok := e.(string); ok && k == "pentester_tags" {
					x[k] = tagList(s)
					continue
				}
				x[k] = walk(e)
			}
		}
		return v
	}
	v = walk(v)
	out, err := json.Marshal(v)
	if err != nil {
		return doc
	}
	return append(out, '\n')
}
