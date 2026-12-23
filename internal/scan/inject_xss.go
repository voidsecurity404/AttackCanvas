package scan

import (
	"context"
	"strings"
)

// xssContext is where a reflected value lands in the HTML.
type xssContext int

const (
	ctxNone         xssContext = iota
	ctxText                    // between tags: <p>HERE</p>
	ctxDquoteAttr              // <a href="HERE">
	ctxSquoteAttr              // <a href='HERE'>
	ctxUnquotedAttr            // <a href=HERE>
	ctxScript                  // <script> ... HERE ... </script>
	ctxComment                 // <!-- HERE -->
)

// checkXSS confirms reflected cross-site scripting. It reflects a neutral
// marker, works out the HTML context it lands in, then sends ONE context-aware
// payload whose break-out sequence can only appear in the response unencoded if
// a real payload would execute. A bare reflection, or a reflection that the
// server HTML-encodes, is never reported. Returns true when confirmed.
func (in *injector) checkXSS(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if !bl.reflected {
		return false
	}
	// Only HTML responses can execute script. A JSON/text API that echoes the
	// value is not an XSS sink.
	if ct := strings.ToLower(bl.reflCT); ct != "" && !strings.Contains(ct, "html") {
		return false
	}

	tried := map[xssContext]bool{}
	for _, idx := range allIndexes(bl.reflBody, bl.marker) {
		c := htmlContextAt(bl.reflBody, idx)
		if c == ctxNone || tried[c] {
			continue
		}
		tried[c] = true
		if ctx.Err() != nil {
			return false
		}
		mark := "xz" + randAlnum(8) + "zx"
		payload, proof := xssPayload(c, mark)
		if payload == "" {
			continue
		}
		res := in.send(ctx, cand, payload)
		if !res.ok {
			continue
		}
		if strings.Contains(res.body, proof) {
			in.report(cand, "xss", "high",
				"Отражённый XSS ("+xssContextName(c)+")",
				"Параметр «"+cand.test+"» подставляется в HTML без экранирования — внедрённый скрипт выполнится в браузере жертвы. Подтверждено: служебные символы вернулись в ответе без кодирования.",
				xssEvidence(cand, payload, res, proof))
			return true
		}
	}
	return false
}

// xssPayload returns a payload for the context and the exact substring that
// must appear unencoded in the response to prove execution is possible. The
// random mark makes the proof unique, so a coincidental match is impossible.
func xssPayload(c xssContext, mark string) (payload, proof string) {
	tag := "<svg onload=alert(" + mark + ")>"
	switch c {
	case ctxText:
		return tag, tag
	case ctxDquoteAttr:
		return `">` + tag, `">` + tag
	case ctxSquoteAttr:
		return `'>` + tag, `'>` + tag
	case ctxUnquotedAttr:
		// A space ends the unquoted value; we add our own event-handler attribute.
		return "x onmouseover=alert(" + mark + ") ", " onmouseover=alert(" + mark + ")"
	case ctxScript:
		// Close the <script> element entirely: works whether or not we sit
		// inside a JS string, and does not depend on the quoting style.
		return "</script>" + tag, "</script>" + tag
	case ctxComment:
		return "-->" + tag, "-->" + tag
	}
	return "", ""
}

// htmlContextAt classifies the HTML context of the byte at idx.
func htmlContextAt(body string, idx int) xssContext {
	if idx < 0 || idx > len(body) {
		return ctxNone
	}
	pre := body[:idx]
	lower := strings.ToLower(pre)

	// Inside a <script> block? (last <script without a following </script>)
	if s := lastScriptOpen(lower); s >= 0 {
		if !strings.Contains(lower[s:], "</script") {
			return ctxScript
		}
	}
	// Inside an HTML comment?
	if o := strings.LastIndex(pre, "<!--"); o >= 0 && !strings.Contains(pre[o:], "-->") {
		return ctxComment
	}
	// Inside a tag? (last '<' after the last '>')
	lt := strings.LastIndexByte(pre, '<')
	gt := strings.LastIndexByte(pre, '>')
	if lt > gt && lt >= 0 {
		// Opening a tag, not a closing/comment/doctype.
		if lt+1 < len(pre) && (pre[lt+1] == '/' || pre[lt+1] == '!') {
			return ctxText
		}
		return attrQuoteContext(pre[lt:])
	}
	return ctxText
}

// attrQuoteContext tells which quoting an attribute value is in, given the tag
// text from '<' up to the reflection point.
func attrQuoteContext(tag string) xssContext {
	// Find the '=' that starts the current attribute value, then see whether a
	// quote opened after it and is still open.
	var quote byte
	inValue := false
	for i := 0; i < len(tag); i++ {
		ch := tag[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
				inValue = false
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
			inValue = true
		case '=':
			inValue = true
		case ' ', '\t', '\n', '\r':
			inValue = false
		}
	}
	switch {
	case quote == '"':
		return ctxDquoteAttr
	case quote == '\'':
		return ctxSquoteAttr
	case inValue:
		return ctxUnquotedAttr
	}
	return ctxUnquotedAttr // inside the tag, between attributes: a new attribute works
}

func lastScriptOpen(lower string) int {
	best := -1
	for i := 0; ; {
		j := strings.Index(lower[i:], "<script")
		if j < 0 {
			break
		}
		best = i + j
		i = best + 7
	}
	return best
}

func allIndexes(s, sub string) []int {
	var out []int
	for i := 0; ; {
		j := strings.Index(s[i:], sub)
		if j < 0 {
			break
		}
		out = append(out, i+j)
		i += j + len(sub)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func xssContextName(c xssContext) string {
	switch c {
	case ctxText:
		return "HTML"
	case ctxDquoteAttr, ctxSquoteAttr, ctxUnquotedAttr:
		return "атрибут"
	case ctxScript:
		return "JavaScript"
	case ctxComment:
		return "комментарий"
	}
	return "HTML"
}

func xssEvidence(cand injCandidate, payload string, res injResult, proof string) string {
	snippet := reflectionSnippet(res.body, proof)
	return strings.TrimSpace(
		cand.method + " " + cand.action + "\n" +
			cand.test + "=" + payload + "\n\n" +
			"HTTP " + itoa(res.status) + "\n" +
			"reflected unencoded:\n" + snippet)
}

// reflectionSnippet shows a short window of the response around the proof.
func reflectionSnippet(body, proof string) string {
	i := strings.Index(body, proof)
	if i < 0 {
		return clip(proof, 200)
	}
	start := max(0, i-40)
	end := min(len(body), i+len(proof)+40)
	return clip(strings.TrimSpace(body[start:end]), 240)
}
