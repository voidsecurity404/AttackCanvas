package scan

import (
	"context"
	"regexp"
	"strings"
)

// nosqlErrors maps a NoSQL engine to error strings only its driver prints. A
// match that was NOT in the baseline page is strong evidence that a payload
// with query-operator characters reached a NoSQL query builder unescaped.
var nosqlErrors = map[string]*regexp.Regexp{
	// Note: no bare "errmsg" token — it appears in countless non-Mongo JSON error
	// bodies and would turn any generic error into a false "critical" finding.
	"MongoDB":  regexp.MustCompile(`(?i)MongoError|MongoServerError|MongoParseError|BSONError|BSONTypeError|E11000 duplicate key|\bunknown operator\b|\$where|com\.mongodb|pymongo\.errors|MongoNetworkError`),
	"Mongoose": regexp.MustCompile(`(?i)ValidatorError|CastError|Mongoose|StrictModeError`),
	"CouchDB":  regexp.MustCompile(`(?i)\bbad_request\b.*couch|\{"error":"(?:bad_request|query_parse_error)"`),
	"Redis":    regexp.MustCompile(`(?i)WRONGTYPE Operation|ERR unknown command|NOAUTH Authentication required`),
}

// nosqlErrorKind returns the engine whose NoSQL error signature is present, else "".
func nosqlErrorKind(body string) string {
	for name, re := range nosqlErrors {
		if re.MatchString(body) {
			return name
		}
	}
	return ""
}

// nosqlPayloads break NoSQL query parsing: an unbalanced quote/brace, a query
// operator, and a JS fragment that only a $where-style string eval would choke on.
var nosqlPayloads = []string{`'"{};`, `"'`, `'||'1'=='1`, `[$ne]`, `{"$gt":""}`, `';return true;var x='`}

// checkNoSQLi confirms NoSQL injection two ways: a database error provoked by a
// query-operator payload (error-based), or a reproducible differential between
// a match-all and a match-none query operator (operator-based). Both are
// conservative, so an app that merely echoes input is never flagged.
func (in *injector) checkNoSQLi(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if in.nosqlErrorBased(ctx, cand, bl) {
		return true
	}
	return in.nosqlOperatorBased(ctx, cand, bl)
}

// nosqlErrorBased: a query-operator payload makes the page print a NoSQL engine
// error it did not before.
func (in *injector) nosqlErrorBased(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if nosqlErrorKind(bl.orig.body) != "" {
		return false // the page always prints such errors: this proves nothing
	}
	orig := cand.orig()
	for _, p := range nosqlPayloads {
		if ctx.Err() != nil || in.overBudget() {
			return false
		}
		res := in.send(ctx, cand, orig+p)
		if !res.ok {
			continue
		}
		if engine := nosqlErrorKind(res.body); engine != "" {
			snippet := firstLine(res.body)
			if re := nosqlErrors[engine]; re != nil {
				if m := re.FindString(res.body); m != "" {
					snippet = clip(m, 200)
				}
			}
			in.report(cand, "nosqli", "critical",
				"NoSQL-инъекция (ошибка базы данных: "+engine+")",
				"Параметр «"+cand.test+"» попадает в запрос NoSQL без экранирования: оператор/кавычка вызвали ошибку движка, которой нет на обычной странице.",
				strings.TrimSpace(cand.method+" "+cand.action+"\n"+cand.test+"="+orig+p+"\n\nHTTP "+itoa(res.status)+"\n"+engine+": "+snippet))
			return true
		}
	}
	return false
}

// nosqlOperatorBased confirms NoSQL operator injection without relying on an
// error. It replaces user=value with a match-all operator (user[$ne]=<random>)
// and a match-none operator (user[$eq]=<random>). A backend that parses the
// operators answers the two differently and reproducibly across two independent
// random tokens; a backend that treats user[$ne] as a plain unknown key answers
// them identically (the real parameter is absent in both), so nothing is
// flagged. It needs a stable page and a query/form parameter.
func (in *injector) nosqlOperatorBased(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if !bl.stable || cand.enc != encForm || cand.orig() == "" {
		return false
	}
	neKey, eqKey := cand.test+"[$ne]", cand.test+"[$eq]"
	r1, r2 := "zz"+randAlnum(8), "zz"+randAlnum(8)

	// First random token: a quick reject before spending the second.
	ne1 := in.sendKeyed(ctx, cand, neKey, r1)
	eq1 := in.sendKeyed(ctx, cand, eqKey, r1)
	if !ne1.ok || !eq1.ok || bodySimilarity(ne1.body, eq1.body) > 0.90 {
		return false
	}
	if ctx.Err() != nil || in.overBudget() {
		return false
	}
	// Second, independent token must reproduce the same split.
	ne2 := in.sendKeyed(ctx, cand, neKey, r2)
	eq2 := in.sendKeyed(ctx, cand, eqKey, r2)
	if !ne2.ok || !eq2.ok {
		return false
	}
	matchAllAgree := bodySimilarity(ne1.body, ne2.body) >= 0.97
	matchNoneAgree := bodySimilarity(eq1.body, eq2.body) >= 0.95
	differ := bodySimilarity(ne2.body, eq2.body) <= 0.90
	if !(matchAllAgree && matchNoneAgree && differ) {
		return false
	}
	in.report(cand, "nosqli", "high",
		"NoSQL-инъекция (операторы запроса)",
		"Параметр «"+cand.test+"» принимает операторы NoSQL: условие «$ne» (совпадает со всем) и «$eq» (ни с чем) дают разные ответы, и это воспроизводится — возможен обход фильтра или аутентификации.",
		strings.TrimSpace(cand.method+" "+cand.action+"\n"+
			neKey+"=… → HTTP "+itoa(ne2.status)+", "+itoa(len(ne2.body))+" bytes (match-all)\n"+
			eqKey+"=… → HTTP "+itoa(eq2.status)+", "+itoa(len(eq2.body))+" bytes (match-none)"))
	return true
}
