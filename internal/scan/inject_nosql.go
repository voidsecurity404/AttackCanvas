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

// checkNoSQLi confirms NoSQL injection by a database error that appears only
// after a query-operator payload and was absent from the normal page. It is
// deliberately error-based and conservative, so it never flags an app that just
// happens to echo our input. Returns true when confirmed.
func (in *injector) checkNoSQLi(ctx context.Context, cand injCandidate, bl injBaseline) bool {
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
