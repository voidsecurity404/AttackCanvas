package scan

import (
	"context"
	"regexp"
	"strings"
	"time"
)

// dbErrors maps a database engine to the error strings only its driver prints.
// A match that was NOT already in the baseline page is strong evidence that our
// broken quote reached the SQL parser.
var dbErrors = map[string]*regexp.Regexp{
	"MySQL":      regexp.MustCompile(`(?i)SQL syntax.*?MySQL|valid MySQL result|check the manual that corresponds to your (?:MySQL|MariaDB) server version|MySqlException|com\.mysql\.jdbc|Warning.*?\bmysqli?_`),
	"PostgreSQL": regexp.MustCompile(`(?i)PostgreSQL.*?ERROR|pg_query\(\)|PSQLException|unterminated quoted string at or near|org\.postgresql\.util\.PSQL`),
	"MSSQL":      regexp.MustCompile(`(?i)Microsoft SQL (?:Server|Native)|ODBC SQL Server Driver|Unclosed quotation mark after the character string|System\.Data\.SqlClient\.SqlException|Incorrect syntax near`),
	"Oracle":     regexp.MustCompile(`(?i)\bORA-\d{5}\b|Oracle error|quoted string not properly terminated|oracle\.jdbc`),
	"SQLite":     regexp.MustCompile(`(?i)SQLite/JDBCDriver|SQLite\.Exception|sqlite3?\.OperationalError|\bunrecognized token\b|SQL logic error`),
	"Generic":    regexp.MustCompile(`(?i)SQLSTATE\[|Syntax error or access violation|Dynamic SQL Error|java\.sql\.SQLException`),
}

// dbErrorKind returns the engine whose error signature is present, or "".
func dbErrorKind(body string) string {
	for name, re := range dbErrors {
		if name != "Generic" && re.MatchString(body) {
			return name
		}
	}
	if dbErrors["Generic"].MatchString(body) {
		return "SQL"
	}
	return ""
}

// checkSQLi confirms SQL injection by three independent techniques: a database
// error that appears only after a broken quote, a boolean differential that is
// reproducible across two independent true/false pairs, and a time delay that
// scales with the requested sleep. Returns true when any technique confirms.
func (in *injector) checkSQLi(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if in.sqliError(ctx, cand, bl) {
		return true
	}
	if in.sqliBoolean(ctx, cand, bl) {
		return true
	}
	return in.sqliTime(ctx, cand, bl)
}

// sqliError: a broken quote makes the page print a DB error it did not before.
func (in *injector) sqliError(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if bl.dbError {
		return false // the page always prints DB errors: this proves nothing
	}
	orig := cand.orig()
	for _, p := range []string{"'", "\"", "')", "\")", "`", "\\"} {
		if ctx.Err() != nil {
			return false
		}
		res := in.send(ctx, cand, orig+p)
		if !res.ok {
			continue
		}
		if engine := dbErrorKind(res.body); engine != "" {
			in.report(cand, "sqli", "critical",
				"SQL-инъекция (ошибка базы данных: "+engine+")",
				"Параметр «"+cand.test+"» попадает в SQL-запрос без экранирования: сломанная кавычка вызвала ошибку СУБД, которой нет на обычной странице.",
				sqliErrEvidence(cand, orig+p, res, engine))
			return true
		}
	}
	return false
}

// boolTemplate is a pair of logically-true and logically-false suffixes with the
// SAME structure, plus a second independent pair to rule out page noise.
type boolTemplate struct {
	name          string
	true1, false1 string
	true2, false2 string
}

func boolTemplates(orig string) []boolTemplate {
	return []boolTemplate{
		{"числовой", " AND 1=1", " AND 1=2", " AND 7=7", " AND 7=8"},
		{"кавычка '", "' AND '1'='1", "' AND '1'='2", "' AND '7'='7", "' AND '7'='8"},
		{"кавычка \"", "\" AND \"1\"=\"1", "\" AND \"1\"=\"2", "\" AND \"7\"=\"7", "\" AND \"7\"=\"8"},
		{"комментарий", "'-- -", "' AND '1'='2'-- -", "')-- -", "') AND ('1'='2'-- -"},
	}
}

// sqliBoolean sends true/false conditions and confirms only when TRUE pages
// match the baseline, FALSE pages clearly differ, and a SECOND independent pair
// behaves the same way — so a randomly changing page cannot pass.
func (in *injector) sqliBoolean(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if !bl.stable {
		return false // a page that changes on its own would give false positives
	}
	orig := cand.orig()
	for _, t := range boolTemplates(orig) {
		if ctx.Err() != nil {
			return false
		}
		t1 := in.send(ctx, cand, orig+t.true1)
		f1 := in.send(ctx, cand, orig+t.false1)
		if !t1.ok || !f1.ok {
			continue
		}
		// Quick reject before spending the second pair.
		if !(sqSim(bl.orig, t1, t.true1) >= 0.98 && sqSim(bl.orig, f1, t.false1) <= 0.90) {
			continue
		}
		t2 := in.send(ctx, cand, orig+t.true2)
		f2 := in.send(ctx, cand, orig+t.false2)
		if !t2.ok || !f2.ok {
			continue
		}
		trueLikeBase := sqSim(bl.orig, t2, t.true2) >= 0.98
		falseUnlike := sqSim(bl.orig, f2, t.false2) <= 0.90
		truesAgree := sqSim(t1, t2, t.true1, t.true2) >= 0.97
		falsesAgree := sqSim(f1, f2, t.false1, t.false2) >= 0.95
		trueFalseDiffer := sqSim(t1, f1, t.true1, t.false1) <= 0.92
		if trueLikeBase && falseUnlike && truesAgree && falsesAgree && trueFalseDiffer {
			in.report(cand, "sqli", "critical",
				"SQL-инъекция (булева, шаблон: "+t.name+")",
				"Параметр «"+cand.test+"» влияет на условие WHERE: истинное условие даёт обычную страницу, ложное — изменённую, и это воспроизводится на двух независимых парах условий.",
				sqliBoolEvidence(cand, orig, t, bl.orig, t1, f1))
			return true
		}
	}
	return false
}

// sqSim compares two response bodies after removing the injected suffixes (so
// the payload text itself never skews the similarity).
func sqSim(a, b injResult, drop ...string) float64 {
	return bodySimilarity(stripAll(a.body, drop...), stripAll(b.body, drop...))
}

func stripAll(s string, drop ...string) string {
	for _, d := range drop {
		if d != "" {
			s = strings.ReplaceAll(s, d, "")
		}
	}
	return s
}

// sleepTemplate is a sleep payload parameterised by seconds.
type sleepTemplate struct {
	name string
	make func(secs int) string
}

func sleepTemplates(numeric bool) []sleepTemplate {
	t := []sleepTemplate{
		{"MySQL '", func(s int) string { return "' AND SLEEP(" + itoa(s) + ")-- -" }},
		{"MySQL \"", func(s int) string { return "\" AND SLEEP(" + itoa(s) + ")-- -" }},
		{"PostgreSQL '", func(s int) string { return "' AND 1=(SELECT 1 FROM PG_SLEEP(" + itoa(s) + "))-- -" }},
		{"MSSQL '", func(s int) string { return "'; WAITFOR DELAY '0:0:" + itoa(s) + "'-- -" }},
	}
	if numeric {
		t = append([]sleepTemplate{
			{"MySQL числовой", func(s int) string { return " AND SLEEP(" + itoa(s) + ")" }},
			{"PostgreSQL числовой", func(s int) string { return " AND 1=(SELECT 1 FROM PG_SLEEP(" + itoa(s) + "))" }},
		}, t...)
	}
	return t
}

// Time-based thresholds (seconds).
const (
	sqlSleepLong  = 5
	sqlSleepShort = 2
)

// sqliTime confirms blind SQLi by a delay that scales with the requested sleep:
// a zero-sleep control is fast, a 5-second sleep is slow on two tries, and a
// 2-second sleep sits clearly in between. Scaling rules out network jitter and
// slow pages.
func (in *injector) sqliTime(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if bl.orig.ttfb > 3*time.Second {
		return false // already slow: a reliable timing signal is impossible
	}
	numeric := isNumeric(cand.orig())
	for _, t := range sleepTemplates(numeric) {
		if ctx.Err() != nil {
			return false
		}
		control := in.send(ctx, cand, cand.orig()+t.make(0))
		if !control.ok || control.ttfb > 3*time.Second {
			continue
		}
		long1 := in.timedSend(ctx, cand, t.make(sqlSleepLong))
		if long1 < delayFloor(control.ttfb, sqlSleepLong) {
			continue
		}
		// Confirm: repeat the long sleep and check a short sleep scales down.
		long2 := in.timedSend(ctx, cand, t.make(sqlSleepLong))
		short := in.timedSend(ctx, cand, t.make(sqlSleepShort))
		if long2 >= delayFloor(control.ttfb, sqlSleepLong) &&
			short >= control.ttfb+sleepUnit &&
			long2-short >= gapFloor() {
			in.report(cand, "sqli", "critical",
				"SQL-инъекция (слепая, по времени: "+t.name+")",
				"Параметр «"+cand.test+"» позволяет задержать ответ: при SLEEP("+itoa(sqlSleepLong)+") страница отвечает дольше, при SLEEP("+itoa(sqlSleepShort)+") — пропорционально меньше. Задержка масштабируется, поэтому это не сетевой шум.",
				sqliTimeEvidence(cand, t, control.ttfb, long2, short))
			return true
		}
	}
	return false
}

// timedSend returns the time-to-headers for one payload, or a very large value
// on failure (so it never passes a "fast enough" check by accident).
func (in *injector) timedSend(ctx context.Context, cand injCandidate, payload string) time.Duration {
	res := in.send(ctx, cand, cand.orig()+payload)
	if !res.ok {
		return time.Hour
	}
	return res.ttfb
}

// delayFloor is the minimum response time that counts as "the sleep happened".
func delayFloor(control time.Duration, secs int) time.Duration {
	return control + time.Duration(float64(secs)*0.7*float64(sleepUnit))
}

func isNumeric(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ----------------------------------------------------------------- evidence

func sqliErrEvidence(cand injCandidate, payload string, res injResult, engine string) string {
	snippet := ""
	if re := dbErrors[engine]; re != nil {
		if m := re.FindString(res.body); m != "" {
			snippet = clip(m, 200)
		}
	}
	if snippet == "" {
		snippet = firstLine(res.body)
	}
	return strings.TrimSpace(
		cand.method + " " + cand.action + "\n" +
			cand.test + "=" + payload + "\n\nHTTP " + itoa(res.status) + "\n" + engine + ": " + snippet)
}

func sqliBoolEvidence(cand injCandidate, orig string, t boolTemplate, base, t1, f1 injResult) string {
	return strings.TrimSpace(
		cand.test + "=" + orig + t.true1 + "  → HTTP " + itoa(t1.status) + ", " + itoa(len(t1.body)) + " bytes (TRUE ≈ baseline)\n" +
			cand.test + "=" + orig + t.false1 + "  → HTTP " + itoa(f1.status) + ", " + itoa(len(f1.body)) + " bytes (FALSE ≠ baseline)\n" +
			"baseline: " + itoa(len(base.body)) + " bytes")
}

func sqliTimeEvidence(cand injCandidate, t sleepTemplate, control, long, short time.Duration) string {
	ms := func(d time.Duration) string { return itoa(int(d.Milliseconds())) + " ms" }
	return strings.TrimSpace(
		cand.test + "=" + cand.orig() + t.make(0) + "  → " + ms(control) + "\n" +
			cand.test + "=" + cand.orig() + t.make(sqlSleepShort) + "  → " + ms(short) + "\n" +
			cand.test + "=" + cand.orig() + t.make(sqlSleepLong) + "  → " + ms(long))
}
