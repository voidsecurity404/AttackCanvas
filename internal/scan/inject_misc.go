package scan

import (
	"context"
	"math/rand"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ------------------------------------------------------------------- LFI / path traversal

// passwdRe matches a real /etc/passwd line; winIniRe matches win.ini. Both are
// content that a traversal payload could only reveal by actually reading the
// file, so a match is high-confidence.
var (
	passwdRe = regexp.MustCompile(`(?m)^(?:root|daemon|nobody):.*?:\d+:\d+:`)
	winIniRe = regexp.MustCompile(`(?i)\[fonts\]|\[extensions\]|for 16-bit app support`)
)

func lfiPayloads() []string {
	deep := strings.Repeat("../", 10)
	return []string{
		deep + "etc/passwd",
		strings.Repeat("....//", 10) + "etc/passwd",
		"/etc/passwd",
		deep + "etc/passwd%00",
		strings.Repeat("..\\", 10) + "windows\\win.ini",
		"C:\\windows\\win.ini",
	}
}

// checkLFI confirms path traversal / local file inclusion by reading a known
// system file and matching its unmistakable content.
func (in *injector) checkLFI(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if passwdRe.MatchString(bl.orig.body) || winIniRe.MatchString(bl.orig.body) {
		return false // the normal page already contains such lines
	}
	for _, p := range lfiPayloads() {
		if ctx.Err() != nil {
			return false
		}
		res := in.send(ctx, cand, p)
		if !res.ok {
			continue
		}
		file := ""
		switch {
		case passwdRe.MatchString(res.body):
			file = "/etc/passwd"
		case winIniRe.MatchString(res.body):
			file = "win.ini"
		}
		if file != "" {
			in.report(cand, "lfi", "high",
				"Обход каталога / чтение файлов (LFI)",
				"Параметр «"+cand.test+"» позволяет прочитать произвольный файл: по пути с «../» вернулось содержимое "+file+".",
				injEvidence(cand, p, res, firstLine(matchLine(res.body))))
			return true
		}
	}
	return false
}

func matchLine(body string) string {
	if m := passwdRe.FindString(body); m != "" {
		return m
	}
	if i := winIniRe.FindStringIndex(body); i != nil {
		return clip(body[i[0]:], 120)
	}
	return firstLine(body)
}

// ------------------------------------------------------------------- open redirect

const redirectHost = "attackcanvas-oob.example"

// checkRedirect confirms an open redirect: the parameter controls the Location
// of a 3xx (or a meta/JS redirect) pointing at an external host we chose.
func (in *injector) checkRedirect(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	marker := redirectHost + "/" + randAlnum(6)
	for _, p := range []string{"https://" + marker, "//" + marker, "https:/" + marker} {
		if ctx.Err() != nil {
			return false
		}
		res := in.send(ctx, cand, p)
		if !res.ok {
			continue
		}
		if res.status >= 300 && res.status < 400 {
			if loc := res.header.Get("Location"); redirectsTo(loc, redirectHost) {
				in.report(cand, "open-redirect", "medium",
					"Открытый редирект",
					"Параметр «"+cand.test+"» задаёт адрес перенаправления: сервер ответил переходом на внешний домен, указанный в запросе. Такой редирект используют в фишинге.",
					injEvidence(cand, p, res, "Location: "+clip(loc, 200)))
				return true
			}
		}
		// meta refresh / JS location to our exact host also counts.
		if bodyRedirectsTo(res.body, marker) {
			in.report(cand, "open-redirect", "medium",
				"Открытый редирект (через страницу)",
				"Параметр «"+cand.test+"» попадает в meta refresh или в переход через JavaScript на внешний домен из запроса.",
				injEvidence(cand, p, res, reflectionSnippet(res.body, redirectHost)))
			return true
		}
	}
	return false
}

func redirectsTo(location, host string) bool {
	location = strings.TrimSpace(location)
	if location == "" {
		return false
	}
	u, err := url.Parse(location)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), host)
}

func bodyRedirectsTo(body, marker string) bool {
	low := strings.ToLower(body)
	m := strings.ToLower(marker)
	for _, pat := range []string{"url=https://" + m, "url=//" + m, "location.href='https://" + m, "location.href=\"https://" + m, "location='https://" + m} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------- SSTI

// checkSSTI confirms server-side template / expression injection: the server
// evaluates an arithmetic expression we send. The factors are random, so the
// exact product appearing in the response cannot be a coincidence.
func (in *injector) checkSSTI(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	a := 1000 + rand.Intn(9000)
	b := 1000 + rand.Intn(9000)
	product := itoa(a * b)
	if strings.Contains(bl.orig.body, product) {
		return false
	}
	expr := itoa(a) + "*" + itoa(b)
	for _, p := range []string{"{{" + expr + "}}", "${" + expr + "}", "#{" + expr + "}", "<%=" + expr + "%>", "${{" + expr + "}}"} {
		if ctx.Err() != nil {
			return false
		}
		res := in.send(ctx, cand, p)
		if !res.ok {
			continue
		}
		// Evaluated: the product is present and the literal expression is not.
		if strings.Contains(res.body, product) && !strings.Contains(res.body, expr) {
			in.report(cand, "ssti", "high",
				"Внедрение в шаблон (SSTI)",
				"Параметр «"+cand.test+"» обрабатывается как выражение шаблонизатора: сервер вычислил "+expr+" и вернул "+product+". Это ведёт к выполнению кода на сервере.",
				injEvidence(cand, p, res, reflectionSnippet(res.body, product)))
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------- CRLF / header injection

// checkCRLF confirms response-header (CRLF) injection: a newline in the value
// adds a header we chose to the response.
func (in *injector) checkCRLF(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	name := "X-Inj-" + randAlnum(6)
	for _, p := range []string{"\r\n" + name + ": 1", "\r\n\r\n" + name + ": 1", "%0d%0a" + name + ": 1"} {
		if ctx.Err() != nil {
			return false
		}
		res := in.send(ctx, cand, cand.orig()+p)
		if !res.ok {
			continue
		}
		if res.header.Get(name) == "1" {
			in.report(cand, "crlf", "medium",
				"Внедрение в заголовки ответа (CRLF)",
				"Параметр «"+cand.test+"» позволяет вставить перевод строки в ответ: добавленный нами заголовок "+name+" появился в ответе. Так можно подделывать заголовки и cookie.",
				injEvidence(cand, cand.orig()+p, res, name+": "+res.header.Get(name)))
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------- OS command injection (time-based)

func cmdSleepPayloads(secs int) []struct{ name, payload string } {
	s := itoa(secs)
	return []struct{ name, payload string }{
		{"; sleep", "; sleep " + s},
		{"| sleep", "| sleep " + s},
		{"&& sleep", "&& sleep " + s},
		{"$(sleep)", "$(sleep " + s + ")"},
		{"`sleep`", "`sleep " + s + "`"},
		{"перевод строки", "\nsleep " + s},
	}
}

// checkCmdInjection confirms OS command injection by a shell sleep whose delay
// scales with the requested seconds — the same jitter-proof timing proof used
// for blind SQLi.
func (in *injector) checkCmdInjection(ctx context.Context, cand injCandidate, bl injBaseline) bool {
	if bl.orig.ttfb > 3*time.Second {
		return false
	}
	for _, t := range cmdSleepPayloads(sqlSleepLong) {
		if ctx.Err() != nil {
			return false
		}
		control := in.send(ctx, cand, cand.orig())
		if !control.ok || control.ttfb > 3*time.Second {
			continue
		}
		long1 := in.timedSend(ctx, cand, t.payload)
		if long1 < delayFloor(control.ttfb, sqlSleepLong) {
			continue
		}
		short := in.timedSend(ctx, cand, strings.Replace(t.payload, itoa(sqlSleepLong), itoa(sqlSleepShort), 1))
		long2 := in.timedSend(ctx, cand, t.payload)
		if long2 >= delayFloor(control.ttfb, sqlSleepLong) &&
			short >= control.ttfb+sleepUnit &&
			long2-short >= gapFloor() {
			in.report(cand, "cmdi", "critical",
				"Внедрение команд ОС (по времени: "+t.name+")",
				"Параметр «"+cand.test+"» передаётся в системную команду: «sleep "+itoa(sqlSleepLong)+"» задерживает ответ, «sleep "+itoa(sqlSleepShort)+"» — пропорционально меньше. Это выполнение команд на сервере.",
				cmdiEvidence(cand, t.payload, control.ttfb, long2, short))
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------- evidence

func injEvidence(cand injCandidate, payload string, res injResult, proof string) string {
	return strings.TrimSpace(
		cand.method + " " + cand.action + "\n" +
			cand.test + "=" + payload + "\n\nHTTP " + itoa(res.status) + "\n" + proof)
}

func cmdiEvidence(cand injCandidate, payload string, control, long, short time.Duration) string {
	ms := func(d time.Duration) string { return itoa(int(d.Milliseconds())) + " ms" }
	return strings.TrimSpace(
		cand.test + "=" + cand.orig() + " (no payload) → " + ms(control) + "\n" +
			cand.test + "=" + cand.orig() + strings.Replace(payload, itoa(sqlSleepLong), itoa(sqlSleepShort), 1) + "  → " + ms(short) + "\n" +
			cand.test + "=" + cand.orig() + payload + "  → " + ms(long))
}
