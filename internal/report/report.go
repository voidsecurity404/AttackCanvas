// Package report renders a scan graph into shareable JSON and HTML reports.
package report

import (
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"osint-forge/internal/graph"
	"osint-forge/internal/i18n"
	"osint-forge/internal/insight"
	"osint-forge/internal/risk"
)

// isWebURL reports whether u is an http(s) URL — the only kind a report links.
func isWebURL(u string) bool {
	l := strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// JSON returns the graph snapshot as indented JSON.
func JSON(d graph.Delta) ([]byte, error) {
	return json.MarshalIndent(d, "", "  ")
}

func sevColor(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "#dc2626"
	case "high":
		return "#f97316"
	case "medium":
		return "#eab308"
	case "low":
		return "#84cc16"
	case "info":
		return "#38bdf8"
	}
	return "#64748b"
}

// HTML renders a standalone, styled HTML report. lang is the language of its
// own headings; the graph must already be translated (i18n.Delta).
func HTML(d graph.Delta, target, lang string) string {
	tr := i18n.For(lang)
	byType := map[graph.NodeType][]*graph.Node{}
	for _, n := range d.Nodes {
		byType[n.Kind()] = append(byType[n.Kind()], n)
	}

	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html lang="%s"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title><style>
:root{color-scheme:dark}
body{margin:0;background:#0b1120;color:#e2e8f0;font-family:Inter,system-ui,sans-serif;font-size:14px;line-height:1.5}
.wrap{max-width:1000px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px;border-bottom:1px solid #1e293b;padding-bottom:6px}
.sub{color:#94a3b8;margin-bottom:24px}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.card{background:#111a2e;border:1px solid #1e293b;border-radius:10px;padding:14px 18px;min-width:110px}
.card .n{font-size:26px;font-weight:700}.card .l{color:#94a3b8;font-size:12px;text-transform:uppercase}
table{width:100%%;border-collapse:collapse;margin:8px 0}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #1e293b;vertical-align:top}
th{color:#94a3b8;font-weight:500;font-size:12px;text-transform:uppercase}
.sev{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;color:#0b1120}
.pill{font-family:ui-monospace,monospace;font-size:12px}
.muted{color:#94a3b8}a{color:#38bdf8}
.exec{background:#111a2e;border:1px solid #1e293b;border-radius:10px;padding:16px 20px;margin:16px 0}
.exec .verdict{font-size:18px;font-weight:700;margin-bottom:6px}
.exec ul{margin:8px 0 0;padding-left:20px}
.finding{background:#111a2e;border:1px solid #1e293b;border-radius:10px;padding:14px 18px;margin:10px 0}
.finding h3{margin:0 0 8px;font-size:15px}.finding p{margin:8px 0}.pre{white-space:pre-line}
.finding pre{margin:6px 0;padding:10px 12px;background:#0b1120;border:1px solid #1e293b;border-radius:8px;font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere}
.st{font-size:12px;font-weight:600;color:#94a3b8;border:1px solid #334155;border-radius:999px;padding:1px 8px}
@media print{
 :root{color-scheme:light}
 body{background:#fff;color:#0f172a;font-size:11pt}
 .card,.exec,.finding,.finding pre{background:#f8fafc;border-color:#cbd5e1}
 .finding{break-inside:avoid}.muted,th,.sub,.card .l{color:#475569}
 th,td{border-color:#e2e8f0}h2{border-color:#cbd5e1;break-after:avoid}
 tr{break-inside:avoid}a{color:#0369a1}
 @page{margin:14mm}
}
</style></head><body><div class="wrap">`, htmlLang(lang), html.EscapeString(fmt.Sprintf(tr("Отчёт osint-forge — %s"), target)))

	when := time.Now()
	if d.ScannedAt > 0 {
		when = time.UnixMilli(d.ScannedAt)
	}
	fmt.Fprintf(&b, `<h1>%s</h1><div class="sub">%s · %s</div>`, tr("Отчёт osint-forge"),
		html.EscapeString(fmt.Sprintf(tr("Цель: %s"), target)), when.Format("2006-01-02 15:04"))

	ranked := risk.Rank(d)
	findings := insight.Findings(d)
	writeExecutiveSummary(&b, tr, findings, ranked)

	// Summary cards.
	b.WriteString(`<div class="cards">`)
	for _, t := range []graph.NodeType{graph.NodeSubdomain, graph.NodeIP, graph.NodePort, graph.NodeService, graph.NodeCVE, graph.NodeFinding, graph.NodeURL} {
		fmt.Fprintf(&b, `<div class="card"><div class="n">%d</div><div class="l">%s</div></div>`, len(byType[t]), tr(typeNameRU(t)))
	}
	b.WriteString(`</div>`)

	// Priorities: the riskiest hosts first.
	writeRiskTable(&b, tr, ranked)

	writeFindings(&b, tr, findings)
	writeCVETable(&b, tr, findings)

	// Pentester notes / tags (from the UI).
	if noted := notedNodes(d); len(noted) > 0 {
		b.WriteString(heading(tr, "Заметки пентестера", len(noted), "Элемент", "Теги", "Заметка"))
		for _, n := range noted {
			tags, _ := n.Props["pentester_tags"].(string)
			note, _ := n.Props["pentester_note"].(string)
			fmt.Fprintf(&b, `<tr><td><span class="muted">%s</span><br>%s</td><td>%s</td><td style="white-space:pre-wrap">%s</td></tr>`,
				html.EscapeString(string(n.Type)), html.EscapeString(n.Label), html.EscapeString(tags), html.EscapeString(note))
		}
		b.WriteString(`</table>`)
	}

	// Hosts & subdomains.
	writeListTable(&b, tr, "Поддомены", byType[graph.NodeSubdomain])
	writeListTable(&b, tr, "Внешние хосты", byType[graph.KindExternal])
	writeListTable(&b, tr, "IP-адреса", byType[graph.NodeIP])

	// Services / ports.
	if svcs := byType[graph.NodeService]; len(svcs) > 0 {
		b.WriteString(heading(tr, "Сервисы", len(svcs), "Сервис", "Продукт", "Версия"))
		for _, n := range svcs {
			prod, _ := n.Props["product"].(string)
			ver, _ := n.Props["version"].(string)
			fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td class="pill">%s</td></tr>`,
				html.EscapeString(n.Label), html.EscapeString(prod), html.EscapeString(ver))
		}
		b.WriteString(`</table>`)
	}

	// URLs.
	if urls := byType[graph.NodeURL]; len(urls) > 0 {
		b.WriteString(heading(tr, "URL / эндпоинты", len(urls), "URL", "HTTP"))
		sort.Slice(urls, func(i, j int) bool { return urls[i].ID < urls[j].ID })
		for _, n := range urls {
			u := strings.TrimPrefix(n.ID, "url:")
			status := ""
			if s, ok := n.Props["status"]; ok && s != nil {
				status = html.EscapeString(fmt.Sprint(s))
			}
			cell := html.EscapeString(u)
			if isWebURL(u) {
				cell = fmt.Sprintf(`<a href="%s" rel="noopener noreferrer">%s</a>`, html.EscapeString(u), cell)
			}
			fmt.Fprintf(&b, `<tr><td>%s</td><td class="pill">%s</td></tr>`, cell, status)
		}
		b.WriteString(`</table>`)
	}

	fmt.Fprintf(&b, `<p class="muted" style="margin-top:40px">%s</p></div></body></html>`, tr("Создано osint-forge. Только для авторизованного тестирования."))
	return b.String()
}

func htmlLang(lang string) string {
	if lang == i18n.EN {
		return i18n.EN
	}
	return i18n.RU
}

// heading opens a section with a table; the caller closes the table.
func heading(tr func(string) string, title string, n int, cols ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<h2>%s (%d)</h2><table>`, html.EscapeString(tr(title)), n)
	if len(cols) > 0 {
		b.WriteString("<tr>")
		for _, c := range cols {
			b.WriteString("<th>" + html.EscapeString(tr(c)) + "</th>")
		}
		b.WriteString("</tr>")
	}
	return b.String()
}

// writeExecutiveSummary is the one-screen overview for a non-technical reader:
// overall verdict, counts by severity, and what to do first. Closed findings
// (fixed, accepted, false positives) do not count.
func writeExecutiveSummary(b *strings.Builder, tr func(string) string, findings []insight.Finding, ranked []risk.HostRisk) {
	counts := map[string]int{}
	kev, closed := 0, 0
	for _, f := range findings {
		if !f.Open() {
			closed++
			continue
		}
		counts[f.Severity]++
		if f.KEV {
			kev++
		}
	}
	verdict, color := "Серьёзных проблем не обнаружено", "#22c55e"
	switch {
	case counts["critical"] > 0 || kev > 0:
		verdict, color = "Критический уровень риска — нужны срочные действия", sevColor("critical")
	case counts["high"] > 0:
		verdict, color = "Высокий уровень риска", sevColor("high")
	case counts["medium"] > 0:
		verdict, color = "Средний уровень риска", sevColor("medium")
	case counts["low"] > 0:
		verdict, color = "Низкий уровень риска", sevColor("low")
	}
	fmt.Fprintf(b, `<h2>%s</h2><div class="exec"><div class="verdict" style="color:%s">%s</div>`, tr("Краткое резюме"), color, tr(verdict))
	fmt.Fprintf(b, "<div>"+tr("Критических: %d · высоких: %d · средних: %d · низких: %d"),
		counts["critical"], counts["high"], counts["medium"], counts["low"])
	if closed > 0 {
		b.WriteString(" · " + fmt.Sprintf(tr("закрыто: %d"), closed))
	}
	if kev > 0 {
		fmt.Fprintf(b, ` · <b style="color:%s">%s</b>`, sevColor("critical"), fmt.Sprintf(tr("активно эксплуатируемых CVE (CISA KEV): %d"), kev))
	}
	b.WriteString(`</div>`)
	if len(ranked) > 0 {
		fmt.Fprintf(b, `<div style="margin-top:10px">%s</div><ul>`, tr("В первую очередь:"))
		for i, h := range ranked {
			if i == 3 {
				break
			}
			top := ""
			if len(h.Issues) > 0 {
				top = " — " + html.EscapeString(h.Issues[0].Label)
			}
			fmt.Fprintf(b, `<li><b>%s</b> (%s)%s</li>`, html.EscapeString(h.Host), fmt.Sprintf(tr("риск %d"), h.Score), top)
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(`</div>`)
}

// writeRiskTable renders the top of the host ranking ("fix these first").
func writeRiskTable(b *strings.Builder, tr func(string) string, ranked []risk.HostRisk) {
	if len(ranked) == 0 {
		return
	}
	if len(ranked) > 10 {
		ranked = ranked[:10]
	}
	b.WriteString(heading(tr, "Приоритеты: самые рискованные хосты", len(ranked), "Риск", "Хост", "Крит/выс/сред/низ", "KEV", "Главные проблемы"))
	for _, h := range ranked {
		var top []string
		for i, is := range h.Issues {
			if i == 3 {
				break
			}
			top = append(top, html.EscapeString(is.Label))
		}
		fmt.Fprintf(b, `<tr><td><span class="sev" style="background:%s">%d</span></td><td>%s</td><td class="pill">%d / %d / %d / %d</td><td>%s</td><td>%s</td></tr>`,
			sevColor(h.Level), h.Score, html.EscapeString(h.Host), h.Critical, h.High, h.Medium, h.Low,
			map[bool]string{true: fmt.Sprintf("⚠️ %d", h.KEV), false: ""}[h.KEV > 0], strings.Join(top, "<br>"))
	}
	b.WriteString(`</table>`)
}

// writeFindings renders each finding as a card: what it is, the proof, where it
// sits and how to fix it — everything the owner needs to act.
func writeFindings(b *strings.Builder, tr func(string) string, all []insight.Finding) {
	var list []insight.Finding
	for _, f := range all {
		if f.Kind != "cve" {
			list = append(list, f)
		}
	}
	if len(list) == 0 {
		return
	}
	fmt.Fprintf(b, `<h2>%s (%d)</h2>`, tr("Находки безопасности"), len(list))
	for _, f := range list {
		fmt.Fprintf(b, `<div class="finding"><h3><span class="sev" style="background:%s">%s</span> %s`,
			sevColor(f.Severity), tr(sevNameRU(f.Severity)), html.EscapeString(f.Label))
		if f.Status != "new" {
			fmt.Fprintf(b, ` <span class="st">%s</span>`, html.EscapeString(tr(statusNameRU(f.Status))))
		}
		b.WriteString(`</h3>`)
		if f.Description != "" {
			fmt.Fprintf(b, `<p class="pre">%s</p>`, html.EscapeString(f.Description))
		}
		if p := pathText(f.Path); p != "" {
			fmt.Fprintf(b, `<p><b>%s:</b> %s</p>`, tr("Путь"), html.EscapeString(p))
		}
		if f.Evidence != "" {
			fmt.Fprintf(b, `<p><b>%s:</b></p><pre>%s</pre>`, tr("Доказательство"), html.EscapeString(f.Evidence))
		}
		if f.Guide.Fix != "" {
			fmt.Fprintf(b, `<p><b>%s:</b> %s</p>`, tr("Как исправить"), html.EscapeString(tr(f.Guide.Fix)))
		}
		if refs := references(f); refs != "" {
			fmt.Fprintf(b, `<p class="muted">%s</p>`, html.EscapeString(refs))
		}
		b.WriteString(`</div>`)
	}
}

// pathText is the attack path as one line: "example.com → api… → 443/tcp".
func pathText(steps []insight.Step) string {
	if len(steps) < 2 {
		return ""
	}
	labels := make([]string, len(steps))
	for i, s := range steps {
		labels[i] = s.Label
	}
	return strings.Join(labels, " → ")
}

func references(f insight.Finding) string {
	var out []string
	if f.Guide.CWE != "" {
		out = append(out, f.Guide.CWE)
	}
	if f.Guide.OWASP != "" {
		out = append(out, "OWASP "+f.Guide.OWASP)
	}
	return strings.Join(out, " · ")
}

func statusNameRU(st string) string {
	switch st {
	case "confirmed":
		return "Подтверждена"
	case "fixed":
		return "Исправлена"
	case "accepted":
		return "Риск принят"
	case "reopened":
		return "Появилась снова"
	case "fp":
		return "Ложное"
	}
	return "Новая"
}

func writeCVETable(b *strings.Builder, tr func(string) string, all []insight.Finding) {
	var list []insight.Finding
	for _, f := range all {
		if f.Kind == "cve" {
			list = append(list, f)
		}
	}
	if len(list) == 0 {
		return
	}
	b.WriteString(heading(tr, "Уязвимости CVE", len(list), "CVE", "Серьёзность", "CVSS", "EPSS", "KEV", "Статус", "Описание"))
	for _, f := range list {
		epss, kev, score := "", "", ""
		if f.EPSS > 0 {
			epss = fmt.Sprintf("%.1f%%", f.EPSS*100)
		}
		if f.KEV {
			kev = "⚠️"
		}
		if f.CVSS > 0 {
			score = fmt.Sprintf("%.1f", f.CVSS)
		}
		id := html.EscapeString(f.Label)
		if isWebURL(f.URL) {
			id = fmt.Sprintf(`<a href="%s" class="pill" rel="noopener noreferrer">%s</a>`, html.EscapeString(f.URL), id)
		}
		fmt.Fprintf(b, `<tr><td>%s</td><td><span class="sev" style="background:%s">%s</span></td><td class="pill">%s</td><td class="pill">%s</td><td>%s</td><td>%s</td><td class="muted">%s</td></tr>`,
			id, sevColor(f.Severity), tr(sevNameRU(f.Severity)), score, epss, kev, tr(statusNameRU(f.Status)), html.EscapeString(short(f.Description, 160)))
	}
	b.WriteString(`</table>`)
}

// short cuts s to max characters (not bytes: that would split a letter).
func short(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

func writeListTable(b *strings.Builder, tr func(string) string, title string, nodes []*graph.Node) {
	if len(nodes) == 0 {
		return
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Label < nodes[j].Label })
	b.WriteString(heading(tr, title, len(nodes)))
	for _, n := range nodes {
		fmt.Fprintf(b, `<tr><td class="pill">%s</td></tr>`, html.EscapeString(n.Label))
	}
	b.WriteString(`</table>`)
}

// notedNodes returns nodes the pentester tagged or annotated, vulnerable first.
func notedNodes(d graph.Delta) []*graph.Node {
	var out []*graph.Node
	for _, n := range d.Nodes {
		if _, ok := n.Props["pentester_tags"]; ok {
			out = append(out, n)
		} else if _, ok := n.Props["pentester_note"]; ok {
			out = append(out, n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ti, _ := out[i].Props["pentester_tags"].(string)
		tj, _ := out[j].Props["pentester_tags"].(string)
		vi, vj := isVuln(ti), isVuln(tj)
		if vi != vj {
			return vi
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// isVuln matches the tag label in either language.
func isVuln(tags string) bool {
	return strings.Contains(tags, "Уязвимо") || strings.Contains(tags, "Vulnerable")
}

// typeNameRU is the Russian display name of a node type (report summary).
func typeNameRU(t graph.NodeType) string {
	switch t {
	case graph.NodeSubdomain:
		return "Поддомены"
	case graph.NodeIP:
		return "IP-адреса"
	case graph.NodePort:
		return "Порты"
	case graph.NodeService:
		return "Сервисы"
	case graph.NodeCVE:
		return "CVE"
	case graph.NodeFinding:
		return "Находки"
	case graph.NodeURL:
		return "URL"
	}
	return string(t)
}

// sevNameRU is the Russian display name of a severity (HTML/Markdown reports).
func sevNameRU(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "КРИТИЧЕСКАЯ"
	case "high":
		return "ВЫСОКАЯ"
	case "medium":
		return "СРЕДНЯЯ"
	case "low":
		return "НИЗКАЯ"
	case "info":
		return "ИНФО"
	case "", "none", "unknown":
		return "—"
	}
	return strings.ToUpper(sev)
}
