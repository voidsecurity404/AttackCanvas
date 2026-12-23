package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"attackcanvas/internal/graph"
	"attackcanvas/internal/i18n"
	"attackcanvas/internal/insight"
	"attackcanvas/internal/kb"
	"attackcanvas/internal/risk"
)

// Markdown renders the scan as a Markdown report (for wikis, tickets, PRs).
func Markdown(d graph.Delta, target, lang string) string {
	tr := i18n.For(lang)
	byType := groupByType(d)
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", fmt.Sprintf(tr("Отчёт AttackCanvas — %s"), target))
	fmt.Fprintf(&b, "_%s · %s_\n\n", scanTime(d).Format("2006-01-02 15:04"), fmt.Sprintf(tr("узлов: %d, связей: %d"), len(d.Nodes), len(d.Edges)))

	b.WriteString(mdHead(tr, "Сводка", "Тип", "Количество"))
	for _, t := range []graph.NodeType{graph.NodeSubdomain, graph.NodeIP, graph.NodePort, graph.NodeService, graph.NodeCVE, graph.NodeFinding, graph.NodeURL} {
		fmt.Fprintf(&b, "| %s | %d |\n", tr(typeNameRU(t)), len(byType[t]))
	}
	b.WriteString("\n")

	if ranked := risk.Rank(d); len(ranked) > 0 {
		if len(ranked) > 10 {
			ranked = ranked[:10]
		}
		b.WriteString(mdHead(tr, "Приоритеты: самые рискованные хосты", "Риск", "Хост", "Крит/выс/сред/низ", "KEV", "Главные проблемы"))
		for _, h := range ranked {
			var top []string
			for i, is := range h.Issues {
				if i == 3 {
					break
				}
				top = append(top, is.Label)
			}
			kev := ""
			if h.KEV > 0 {
				kev = fmt.Sprintf("⚠️ %d", h.KEV)
			}
			fmt.Fprintf(&b, "| %d (%s) | %s | %d/%d/%d/%d | %s | %s |\n", h.Score, tr(sevNameRU(h.Level)), mdCell(h.Host),
				h.Critical, h.High, h.Medium, h.Low, kev, mdCell(strings.Join(top, "; ")))
		}
		b.WriteString("\n")
	}

	var findings, cves []insight.Finding
	for _, f := range insight.Findings(d) {
		if f.Kind == "cve" {
			cves = append(cves, f)
		} else {
			findings = append(findings, f)
		}
	}
	if len(findings) > 0 {
		b.WriteString("## " + tr("Находки") + "\n\n")
		for _, f := range findings {
			fmt.Fprintf(&b, "### [%s] %s\n\n", tr(sevNameRU(f.Severity)), mdCell(f.Label))
			line := func(name, v string) {
				if v != "" {
					fmt.Fprintf(&b, "- **%s:** %s\n", tr(name), mdCell(v))
				}
			}
			line("Статус", tr(statusNameRU(f.Status)))
			line("Описание", f.Description)
			line("Путь", pathText(f.Path))
			line("Как исправить", tr(f.Guide.Fix))
			if refs := references(f); refs != "" {
				b.WriteString("- " + refs + "\n")
			}
			if f.Evidence != "" {
				fmt.Fprintf(&b, "\n%s:\n\n%s\n", tr("Доказательство"), mdFence(f.Evidence))
			}
			b.WriteString("\n")
		}
	}

	if len(cves) > 0 {
		b.WriteString(mdHead(tr, "Уязвимости CVE", "CVE", "Серьёзность", "CVSS", "EPSS", "KEV", "Статус"))
		for _, f := range cves {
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
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", mdCell(f.Label), tr(sevNameRU(f.Severity)), score, epss, kev, tr(statusNameRU(f.Status)))
		}
		b.WriteString("\n")
	}

	if noted := notedNodes(d); len(noted) > 0 {
		b.WriteString(mdHead(tr, "Заметки пентестера", "Элемент", "Теги", "Заметка"))
		for _, n := range noted {
			tags, _ := n.Props["pentester_tags"].(string)
			note, _ := n.Props["pentester_note"].(string)
			fmt.Fprintf(&b, "| %s `%s` | %s | %s |\n", mdCell(n.Label), n.Type, mdCell(tags), mdCell(note))
		}
		b.WriteString("\n")
	}

	writeMDList(&b, tr("Поддомены"), byType[graph.NodeSubdomain])
	writeMDList(&b, tr("Внешние хосты"), byType[graph.KindExternal])
	writeMDList(&b, tr("IP-адреса"), byType[graph.NodeIP])
	return b.String()
}

// mdHead opens a section with a table header.
func mdHead(tr func(string) string, title string, cols ...string) string {
	line, rule := "|", "|"
	for _, c := range cols {
		line += " " + tr(c) + " |"
		rule += "---|"
	}
	return "## " + tr(title) + "\n\n" + line + "\n" + rule + "\n"
}

// mdFence wraps text in a code block that the text itself cannot close.
func mdFence(s string) string {
	fence := "```"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	return fence + "\n" + s + "\n" + fence
}

func writeMDList(b *strings.Builder, title string, nodes []*graph.Node) {
	if len(nodes) == 0 {
		return
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Label < nodes[j].Label })
	fmt.Fprintf(b, "## %s\n\n", title)
	for _, n := range nodes {
		fmt.Fprintf(b, "- `%s`\n", n.Label)
	}
	b.WriteString("\n")
}

// CSV returns a flat findings+CVE CSV, one row per security-relevant item.
func CSV(d graph.Delta, lang string) ([]byte, error) {
	var sb strings.Builder
	w := csv.NewWriter(&sb)
	_ = w.Write([]string{"type", "severity", "id", "title", "cvss", "epss", "kev", "detail", "status", "cwe", "fix"})
	for _, f := range insight.Findings(d) {
		epss, kev, score, id := "", "", "", f.ID
		if f.EPSS > 0 {
			epss = fmt.Sprintf("%.4f", f.EPSS)
		}
		if f.KEV {
			kev = "true"
		}
		if f.CVSS > 0 {
			score = fmt.Sprintf("%.1f", f.CVSS)
		}
		if f.Kind == "cve" {
			id = f.Label
		}
		row := []string{f.Kind, f.Severity, id, f.Label, score, epss, kev, f.Description, f.Status, f.Guide.CWE, i18n.Text(lang, f.Guide.Fix)}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		_ = w.Write(row)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return []byte(sb.String()), nil
}

// csvSafe defuses spreadsheet formulas: titles come from scanned hosts, and a
// cell starting with = + - @ would be executed when the file is opened.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// scoreString formats a CVSS score prop, or "" when there is none (Shodan
// reports CVE ids without scores — fmt.Sprint(nil) printed "<nil>").
func scoreString(props map[string]any) string {
	v, ok := props["score"]
	if !ok || v == nil {
		return ""
	}
	if f, ok := v.(float64); ok && f == 0 {
		return ""
	}
	return fmt.Sprint(v)
}

// affected returns, for every finding/CVE node, a location string for the
// entity it is attached to: the URL for url nodes, the host for host nodes,
// ip:port for services.
func affected(d graph.Delta) map[string]string {
	byID := make(map[string]*graph.Node, len(d.Nodes))
	for _, n := range d.Nodes {
		byID[n.ID] = n
	}
	out := map[string]string{}
	for _, e := range d.Edges {
		if _, done := out[e.Target]; done {
			continue
		}
		src := byID[e.Source]
		if src == nil {
			continue
		}
		key := strings.SplitN(src.ID, ":", 2)
		if len(key) != 2 {
			continue
		}
		switch src.Type {
		case graph.NodeURL, graph.NodeDomain, graph.NodeSubdomain, graph.NodeIP, graph.NodeService, graph.NodeEmail:
			out[e.Target] = key[1]
		}
	}
	return out
}

// SARIF renders findings and CVEs as a SARIF 2.1.0 log so results can be
// ingested by CI/code-scanning dashboards (every result carries a location —
// GitHub code scanning rejects results without one).
func SARIF(d graph.Delta, target string) ([]byte, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription sarifMsg       `json:"shortDescription"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type sarifArtifact struct {
		URI string `json:"uri"`
	}
	type sarifPhysical struct {
		ArtifactLocation sarifArtifact `json:"artifactLocation"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysical `json:"physicalLocation"`
	}
	type sarifSuppress struct {
		Kind          string `json:"kind"`
		Justification string `json:"justification"`
	}
	type sarifResult struct {
		RuleID    string          `json:"ruleId"`
		Level     string          `json:"level"`
		Message   sarifMsg        `json:"message"`
		Locations []sarifLocation `json:"locations"`
		Suppress  []sarifSuppress `json:"suppressions,omitempty"`
	}
	where := affected(d)
	rules := map[string]sarifRule{}
	results := []sarifResult{} // never null: that is not valid SARIF
	// What the user closed stays in the log, but does not raise an alert.
	closed := map[string]string{}
	for _, f := range insight.Findings(d) {
		if !f.Open() {
			closed[f.ID] = f.Status
		}
	}
	add := func(ruleID, name, level, text, nodeID string, props map[string]any) {
		if _, ok := rules[ruleID]; !ok {
			rules[ruleID] = sarifRule{ID: ruleID, Name: ruleID, ShortDescription: sarifMsg{Text: name}, Properties: props}
		}
		loc := where[nodeID]
		if loc == "" {
			loc = target
		}
		if loc == "" {
			loc = "unknown"
		}
		res := sarifResult{RuleID: ruleID, Level: level, Message: sarifMsg{Text: text},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: loc}}}}}
		if st := closed[nodeID]; st != "" {
			res.Suppress = []sarifSuppress{{Kind: "external", Justification: st}}
		}
		results = append(results, res)
	}
	for _, n := range d.Nodes {
		switch n.Type {
		case graph.NodeFinding:
			sev, _ := n.Props["severity"].(string)
			desc, _ := n.Props["description"].(string)
			add(kb.Kind(n.ID), n.Label, sarifLevel(sev), n.Label+": "+desc, n.ID, nil)
		case graph.NodeCVE:
			sev, _ := n.Props["severity"].(string)
			summary, _ := n.Props["summary"].(string)
			var props map[string]any
			if s := scoreString(n.Props); s != "" {
				props = map[string]any{"security-severity": s} // GitHub severity ranking
			}
			add(n.Label, n.Label, sarifLevel(sev), n.Label+": "+summary, n.ID, props)
		}
	}
	ruleList := make([]sarifRule, 0, len(rules))
	for _, r := range rules {
		ruleList = append(ruleList, r)
	}
	sort.Slice(ruleList, func(i, j int) bool { return ruleList[i].ID < ruleList[j].ID })

	doc := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "AttackCanvas",
				"informationUri": "https://github.com/voidsecurity404/AttackCanvas",
				"rules":          ruleList,
			}},
			"results": results,
			"properties": map[string]any{
				"target":  target,
				"scanned": scanTime(d).UTC().Format(time.RFC3339),
			},
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func groupByType(d graph.Delta) map[graph.NodeType][]*graph.Node {
	m := map[graph.NodeType][]*graph.Node{}
	for _, n := range d.Nodes {
		m[n.Kind()] = append(m[n.Kind()], n)
	}
	return m
}

// mdCell makes a string safe for a single Markdown table cell.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
	return strings.TrimSpace(s)
}

// scanTime is when the scan was made; now for a graph that does not say.
func scanTime(d graph.Delta) time.Time {
	if d.ScannedAt > 0 {
		return time.UnixMilli(d.ScannedAt)
	}
	return time.Now()
}
