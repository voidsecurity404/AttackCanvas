// Package demo holds a made-up scan of a made-up company, so anyone can see
// what the program does without scanning anything. Names use the reserved
// .example TLD and documentation IP ranges (RFC 2606, 5737): they cannot
// belong to anybody. The CVEs are real; the company is not.
package demo

import (
	"time"

	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// Target is the scanned domain of the sample scan.
const Target = "acme-demo.example"

// scannedAt is fixed, so the demo is the same every time.
var scannedAt = time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)

type builder struct{ c *core.Collector }

func (b builder) host(name, ip, via string) string {
	id := b.c.Node(graph.NodeSubdomain, name, name, map[string]any{"via": via})
	b.c.Edge(b.c.HostID(Target), id, "subdomain")
	if ip != "" {
		b.c.Edge(id, b.c.Node(graph.NodeIP, ip, ip, nil), "resolves_to")
	}
	return id
}

func (b builder) service(ip, port, name, product, version string) string {
	pID := b.c.Node(graph.NodePort, ip+":"+port+"/tcp", port+"/tcp", map[string]any{"port": port, "proto": "tcp", "service": name})
	b.c.Edge(b.c.HostID(ip), pID, "has_port")
	sID := b.c.Node(graph.NodeService, ip+":"+port, name+" "+product+" "+version, map[string]any{
		"name": name, "product": product, "version": version, "ip": ip, "port": port,
	})
	b.c.Edge(pID, sID, "runs_service")
	return sID
}

func (b builder) url(from, u, label string, status int, tech ...string) string {
	id := b.c.Node(graph.NodeURL, u, label, map[string]any{"status": status, "source": "http"})
	b.c.Edge(from, id, "http")
	for _, t := range tech {
		b.c.Edge(id, b.c.Node(graph.NodeTech, t, t, nil), "has_technology")
	}
	return id
}

func (b builder) cve(service, id, sev string, score, epss float64, kev bool, summary string) {
	p := map[string]any{"severity": sev, "score": score, "epss": epss, "summary": summary, "url": "https://nvd.nist.gov/vuln/detail/" + id}
	if kev {
		p["known_exploited"] = true
	}
	b.c.Edge(service, b.c.Node(graph.NodeCVE, id, id, p), "has_cve")
}

// Scan returns the sample scan and its per-source timings.
func Scan() (graph.Delta, []core.SourceTiming) {
	t := core.ParseTarget(Target)
	g := graph.New()
	c := core.NewCollector(t, g, nil)
	c.SetScope(core.NewScope(t, true, nil))
	b := builder{c}

	root := c.Node(graph.NodeDomain, Target, Target, map[string]any{
		"root": true, "registered": "2014-03-02T00:00:00Z", "expires": "2027-03-02T00:00:00Z",
		"txt": []string{"v=spf1 include:_spf.mail.example ~all"}, "dkim_selectors": []string{"selector1"},
	})
	c.Edge(root, c.Node(graph.NodeIP, "192.0.2.10", "192.0.2.10", nil), "resolves_to")
	c.Edge(root, c.Node(graph.NodeWhois, "Example Registrar", "Example Registrar", nil), "registrar")
	for _, ns := range []string{"ns1.dns-provider.example", "ns2.dns-provider.example"} {
		c.Edge(root, c.Node(graph.NodeSubdomain, ns, ns, map[string]any{"via": "ns"}), "ns")
	}
	c.Edge(root, c.Node(graph.NodeSubdomain, "mx.mail.example", "mx.mail.example", map[string]any{"via": "mx"}), "mx")

	www := b.host("www."+Target, "192.0.2.10", "crt.sh")
	api := b.host("api."+Target, "192.0.2.20", "crt.sh")
	dev := b.host("dev."+Target, "192.0.2.30", "bruteforce")
	jenkins := b.host("jenkins."+Target, "192.0.2.30", "permutation")
	shop := b.host("shop."+Target, "198.51.100.7", "urlscan")
	status := b.host("status."+Target, "", "crt.sh")
	b.host("vpn."+Target, "203.0.113.5", "bruteforce")
	b.host("mail."+Target, "203.0.113.6", "bruteforce")
	b.host("legacy."+Target, "", "wayback")
	asn := c.Node(graph.NodeASN, "AS64500", "AS64500 ACME-DEMO", map[string]any{"country": "ZZ"})
	for _, ip := range []string{"192.0.2.10", "192.0.2.20", "192.0.2.30"} {
		c.Edge(c.HostID(ip), asn, "belongs_to_asn")
	}

	nginx := b.service("192.0.2.10", "443", "https", "nginx", "1.18.0")
	b.service("192.0.2.10", "80", "http", "nginx", "1.18.0")
	log4j := b.service("192.0.2.20", "8080", "http", "Apache Log4j", "2.14.1")
	b.service("192.0.2.20", "443", "https", "nginx", "1.27.3")
	ssh := b.service("192.0.2.30", "22", "ssh", "OpenSSH", "9.2p1")
	b.service("192.0.2.30", "6379", "redis", "Redis", "5.0.7")
	b.service("192.0.2.30", "8443", "https", "Jenkins", "2.440")
	b.service("203.0.113.5", "443", "https", "OpenVPN Access Server", "2.11")
	b.service("203.0.113.6", "25", "smtp", "Postfix", "3.7")

	b.cve(log4j, "CVE-2021-44228", "critical", 10.0, 0.94, true,
		"Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints, allowing remote code execution (Log4Shell).")
	b.cve(log4j, "CVE-2021-45046", "critical", 9.0, 0.94, true,
		"The fix for CVE-2021-44228 in Apache Log4j 2.15.0 was incomplete in certain non-default configurations.")
	b.cve(ssh, "CVE-2024-6387", "high", 8.1, 0.45, false,
		"A signal handler race condition in OpenSSH's server (sshd), known as regreSSHion, may lead to unauthenticated remote code execution.")
	b.cve(nginx, "CVE-2021-23017", "high", 7.7, 0.55, false,
		"A security issue in nginx resolver allows an attacker able to forge UDP packets from the DNS server to cause a 1-byte memory overwrite.")

	home := b.url(www, "https://www."+Target, "https://www."+Target, 200, "nginx", "React")
	b.url(root, "https://"+Target, "https://"+Target, 301, "nginx")
	apiURL := b.url(api, "https://api."+Target, "https://api."+Target, 401, "nginx", "Spring Boot")
	devURL := b.url(dev, "https://dev."+Target, "https://dev."+Target, 200, "Laravel", "PHP")
	b.url(jenkins, "https://jenkins."+Target+":8443", "https://jenkins."+Target+":8443", 403, "Jenkins")
	shopURL := b.url(shop, "https://shop."+Target, "https://shop."+Target, 200, "Cloudflare", "WordPress")
	c.Node(graph.NodeSubdomain, "shop."+Target, "", map[string]any{"cdn": "Cloudflare"})
	for _, p := range []struct {
		from, base, path string
		status           int
	}{
		{home, "https://www." + Target, "/robots.txt", 200}, {home, "https://www." + Target, "/login", 200},
		{home, "https://www." + Target, "/admin", 403}, {apiURL, "https://api." + Target, "/v1/users", 401},
		{apiURL, "https://api." + Target, "/v1/export", 500}, {devURL, "https://dev." + Target, "/.env", 200},
		{devURL, "https://dev." + Target, "/uploads/", 200}, {shopURL, "https://shop." + Target, "/wp-login.php", 200},
	} {
		c.Edge(p.from, c.Node(graph.NodeURL, p.base+p.path, p.path, map[string]any{"status": p.status, "source": "fuzz"}), "path")
	}
	js := c.Node(graph.NodeURL, "https://www."+Target+"/static/app.js", "/static/app.js", map[string]any{"status": 200, "source": "script"})
	c.Edge(www, js, "script")
	for _, p := range []struct{ name, kind string }{{"next", "redirect"}, {"file", "lfi/path"}, {"order_id", "idor, sqli"}} {
		c.Edge(shop, c.Node(graph.NodeParam, "shop."+Target+":"+p.name, p.name, map[string]any{"candidate": p.kind}), "param")
	}
	c.Edge(home, c.Node(graph.NodeEmail, "security@"+Target, "security@"+Target, nil), "mentions")
	cert := c.Node(graph.NodeCert, "demo-cert", "*."+Target, map[string]any{"issuer": "Example CA", "not_after": "2026-02-01"})
	c.Edge(www, cert, "issued_cert")

	// Findings: the same titles, texts and evidence the real sources produce.
	add := func(sev, key, title, desc, on, evidence string) {
		c.Finding(sev, key, title, desc, on)
		c.Evidence(key, evidence)
	}
	devBase, apiBase := "https://dev."+Target, "https://api."+Target
	add("critical", "env-exposed:"+devBase, "Открыт файл .env",
		devBase+"/.env открыт — могут быть раскрыты секретные ключи и пароли.", devURL,
		"GET "+devBase+"/.env\n\nHTTP 200\nServer: nginx\nContent-Type: application/octet-stream\n\nAPP_KEY=***\nDB_HOST=***\nDB_PASSWORD=***\nAWS_SECRET_ACCESS_KEY=***")
	add("high", "git-exposed:"+devBase, "Открыт репозиторий .git",
		devBase+"/.git/ открыт — можно скачать исходный код и историю (git-dumper).", devURL,
		"GET "+devBase+"/.git/HEAD\n\nHTTP 200\n\nref: refs/heads/main")
	add("high", "cors:"+apiBase, "CORS настроен неверно (Origin отражается + credentials)",
		"Сервер отражает любой Origin и разрешает credentials — возможна кража данных через другой сайт.", apiURL,
		"GET "+apiBase+"\nOrigin: https://attackcanvas-test.example\n\nHTTP 401\nAccess-Control-Allow-Origin: https://attackcanvas-test.example\nAccess-Control-Allow-Credentials: true")
	add("high", "takeover:status."+Target, "Возможен захват поддомена: status."+Target,
		"CNAME указывает на GitHub Pages, но ресурс, похоже, никому не принадлежит — его можно захватить.", status, "")
	add("medium", "sourcemap:https://www."+Target+"/static/app.js.map", "Доступна карта исходного кода: /static/app.js.map",
		"Файл содержит исходный код целиком: файлов 148.", js,
		"GET https://www."+Target+"/static/app.js.map\nHTTP 200\n\nsources: 148")
	add("medium", "cert-expiring:www."+Target, "TLS-сертификат скоро истечёт: www."+Target,
		"Сертификат истечёт через 17 дн. (2026-02-01).", www, "")
	add("medium", "dmarc-missing:"+Target, "Нет записи DMARC",
		"Политики DMARC нет — защита от поддельных писем слабая.", root, "")
	add("low", "dirlisting:"+devBase, "Открыт листинг каталога (directory listing)",
		devBase+" показывает список файлов — autoindex нужно отключить.", devURL,
		"GET "+devBase+"/\n\nHTTP 200\n\n<title>Index of /")
	add("info", "caa-missing:"+Target, "Нет записи CAA",
		"Любой центр сертификации может выпустить сертификат для этого домена.", root, "")

	d := g.Snapshot()
	d.ScannedAt = scannedAt.UnixMilli()
	return d, timings()
}

func timings() []core.SourceTiming {
	var out []core.SourceTiming
	for i, s := range []struct {
		name, stage string
		ms          int64
		n           int
	}{
		{"dns", "Discovery", 310, 6}, {"crt.sh", "Discovery", 4200, 3}, {"subdomain-brute", "Discovery", 18400, 3},
		{"dns-policy", "Discovery", 900, 1}, {"dns-resolve", "Resolve", 700, 5}, {"nmap", "Probe", 41200, 18},
		{"http-probe", "Probe", 3900, 14}, {"fuzz", "Enrich", 62100, 8}, {"webchecks", "Enrich", 5200, 4},
		{"js-analyze", "Enrich", 1400, 2}, {"tls", "Enrich", 2600, 1}, {"cve", "Enrich", 3100, 4}, {"params", "Post", 40, 3},
	} {
		out = append(out, core.SourceTiming{
			Name: s.name, Stage: s.stage, Status: "done", DurationMs: s.ms, Nodes: s.n, Edges: s.n,
			StartedAt: scannedAt.UnixMilli() + int64(i)*1000,
		})
	}
	return out
}
