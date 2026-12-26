package recon

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// DNSPolicySource reads the DNS policies that protect mail and certificates:
// DKIM keys (common selectors), MTA-STS and CAA. Passive: DNS queries only.
//
// "DKIM is missing" is never reported: selectors cannot be enumerated, so not
// finding one among the common names proves nothing.
type DNSPolicySource struct {
	// Test hooks; nil = real DNS.
	txt func(ctx context.Context, name string) ([]string, error)
	mx  func(ctx context.Context, name string) (bool, error)
	caa func(ctx context.Context, name string) ([]string, error)
}

func (DNSPolicySource) Name() string                  { return "dns-policy" }
func (DNSPolicySource) Stage() core.Stage             { return core.StageDiscovery }
func (DNSPolicySource) Applicable(t core.Target) bool { return t.Domain != "" }

var dkimSelectors = []string{
	"default", "dkim", "mail", "email", "smtp", "google", "selector1", "selector2", "k1", "k2", "k3",
	"s1", "s2", "sig1", "mandrill", "mxvault", "zoho", "protonmail", "protonmail2", "protonmail3",
	"fm1", "fm2", "fm3", "pm", "amazonses", "sendgrid", "mailjet", "everlytickey1",
}

func (s DNSPolicySource) Run(ctx context.Context, c *core.Collector) error {
	if s.txt == nil {
		s.txt = resolver.LookupTXT
	}
	if s.mx == nil {
		s.mx = hasMX
	}
	if s.caa == nil {
		s.caa = lookupCAA
	}
	domain := c.Target.Domain
	domID := graph.NodeID(graph.NodeDomain, domain)
	props := map[string]any{}

	// --- DKIM ---
	type key struct {
		selector string
		bits     int
	}
	var mu sync.Mutex
	var keys []key
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, sel := range dkimSelectors {
		wg.Add(1)
		sem <- struct{}{}
		go func(sel string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer core.Recover(c)
			recs, err := s.txt(ctx, sel+"._domainkey."+domain)
			if err != nil {
				return
			}
			for _, r := range recs {
				if bits, ok := dkimKeyBits(r); ok {
					mu.Lock()
					keys = append(keys, key{sel, bits})
					mu.Unlock()
					return
				}
			}
		}(sel)
	}
	wg.Wait()
	sort.Slice(keys, func(i, j int) bool { return keys[i].selector < keys[j].selector })
	// A wildcard TXT record answers for every selector: then none is real.
	if len(keys) == len(dkimSelectors) {
		keys = nil
	}
	var found []string
	for _, k := range keys {
		found = append(found, k.selector)
		if k.bits > 0 && k.bits < 2048 {
			sev := "low"
			if k.bits < 1024 {
				sev = "high" // factorable: anyone can sign mail as the domain
			}
			c.Finding(sev, "dkim-weak:"+k.selector+"."+domain, "Короткий ключ DKIM: "+k.selector,
				"Длина ключа RSA — "+strconv.Itoa(k.bits)+" бит. Рекомендуется не менее 2048.", domID)
			c.Evidence("dkim-weak:"+k.selector+"."+domain, k.selector+"._domainkey."+domain+" TXT, RSA "+strconv.Itoa(k.bits))
		}
	}
	if len(found) > 0 {
		props["dkim_selectors"] = found
	}

	// --- MTA-STS: only meaningful for a domain that receives mail ---
	if mail, err := s.mx(ctx, domain); err == nil && mail {
		recs, err := s.txt(ctx, "_mta-sts."+domain)
		switch {
		case err != nil && !isNotFound(err): // lookup failed: unknown, not "missing"
		case hasPrefixFold(recs, "v=STSv1"):
			props["mta_sts"] = true
		default:
			c.Finding("info", "mta-sts-missing:"+domain, "Нет политики MTA-STS",
				"Почтовые серверы могут доставлять письма этому домену без шифрования, если TLS подавлен атакующим.", domID)
		}
	}

	// --- CAA: inherited from parent names (RFC 8659) ---
	issuers, err := s.lookupCAATree(ctx, domain)
	switch {
	case err != nil:
		c.Log(core.LogWarn, "запрос CAA не удался, проверка пропущена: "+err.Error())
	case len(issuers) > 0:
		props["caa"] = issuers
	default:
		c.Finding("info", "caa-missing:"+domain, "Нет записи CAA",
			"Любой центр сертификации может выпустить сертификат для этого домена.", domID)
	}

	if len(props) > 0 {
		c.Node(graph.NodeDomain, domain, domain, props)
	}
	c.Flush()
	return nil
}

func (s DNSPolicySource) lookupCAATree(ctx context.Context, domain string) ([]string, error) {
	org := orgDomain(domain)
	for name := domain; ; {
		recs, err := s.caa(ctx, name)
		if err != nil || len(recs) > 0 {
			return recs, err
		}
		_, parent, ok := strings.Cut(name, ".")
		if name == org || !ok {
			return nil, nil
		}
		name = parent
	}
}

// dkimKeyBits parses a DKIM record. ok=false: not a usable DKIM key (including
// a revoked one, "p="). bits is 0 for non-RSA keys such as Ed25519.
func dkimKeyBits(record string) (bits int, ok bool) {
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		if k, v, found := strings.Cut(part, "="); found {
			tags[strings.ToLower(strings.TrimSpace(k))] = strings.Join(strings.Fields(v), "")
		}
	}
	if v, has := tags["v"]; has && !strings.EqualFold(v, "DKIM1") {
		return 0, false
	}
	if tags["p"] == "" {
		return 0, false
	}
	der, err := base64.StdEncoding.DecodeString(tags["p"])
	if err != nil {
		return 0, false
	}
	if k := tags["k"]; k != "" && !strings.EqualFold(k, "rsa") {
		return 0, true
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		if rk, isRSA := pub.(*rsa.PublicKey); isRSA {
			return rk.N.BitLen(), true
		}
		return 0, true
	}
	if rk, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return rk.N.BitLen(), true
	}
	return 0, false
}

func hasPrefixFold(recs []string, prefix string) bool {
	for _, r := range recs {
		r = strings.TrimSpace(r)
		if len(r) >= len(prefix) && strings.EqualFold(r[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

func hasMX(ctx context.Context, domain string) (bool, error) {
	mxs, err := resolver.LookupMX(ctx, fqdn(domain))
	if err != nil && !isNotFound(err) {
		return false, err
	}
	for _, mx := range mxs {
		if strings.TrimSuffix(mx.Host, ".") != "" {
			return true, nil
		}
	}
	return false, nil
}

// lookupCAA asks the system's resolvers (net.Resolver has no CAA lookup).
func lookupCAA(ctx context.Context, name string) ([]string, error) {
	servers := []string{"1.1.1.1:53", "8.8.8.8:53"} // no resolv.conf (Windows)
	if conf, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(conf.Servers) > 0 {
		servers = nil
		for _, s := range conf.Servers {
			servers = append(servers, net.JoinHostPort(s, conf.Port))
		}
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeCAA)
	m.SetEdns0(1232, false)
	var last error
	for _, srv := range servers {
		cl := &dns.Client{Timeout: 4 * time.Second}
		r, _, err := cl.ExchangeContext(ctx, m, srv)
		if err == nil && r.Truncated {
			cl.Net = "tcp"
			r, _, err = cl.ExchangeContext(ctx, m, srv)
		}
		if err != nil {
			last = err
			continue
		}
		if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
			last = &net.DNSError{Err: dns.RcodeToString[r.Rcode], Name: name, Server: srv}
			continue
		}
		var out []string
		for _, rr := range r.Answer {
			if caa, ok := rr.(*dns.CAA); ok {
				out = append(out, caa.Tag+" "+caa.Value)
			}
		}
		return out, nil
	}
	return nil, last
}
