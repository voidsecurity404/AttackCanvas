package core

import (
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Scope decides which hosts active (intrusive) sources are allowed to probe.
//
// Passive OSINT runs against anything; but active probing (nmap, http probe,
// fuzzing, zone transfer, takeover checks…) must stay on authorized assets.
// Reverse-IP, shared hosting and certificate SANs routinely surface hostnames
// that belong to OTHER organisations — scanning those would be unauthorized.
//
// The model is: hostnames are allowed only when they fall under an in-scope
// registrable domain; an IP is allowed only when it is the target itself or
// inside an extra CIDR. IPs that an in-scope NAME resolves to are admitted by the
// Collector (see Collector.MarkResolved) — so the MX/NS/CNAME servers of a
// domain, which belong to other organisations, are never probed even though
// discovery resolves them. A zero Scope (strict == false) allows everything.
type Scope struct {
	strict   bool
	targetIP net.IP       // the scan target when it is an IP
	domains  []string     // in-scope registrable domains, lower-case (e.g. "example.com")
	nets     []*net.IPNet // in-scope CIDRs from ExtraScope

	// Exclusions ("!host" / "!CIDR" in extras) win over every allow rule: a
	// bug-bounty programme typically puts the domain in scope but lists hosts
	// that must never be touched (status pages, third-party SaaS, prod DB…).
	exHosts []string     // exact host or ".suffix" (from "!*.x.example.com")
	exNets  []*net.IPNet // excluded CIDRs / IPs
}

// NewScope builds a Scope for a target. extras may contain additional hosts
// ("partner.org", "*.lab.other.net"), IPs and CIDRs ("10.0.0.0/8") that should
// also be treated as in scope. The target opens its whole registrable domain;
// an extra host opens only itself and the names below it, because a permission
// for "api.partner.org" says nothing about the rest of partner.org.
func NewScope(t Target, strict bool, extras []string) Scope {
	s := Scope{strict: strict}
	addDomain := func(d string) {
		d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
		if d == "" {
			return
		}
		for _, existing := range s.domains {
			if existing == d {
				return
			}
		}
		s.domains = append(s.domains, d)
	}
	if t.Domain != "" {
		if reg, err := publicsuffix.EffectiveTLDPlusOne(t.Domain); err == nil {
			addDomain(reg)
		} else {
			addDomain(t.Domain)
		}
	}
	if t.IP != "" {
		s.targetIP = net.ParseIP(t.IP)
	}
	for _, e := range extras {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.HasPrefix(e, "!") {
			s.addExclusion(strings.TrimSpace(e[1:]))
			continue
		}
		if _, ipnet, err := net.ParseCIDR(e); err == nil {
			s.nets = append(s.nets, ipnet)
			continue
		}
		if ip := net.ParseIP(strings.Trim(e, "[]")); ip != nil {
			s.nets = append(s.nets, singleIP(ip))
			continue
		}
		addDomain(strings.TrimPrefix(e, "*."))
	}
	return s
}

// singleIP is the network that holds exactly one address.
func singleIP(ip net.IP) *net.IPNet {
	bits := 128
	if v4 := ip.To4(); v4 != nil {
		ip, bits = v4, 32
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
}

func (s *Scope) addExclusion(e string) {
	e = strings.ToLower(strings.TrimSuffix(e, "."))
	if e == "" {
		return
	}
	if _, ipnet, err := net.ParseCIDR(e); err == nil {
		s.exNets = append(s.exNets, ipnet)
		return
	}
	if ip := net.ParseIP(strings.Trim(e, "[]")); ip != nil {
		s.exNets = append(s.exNets, singleIP(ip))
		return
	}
	if strings.HasPrefix(e, "*.") {
		e = e[1:] // ".x.example.com": every host below it
	}
	s.exHosts = append(s.exHosts, e)
}

// Excluded reports whether host matches an explicit "!…" exclusion.
func (s Scope) Excluded(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range s.exNets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, e := range s.exHosts {
		if strings.HasPrefix(e, ".") {
			if strings.HasSuffix(host, e) {
				return true
			}
		} else if host == e {
			return true
		}
	}
	return false
}

// Strict reports whether the scope guard is enforced.
func (s Scope) Strict() bool { return s.strict }

// Allows reports whether an active source may probe the given host (a hostname
// or an IP literal) by the static rules alone. Collector.InScope additionally
// admits IPs resolved from in-scope names during the scan.
func (s Scope) Allows(host string) bool {
	if !s.strict {
		return true
	}
	host = strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(host), "[]")))
	host = strings.TrimSuffix(host, ".")
	if host == "" || s.Excluded(host) {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if s.targetIP != nil && s.targetIP.Equal(ip) {
			return true
		}
		for _, n := range s.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range s.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// OwnName reports whether a hostname belongs to the target or to an extra
// in-scope domain. Unlike Allows it ignores strictness and exclusions: an
// excluded host must not be probed, but it is still the target's own.
func (s Scope) OwnName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, d := range s.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
