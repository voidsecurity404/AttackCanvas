// Package config loads and persists user settings (API keys, paths) under the
// XDG config directory. Missing keys simply disable the sources that need them.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"attackcanvas/internal/appdir"
)

// Config holds all user-configurable settings.
type Config struct {
	// API keys for reverse-IP / passive DNS sources. Empty = source skipped.
	SecurityTrailsKey string `json:"securitytrails_key"`
	VirusTotalKey     string `json:"virustotal_key"`
	NVDKey            string `json:"nvd_key"` // optional, raises NVD rate limit

	// Scan behaviour.
	NmapArgs           string `json:"nmap_args"` // extra nmap flags; sane default if empty
	HTTPUserAgent      string `json:"http_user_agent"`
	MaxConcurrent      int    `json:"max_concurrent"`       // worker pool size
	FuzzEnabled        bool   `json:"fuzz_enabled"`         // content/path fuzzing of live web hosts
	FuzzWordlist       string `json:"fuzz_wordlist"`        // builtin name (common|raft-directories|raft-files|combo) or a file path
	FuzzRecursion      bool   `json:"fuzz_recursion"`       // fuzz inside discovered directories too (ffuf -recursion)
	FuzzRecursionDepth int    `json:"fuzz_recursion_depth"` // how many directory levels deep to recurse (default 2)
	Crawl              bool   `json:"crawl"`                // follow links and form targets of live web roots to discover pages and parameters
	CrawlDepth         int    `json:"crawl_depth"`          // how many link levels deep the crawler follows (default 2)
	CrawlMaxURLs       int    `json:"crawl_max_urls"`       // the most pages the crawler will fetch per scan (default 200)

	SubdomainBruteforce   bool `json:"subdomain_bruteforce"`   // DNS brute-force of common subdomains
	SubdomainPermutations bool `json:"subdomain_permutations"` // resolve variations of found subdomains (api → api-dev)
	ZoneTransfer          bool `json:"zone_transfer"`          // attempt AXFR against name servers (active)

	// StatusCodes controls which HTTP status codes are recorded (http probe + fuzz).
	// Comma-separated list of exact codes (200), ranges (200-299) or classes
	// (2xx,3xx,4xx,5xx). Empty = show all. Default excludes 404.
	StatusCodes string `json:"status_codes"`

	// Safety / scope.
	ScanTimeoutMin   int      `json:"scan_timeout_min"`    // overall scan budget in minutes; 0 = no limit
	ScopeStrict      bool     `json:"scope_strict"`        // active probing only against in-scope hosts
	ExtraScope       []string `json:"extra_scope"`         // extra in-scope domains / CIDRs
	RateLimitPerHost int      `json:"rate_limit_per_host"` // max requests/sec per host for fuzz/brute; 0 = internal default
	RequestHeaders   []string `json:"request_headers"`     // extra request headers ("Name: value"), e.g. a session Cookie, for scanning authenticated areas

	// OriginIPs maps a target hostname (lowercase) to the IP its traffic should
	// be sent to, bypassing a CDN/WAF (e.g. Cloudflare) so the scan reaches the
	// origin directly. The Host header and TLS SNI keep the original name, so
	// the origin serves the right vhost. Authorized targets only — a reachable
	// origin behind a CDN is itself a finding worth reporting.
	OriginIPs map[string]string `json:"origin_ips"`

	// Automatic form login: when LoginURL and credentials are set, the scanner
	// logs in first and carries the resulting session cookie through the scan.
	LoginURL       string `json:"login_url"`        // URL of the login form (GET fetches it, POST submits it)
	LoginUsername  string `json:"login_username"`   // username/email value to submit
	LoginPassword  string `json:"login_password"`   // password value to submit
	LoginUserField string `json:"login_user_field"` // username field name (default: autodetected, else "username")
	LoginPassField string `json:"login_pass_field"` // password field name (default: autodetected, else "password")
	LoginUsername2 string `json:"login_username2"`  // second account's username, for two-user IDOR / object-level access testing
	LoginPassword2 string `json:"login_password2"`  // second account's password (reuses LoginURL and the field names above)

	// Optional API keys (empty = source skipped, same as SecurityTrails/VirusTotal).
	ShodanKey    string `json:"shodan_key"`
	CensysID     string `json:"censys_id"`     // Censys Search API v2 API ID
	CensysSecret string `json:"censys_secret"` // Censys Search API v2 secret
	HIBPKey      string `json:"hibp_key"`      // HaveIBeenPwned
	GitHubToken  string `json:"github_token"`  // GitHub code search (leaked-secret dorking)
	URLScanKey   string `json:"urlscan_key"`   // urlscan.io (optional: keyless works with a lower limit)
	OTXKey       string `json:"otx_key"`       // AlienVault OTX (free key; passive DNS needs it since 2024)

	// Intercepting proxy (Burp / ZAP) for "send to proxy", e.g. http://127.0.0.1:8080.
	ProxyURL string `json:"proxy_url"`

	// Optional AI summary. Off by default; each summary is confirmed separately.
	AIProvider string `json:"ai_provider"` // "" = off | claude | local (Ollama)
	AIKey      string `json:"ai_key"`      // Claude API key; empty = the environment's credentials
	AIModel    string `json:"ai_model"`    // empty = the default Claude model
	AILocalURL string `json:"ai_local_url"`

	// External-tool integrations (run only when the binary is on PATH).
	// Notifications + continuous monitoring.
	TelegramToken  string `json:"telegram_token"`
	TelegramChatID string `json:"telegram_chat_id"`
	WebhookURL     string `json:"webhook_url"`

	BuiltinChecks bool   `json:"builtin_checks"` // in-process template checks (no external tool)
	Screenshots   bool   `json:"screenshots"`    // capture screenshots of live web hosts (Firefox/Chromium)
	FaviconHash   bool   `json:"favicon_hash"`   // compute shodan-style mmh3 favicon hash
	Language      string `json:"language"`       // language of notifications: "ru" or "en"; the web page sets it
	JARM          bool   `json:"jarm"`           // JARM fingerprint of TLS servers (10 handshakes per endpoint)
	Nuclei        bool   `json:"nuclei"`         // ALSO run external ProjectDiscovery nuclei, if installed
	BucketChecks  bool   `json:"bucket_checks"`  // look for the target's S3/GCS/Azure buckets (active, needs consent)
	VulnScan      bool   `json:"vuln_scan"`      // active injection testing of parameters/forms (SQLi, XSS, LFI, redirect, SSTI, CRLF, cmd injection)
}

// Default returns a config with safe defaults for first run.
func Default() Config {
	return Config{
		NmapArgs:           "-sV -T4 --top-ports 1000",
		HTTPUserAgent:      "AttackCanvas/0.1 (+recon)",
		MaxConcurrent:      16,
		FuzzEnabled:        true,
		FuzzWordlist:       "common",
		FuzzRecursion:      true,
		FuzzRecursionDepth: 2,
		Crawl:              true,
		CrawlDepth:         2,
		CrawlMaxURLs:       200,

		SubdomainBruteforce:   true,
		SubdomainPermutations: true,
		ZoneTransfer:          true,
		StatusCodes:           "2xx,3xx,401,403,405,5xx",

		ScanTimeoutMin:   30,
		ScopeStrict:      true, // fail-safe: never actively probe out-of-scope hosts
		RateLimitPerHost: 0,

		// In-app capabilities — on by default, need nothing installed.
		BuiltinChecks: true,
		Screenshots:   true,
		FaviconHash:   true,
		JARM:          true,
		BucketChecks:  true,
		VulnScan:      true,
	}
}

// maxConcurrentCap bounds the worker pool. Some sources multiply it (DNS
// brute-force uses ×8), so an unbounded value from the settings form could
// spawn hundreds of thousands of goroutines/sockets.
const maxConcurrentCap = 256

// Normalize trims and clamps user-supplied values so a sloppy settings form or
// hand-edited file can never produce a broken scan configuration.
func (c *Config) Normalize() {
	d := Default()
	trim := func(p *string) { *p = strings.TrimSpace(*p) }
	for _, p := range []*string{
		&c.SecurityTrailsKey, &c.VirusTotalKey, &c.NVDKey, &c.NmapArgs, &c.HTTPUserAgent,
		&c.FuzzWordlist, &c.StatusCodes, &c.ShodanKey, &c.CensysID, &c.CensysSecret,
		&c.HIBPKey, &c.GitHubToken, &c.URLScanKey, &c.OTXKey, &c.TelegramToken, &c.TelegramChatID, &c.WebhookURL, &c.ProxyURL,
		&c.AIProvider, &c.AIKey, &c.AIModel, &c.AILocalURL,
		&c.LoginURL, &c.LoginUsername, &c.LoginUserField, &c.LoginPassField, &c.LoginUsername2,
	} {
		trim(p)
	}
	c.NmapArgs = strings.Join(strings.Fields(c.NmapArgs), " ")
	if c.HTTPUserAgent == "" || c.HTTPUserAgent == "osint-forge/0.1 (+recon)" { // the default before the rename
		c.HTTPUserAgent = d.HTTPUserAgent
	}
	if c.FuzzWordlist == "" {
		c.FuzzWordlist = d.FuzzWordlist
	}
	switch {
	case c.MaxConcurrent <= 0:
		c.MaxConcurrent = d.MaxConcurrent
	case c.MaxConcurrent > maxConcurrentCap:
		c.MaxConcurrent = maxConcurrentCap
	}
	if c.ScanTimeoutMin < 0 {
		c.ScanTimeoutMin = 0
	}
	if c.RateLimitPerHost < 0 {
		c.RateLimitPerHost = 0
	}
	switch {
	case c.FuzzRecursionDepth <= 0:
		c.FuzzRecursionDepth = d.FuzzRecursionDepth
	case c.FuzzRecursionDepth > 4:
		c.FuzzRecursionDepth = 4 // deeper than this is rarely useful and costly
	}
	switch {
	case c.CrawlDepth <= 0:
		c.CrawlDepth = d.CrawlDepth
	case c.CrawlDepth > 5:
		c.CrawlDepth = 5 // deeper crawls explode in size for little extra coverage
	}
	switch {
	case c.CrawlMaxURLs <= 0:
		c.CrawlMaxURLs = d.CrawlMaxURLs
	case c.CrawlMaxURLs > 5000:
		c.CrawlMaxURLs = 5000 // a hard ceiling so a crawl can never run away
	}
	seen := map[string]bool{}
	scope := make([]string, 0, len(c.ExtraScope))
	for _, e := range c.ExtraScope {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		scope = append(scope, e)
	}
	c.ExtraScope = scope
}

// Dir returns the config directory, creating it if needed.
func Dir() (string, error) {
	return appdir.Config()
}

func path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

// Load reads the config file, falling back to defaults when it is absent.
func Load() (Config, error) {
	cfg := Default()
	p, err := path()
	if err != nil {
		return cfg, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	// Overlay stored values onto defaults so new fields keep their defaults.
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, err
	}
	// Migration: in-app features are default-ON, but a config file written before
	// a feature existed has no key for it, which JSON decodes as false. When the
	// key is absent, keep the Default() value instead of silently disabling it.
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) == nil {
		d := Default()
		if _, ok := raw["builtin_checks"]; !ok {
			cfg.BuiltinChecks = d.BuiltinChecks
		}
		if _, ok := raw["screenshots"]; !ok {
			cfg.Screenshots = d.Screenshots
		}
		if _, ok := raw["favicon_hash"]; !ok {
			cfg.FaviconHash = d.FaviconHash
		}
		if _, ok := raw["subdomain_permutations"]; !ok {
			cfg.SubdomainPermutations = d.SubdomainPermutations
		}
		if _, ok := raw["jarm"]; !ok {
			cfg.JARM = d.JARM
		}
		if _, ok := raw["bucket_checks"]; !ok {
			cfg.BucketChecks = d.BucketChecks
		}
		if _, ok := raw["vuln_scan"]; !ok {
			cfg.VulnScan = d.VulnScan
		}
		if _, ok := raw["fuzz_recursion"]; !ok {
			cfg.FuzzRecursion = d.FuzzRecursion
		}
		if _, ok := raw["crawl"]; !ok {
			cfg.Crawl = d.Crawl
		}
	}
	cfg.Normalize()
	return cfg, nil
}

// Save writes the config file atomically.
func Save(cfg Config) error {
	p, err := path()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
