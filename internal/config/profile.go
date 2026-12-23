package config

import "fmt"

// Scan profiles: how deep one scan goes. A profile adjusts a copy of the
// settings for that scan; the saved settings never change.
const (
	ProfileQuick    = "quick"    // a first look in a few minutes
	ProfileStandard = "standard" // exactly the user's settings
	ProfileFull     = "full"     // everything, slow
)

// WithProfile returns the settings to scan with. "" means standard.
//
// It never touches safety settings (scope, rate limit, consent) and quick only
// ever switches things off: something the user disabled stays disabled.
func (c Config) WithProfile(name string) (Config, error) {
	switch name {
	case "", ProfileStandard:
	case ProfileQuick:
		c.NmapArgs = "-sV -T4 --top-ports 100"
		c.FuzzEnabled = false
		c.SubdomainBruteforce = false
		c.SubdomainPermutations = false
		c.BucketChecks = false
		c.Nuclei = false
		c.JARM = false
		c.ScanTimeoutMin = capMinutes(c.ScanTimeoutMin, 10)
	case ProfileFull:
		c.NmapArgs = "-sV -T4 --top-ports 5000"
		c.FuzzEnabled = true
		switch c.FuzzWordlist {
		case "", "common", "raft-directories", "raft-files":
			c.FuzzWordlist = "combo" // the user's own file is kept
		}
		c.SubdomainBruteforce = true
		c.SubdomainPermutations = true
		c.ZoneTransfer = true
		c.BuiltinChecks = true
		c.Screenshots = true
		c.FaviconHash = true
		c.JARM = true
		c.BucketChecks = true
		if c.ScanTimeoutMin > 0 && c.ScanTimeoutMin < 180 {
			c.ScanTimeoutMin = 180
		}
	default:
		return c, fmt.Errorf("неизвестный профиль сканирования: %q", name)
	}
	return c, nil
}

// capMinutes lowers a time budget to limit; 0 means "no budget".
func capMinutes(v, limit int) int {
	if v <= 0 || v > limit {
		return limit
	}
	return v
}
