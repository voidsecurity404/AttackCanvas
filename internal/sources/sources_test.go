package sources

import (
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/cve"
)

// Without the user's consent nothing that touches the target may be in the list.
func TestConsentDecidesWhatRuns(t *testing.T) {
	active := map[string]bool{"nmap": true, "portscan": true, "http": true, "fuzz": true, "takeover": true, "axfr": true,
		"nuclei": true, "screenshots": true, "web-checks": true, "robots": true, "tls": true, "jarm": true, "buckets": true, "vuln-scan": true, "crawl": true, "login": true, "access-control": true}
	names := func(l []core.Source) map[string]bool {
		m := map[string]bool{}
		for _, s := range l {
			if s.Name() == "" || m[s.Name()] {
				t.Errorf("empty or repeated name %q", s.Name())
			}
			m[s.Name()] = true
		}
		return m
	}
	passive := names(Build(config.Default(), false, nil))
	all := names(Build(config.Default(), true, &cve.Store{}))
	for n := range passive {
		if active[n] {
			t.Errorf("%s runs without consent", n)
		}
		if !all[n] {
			t.Errorf("%s is missing from the active scan", n)
		}
	}
	t.Log(all)
	if len(all) != len(passive)+22 {
		t.Errorf("%d passive, %d in all: classify the new source here", len(passive), len(all))
	}
}
