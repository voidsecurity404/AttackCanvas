package config

import "testing"

func TestProfiles(t *testing.T) {
	base := Default()
	base.RateLimitPerHost = 3
	base.ExtraScope = []string{"example.net"}

	std, err := base.WithProfile("")
	if err != nil || std.NmapArgs != base.NmapArgs || std.FuzzEnabled != base.FuzzEnabled || std.ScanTimeoutMin != base.ScanTimeoutMin {
		t.Fatalf("standard must be the user's settings, got %+v (%v)", std, err)
	}
	quick, _ := base.WithProfile(ProfileQuick)
	if quick.FuzzEnabled || quick.SubdomainBruteforce || quick.SubdomainPermutations || quick.ScanTimeoutMin != 10 {
		t.Errorf("quick is not quick: %+v", quick)
	}
	full, _ := base.WithProfile(ProfileFull)
	if !full.FuzzEnabled || full.FuzzWordlist != "combo" || full.ScanTimeoutMin != 180 {
		t.Errorf("full is not full: %+v", full)
	}
	for name, c := range map[string]Config{"quick": quick, "full": full} {
		if !c.ScopeStrict || c.RateLimitPerHost != 3 || len(c.ExtraScope) != 1 {
			t.Errorf("%s changed a safety setting: %+v", name, c)
		}
	}
	if _, err := base.WithProfile("bogus"); err == nil {
		t.Error("unknown profile accepted")
	}
}

func TestProfileEdgeCases(t *testing.T) {
	c := Default()
	c.ScanTimeoutMin = 0 // no limit
	c.FuzzWordlist = "/home/me/own.txt"
	full, _ := c.WithProfile(ProfileFull)
	if full.ScanTimeoutMin != 0 || full.FuzzWordlist != "/home/me/own.txt" {
		t.Errorf("full overrode the user's own limit/wordlist: %+v", full)
	}
	c.Screenshots, c.BuiltinChecks = false, false
	if quick, _ := c.WithProfile(ProfileQuick); quick.Screenshots || quick.BuiltinChecks {
		t.Error("quick switched on something the user disabled")
	}
}
