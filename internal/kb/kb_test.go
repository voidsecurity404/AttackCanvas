package kb

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestKindAndLookup(t *testing.T) {
	for id, want := range map[string]string{
		"finding:spf-missing:x.com":            "spf-missing",
		"finding:check:adminer:https://x.com/": "check/adminer",
		"finding:js-secret:aws:AKIA…":          "js-secret/aws",
		"finding:":                             "finding",
	} {
		if got := Kind(id); got != want {
			t.Errorf("Kind(%q) = %q, want %q", id, got, want)
		}
	}
	if Lookup("cve:CVE-2021-44228").OWASP != components {
		t.Error("CVE entry missing")
	}
	if Lookup("finding:check:adminer:x").Fix == "" {
		t.Error("template finding has no fix")
	}
	if (Lookup("finding:brand-new:x") != Entry{}) {
		t.Error("unknown kind must give a zero entry")
	}
}

// Every finding kind any source can produce must have an entry: a finding
// without a fix is a dead end for the reader.
func TestEveryFindingKindIsDescribed(t *testing.T) {
	re := regexp.MustCompile(`c\.Finding\([^"\n]*(?:"[a-z]+", ?)?"([a-z0-9-]+):"`)
	seen := map[string]bool{}
	for _, dir := range []string{"../recon", "../scan"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				seen[m[1]] = true
				if entries[m[1]].Fix == "" {
					t.Errorf("%s: finding kind %q has no knowledge-base entry", f, m[1])
				}
			}
		}
	}
	if len(seen) < 15 {
		t.Errorf("only %d kinds recognised — the pattern no longer matches the sources: %v", len(seen), seen)
	}
}

func TestEntriesAreWellFormed(t *testing.T) {
	cwe := regexp.MustCompile(`^CWE-\d+$`)
	for k, e := range entries {
		if e.CWE != "" && !cwe.MatchString(e.CWE) {
			t.Errorf("%s: bad CWE %q", k, e.CWE)
		}
	}
}
