package history

import (
	"os"
	"path/filepath"
	"testing"
)

// "/api/history/%2e%2e/…" reached the folder above the history.
func TestTargetNeverLeavesTheHistoryFolder(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	base := filepath.Join(cache, "attackcanvas")
	if err := os.MkdirAll(filepath.Join(base, "history"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(base, "123.json")
	os.WriteFile(f, []byte(`{"nodes":[],"edges":[]}`), 0o600)
	for _, target := range []string{"..", ".", "...", "../..", " .. "} {
		if _, err := Load(target, "123"); err == nil {
			t.Errorf("%q: a file outside the history was read", target)
		}
		_ = Delete(target, "123")
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("%q: a file outside the history was deleted", target)
		}
	}
}
