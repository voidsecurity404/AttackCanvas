package appdir

import (
	"os"
	"path/filepath"
	"testing"
)

func home(t *testing.T) (config, cache string) {
	config, cache = t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_CACHE_HOME", cache)
	return
}

func put(t *testing.T, parts ...string) {
	p := filepath.Join(parts...)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(parts ...string) bool {
	_, err := os.Stat(filepath.Join(parts...))
	return err == nil
}

// Scans, notes and settings made under the old name must not disappear.
func TestDataOfTheOldNameMovesOver(t *testing.T) {
	config, cache := home(t)
	put(t, config, "osint-forge", "config.json")
	put(t, cache, "osint-forge", "history", "a.test", "1.json")
	if err := os.Mkdir(filepath.Join(cache, "attackcanvas"), 0o755); err != nil { // empty: nothing to lose
		t.Fatal(err)
	}
	for range 2 {
		c, err := Config()
		k, err2 := Cache()
		if err != nil || err2 != nil || c != filepath.Join(config, "attackcanvas") || k != filepath.Join(cache, "attackcanvas") {
			t.Fatal(c, k, err, err2)
		}
	}
	if !exists(config, "attackcanvas", "config.json") || !exists(cache, "attackcanvas", "history", "a.test", "1.json") || exists(config, "osint-forge") {
		t.Error("the data was not moved")
	}
}

func TestNewDataIsNeverReplacedByOld(t *testing.T) {
	config, _ := home(t)
	put(t, config, "osint-forge", "config.json")
	put(t, config, "attackcanvas", "config.json")
	if _, err := Config(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(config, "attackcanvas", "config.json"))
	if string(b) != filepath.Join(config, "attackcanvas", "config.json") || !exists(config, "osint-forge", "config.json") {
		t.Error("data was overwritten")
	}
}

func TestFreshStartAndUnmovableFolder(t *testing.T) {
	home(t)
	if d, err := Config(); err != nil || !exists(d) {
		t.Fatal(d, err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root may write anywhere")
	}
	locked, _ := home(t)
	put(t, locked, "osint-forge", "config.json")
	os.Chmod(locked, 0o555)
	defer os.Chmod(locked, 0o755)
	if d, err := Config(); err != nil || d != filepath.Join(locked, "osint-forge") {
		t.Errorf("the old folder must stay in use: %s %v", d, err)
	}
}

func TestEnv(t *testing.T) {
	t.Setenv("OSINT_FORGE_X", "old")
	if Env("X") != "old" {
		t.Error("the old variable stopped working")
	}
	t.Setenv("ATTACKCANVAS_X", "new")
	if Env("X") != "new" {
		t.Error("the new variable must win")
	}
}
