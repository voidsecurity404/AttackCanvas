// Package appdir locates the program's folders and environment variables. The
// program was called osint-forge before: what was saved under that name moves to
// the new folders on first use, and the old variables keep working.
package appdir

import (
	"os"
	"path/filepath"
)

const (
	name = "attackcanvas"
	// Old is the folder name used before the program was renamed.
	Old = "osint-forge"
)

// Config returns the settings folder, creating it if needed.
func Config() (string, error) { return open(os.UserConfigDir) }

// Cache returns the folder of scans, screenshots and the CVE cache.
func Cache() (string, error) { return open(os.UserCacheDir) }

func open(parent func() (string, error)) (string, error) {
	base, err := parent()
	if err != nil {
		return "", err
	}
	dir, old := filepath.Join(base, name), filepath.Join(base, Old)
	if info, err := os.Stat(old); err == nil && info.IsDir() {
		_ = os.Remove(dir) // succeeds only for an empty folder
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := os.Rename(old, dir); err != nil {
				if _, serr := os.Stat(dir); serr != nil {
					return old, nil // cannot be moved: better the old folder than lost data
				}
			}
		}
	}
	return dir, os.MkdirAll(dir, 0o755)
}

// Env reads ATTACKCANVAS_<key>, else the variable of the old name.
func Env(key string) string {
	if v := os.Getenv("ATTACKCANVAS_" + key); v != "" {
		return v
	}
	return os.Getenv("OSINT_FORGE_" + key)
}
