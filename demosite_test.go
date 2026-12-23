package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestExportDemo(t *testing.T) {
	// A profile with secrets, to prove that none of it is published.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	mine := NewApp()
	cfg := mine.GetConfig()
	cfg.ShodanKey, cfg.WebhookURL = "PRIVATE-KEY-123456", "https://hooks.example/PRIVATE"
	if err := mine.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	mine.shutdown()

	dir := t.TempDir()
	if err := exportDemo(dir); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("HOME") != home {
		t.Error("environment not restored")
	}
	cyr := regexp.MustCompile(`[а-яА-ЯёЁ][^"\n]{0,60}`)
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		for _, leak := range []string{"PRIVATE", "3456\"", home, os.TempDir() + "/attackcanvas-demo"} {
			if strings.Contains(string(b), leak) {
				t.Errorf("%s contains %q", rel, leak)
			}
		}
		if strings.HasSuffix(p, ".json") && strings.HasPrefix(rel, "demo/") && !json.Valid(b) {
			t.Errorf("%s is not JSON", rel)
		}
		if strings.HasPrefix(rel, "demo/en/") && !strings.HasSuffix(rel, "obsidian") {
			if m := cyr.Find(b); m != nil {
				t.Errorf("%s: Russian text %q", rel, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := 2 * (len(demoAnswers) + 1); n < want {
		t.Errorf("%d files, want at least %d", n, want)
	}
	index, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	if !strings.Contains(string(index), "attackcanvas-static") {
		t.Error("index.html is not marked as static")
	}
}
