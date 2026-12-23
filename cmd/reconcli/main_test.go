package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "reconcli-test-")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "reconcli")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// run starts the real program with a private home. Its web requests go to a
// closed port, so nothing but the DNS lookups of 127.0.0.1 leaves the machine.
func run(t *testing.T, home string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home + "/c", "XDG_CACHE_HOME=" + home + "/k", "PATH=" + home,
		"HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1", "ATTACKCANVAS_LANG=en"}
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), o.String(), e.String()
}

func TestWrongUsage(t *testing.T) {
	h := t.TempDir()
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "usage:"},
		{[]string{"-fail-on", "huge", "127.0.0.1"}, "-fail-on"},
		{[]string{"127.0.0.1", "-active"}, "BEFORE"},
		{[]string{"not a target"}, "invalid target"},
		{[]string{"-targets", "none.txt"}, "none.txt"},
		{[]string{"-scope", "none.txt"}, "none.txt"},
		{[]string{"-profile", "x", "127.0.0.1"}, "x"},
	} {
		if code, _, e := run(t, h, c.args...); code != 2 || !strings.Contains(e, c.want) {
			t.Errorf("%v: exit %d, %s", c.args, code, e)
		}
	}
}

func TestScanReportsHistoryAndGate(t *testing.T) {
	h := t.TempDir()
	os.WriteFile(filepath.Join(h, "t.txt"), []byte("127.0.0.1 # me\n\n127.0.0.1\n"), 0o600)
	code, out, e := run(t, h, "-quiet", "-timeout", "60s", "-diff", "-fail-on", "low", "-targets", "t.txt",
		"-json", "{target}.json", "-md", "r.md", "-csv", "r.csv", "-sarif", "r.sarif", "-html", "r.html", "-obsidian", "vault")
	if code != 0 || !strings.Contains(out, "RESULT for 127.0.0.1") || !strings.Contains(out, "first scan") || !strings.Contains(e, "CI gate passed") {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	var snap struct{ Nodes []any }
	b, _ := os.ReadFile(filepath.Join(h, "127.0.0.1.json"))
	if json.Unmarshal(b, &snap) != nil || len(snap.Nodes) == 0 {
		t.Errorf("JSON report: %.80s", b)
	}
	for _, f := range []string{"r.md", "r.csv", "r.sarif", "r.html", "vault"} {
		if _, err := os.Stat(filepath.Join(h, f)); err != nil {
			t.Error(err)
		}
	}
	if code, out, e = run(t, h, "-quiet", "-timeout", "60s", "-diff", "127.0.0.1"); code != 0 || !strings.Contains(out, "+0 new, -0 gone") {
		t.Errorf("second scan: exit %d\n%s\n%s", code, out, e)
	}
}

// A scan that was cut short proves nothing: neither "passed" nor a baseline.
func TestIncompleteScanDoesNotPassTheGate(t *testing.T) {
	h := t.TempDir()
	code, _, e := run(t, h, "-quiet", "-timeout", "1ns", "-new-only", "-fail-on", "high", "127.0.0.1", "127.0.0.2")
	if code != 3 || !strings.Contains(e, "not evaluated") {
		t.Errorf("exit %d\n%s", code, e)
	}
	if m, _ := filepath.Glob(h + "/k/attackcanvas/history/*/*.json"); len(m) != 0 {
		t.Errorf("saved: %v", m)
	}
}

// A pipeline that asked for a report must not go on without it.
func TestUnwritableReportIsAnError(t *testing.T) {
	h := t.TempDir()
	if code, _, e := run(t, h, "-quiet", "-timeout", "60s", "-sarif", "no/such/dir/r.sarif", "127.0.0.1"); code != 4 {
		t.Errorf("exit %d\n%s", code, e)
	}
}
