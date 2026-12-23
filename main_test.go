package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain gives every test its own folders: none may read or change the scans,
// notes and settings of the person who runs the tests.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "attackcanvas-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	os.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "cache"))
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// The real program: it starts, asks for the token, stops on SIGTERM.
func TestProgramStartsAndStops(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "attackcanvas")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	start := func(args ...string) (*exec.Cmd, *bytes.Buffer) {
		var out bytes.Buffer
		cmd := exec.Command(bin, args...)
		cmd.Env = []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home + "/c", "XDG_CACHE_HOME=" + home + "/k", "PATH=" + home, "ATTACKCANVAS_LANG=en", "ATTACKCANVAS_TOKEN=tok"}
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill() })
		return cmd, &out
	}

	// The port is taken: say so and give up.
	busy, out := start("-addr", addr)
	if err := busy.Wait(); err == nil || !strings.Contains(out.String(), "address already in use") {
		t.Errorf("busy port: %v %s", err, out)
	}
	ln.Close()

	cmd, out := start("-addr", addr)
	jar, _ := cookiejar.New(nil) // the link with the token sets a cookie
	client := &http.Client{Jar: jar}
	get := func(path string) (int, string) {
		resp, err := client.Get("http://" + addr + path)
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	waitFor(t, "the server", func() bool { code, _ := get("/api/status"); return code != 0 })
	if code, _ := get("/api/status"); code != 401 && code != 403 {
		t.Errorf("without the token: %d", code)
	}
	if code, body := get("/api/status?token=tok"); code != 200 || !strings.Contains(body, `"running":false`) {
		t.Errorf("with the token: %d %s", code, body)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil || !strings.Contains(out.String(), "/?token=tok") {
			t.Errorf("%v\n%s", err, out)
		}
	case <-time.After(10 * time.Second):
		t.Error("the program did not stop")
	}
	if _, err := os.Stat(filepath.Join(home, "k")); err != nil {
		t.Log("no cache folder yet:", err)
	}
}

func TestShownAddress(t *testing.T) {
	for in, want := range map[string]string{"0.0.0.0:1": "localhost:1", ":1": "localhost:1", "[::]:1": "localhost:1", "10.0.0.1:1": "10.0.0.1:1", "x": "x"} {
		if got := displayAddr(in); got != want {
			t.Errorf("%s → %s", in, got)
		}
	}
	if a, b := newToken(), newToken(); a == b || len(a) < 20 {
		t.Errorf("weak tokens: %q %q", a, b)
	}
}
