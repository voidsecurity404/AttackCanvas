package notes

import (
	"os"
	"testing"
)

func TestNullNotesFileDoesNotPanic(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, err := file("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Set("example.com", "ip:1.1.1.1", Note{Text: "x"}); err != nil {
		t.Fatal(err)
	}
}
