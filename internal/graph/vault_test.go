package graph

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// "/Admin" and "/admin" are two pages but one file name on Windows and macOS;
// and the numbering must not change from one export to the next.
func TestVaultNamesAreStableAndCaseSafe(t *testing.T) {
	names := func() string {
		g := New()
		for i, l := range []string{"/Admin", "/admin", "/ADMIN", "/x", "/x"} {
			g.AddNode(&Node{ID: fmt.Sprintf("url:http://h%d%s", i, l), Type: NodeURL, Label: l})
		}
		dir := t.TempDir()
		if n, err := g.ExportVault(dir); err != nil || n != 5 {
			t.Fatalf("exported %d, %v", n, err)
		}
		es, _ := os.ReadDir(dir)
		seen := map[string]bool{}
		var out []string
		for _, e := range es {
			if low := strings.ToLower(e.Name()); seen[low] {
				t.Errorf("%s differs from another note only by letter case", e.Name())
			} else {
				seen[low] = true
			}
			b, _ := os.ReadFile(dir + "/" + e.Name())
			out = append(out, e.Name()+"="+string(b))
		}
		return strings.Join(out, "\n")
	}
	first := names()
	for i := 0; i < 10; i++ {
		if names() != first {
			t.Fatal("the same graph gives different file names")
		}
	}
}
