package history

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"attackcanvas/internal/graph"
)

func scanOf(partial bool, ids ...string) graph.Delta {
	d := graph.Delta{Partial: partial}
	for _, id := range ids {
		d.Nodes = append(d.Nodes, &graph.Node{ID: id, Type: graph.NodeSubdomain, Label: id})
	}
	return d
}

func store(t *testing.T, target string, scans ...graph.Delta) {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	for _, d := range scans {
		if _, err := Save(target, d); err != nil {
			t.Fatal(err)
		}
	}
}

// A stopped scan misses most entities: comparing with it reported everything it
// had not reached as "new".
func TestDiffLastTwoSkipsPartialScans(t *testing.T) {
	store(t, "example.com", scanOf(false, "a", "b"), scanOf(true, "a"), scanOf(false, "a", "b", "c"))
	d, err := DiffLastTwo("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Added) != 1 || d.Added[0].ID != "c" || len(d.Removed) != 0 {
		t.Fatalf("added %v removed %v, want only c added", d.Added, d.Removed)
	}
}

func TestCompareDefaultsSkipPartialScans(t *testing.T) {
	store(t, "example.com", scanOf(false, "a", "b"), scanOf(true, "a"), scanOf(false, "a", "b", "c"))
	c, err := CompareScans("example.com", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Added, ",") != "c" || len(c.Removed) != 0 {
		t.Fatalf("added %v removed %v, want only c added", c.Added, c.Removed)
	}
	// Scans the user picked by hand are compared as they are.
	ids := scanIDs(filepath.Join(mustBase(t), "example.com"))
	c, err = CompareScans("example.com", ids[1], ids[2])
	if err != nil || strings.Join(c.Added, ",") != "b,c" {
		t.Fatalf("explicit compare: %v %v", c.Added, err)
	}
}

func mustBase(t *testing.T) string {
	t.Helper()
	b, err := baseDir()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Saving goes through a temporary file, so a crash cannot leave half a scan.
func TestSaveLeavesNoTemporaryFiles(t *testing.T) {
	store(t, "example.com", scanOf(false, "a"), scanOf(false, "b"))
	es, _ := os.ReadDir(filepath.Join(mustBase(t), "example.com"))
	for _, e := range es {
		if e.Name() != labelFile && filepath.Ext(e.Name()) != ".json" {
			t.Errorf("leftover file %s", e.Name())
		}
	}
	// One unreadable file must not hide the healthy scans.
	_ = os.WriteFile(filepath.Join(mustBase(t), "example.com", "99.json"), []byte(`{"nodes":[`), 0o644)
	if l, err := List("example.com"); err != nil || len(l) != 2 {
		t.Fatalf("list = %v, %v", l, err)
	}
}
