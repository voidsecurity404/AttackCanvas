package notes

import (
	"testing"
	"time"

	"attackcanvas/internal/graph"
)

func TestSetLoadAnnotate(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	n, err := Set("example.com", "url:https://example.com/admin", Note{Tags: []string{"checked", "vuln", "bogus", "vuln"}, Text: "  403 bypass ishladi  "})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Tags) != 2 || n.Tags[0] != "vuln" || n.Text != "403 bypass ishladi" {
		t.Fatalf("normalisation failed: %+v", n)
	}
	all, _ := Load("example.com")
	if len(all) != 1 {
		t.Fatalf("load: %v", all)
	}
	d := Annotate(graph.Delta{Nodes: []*graph.Node{{ID: "url:https://example.com/admin", Props: map[string]any{"status": 403}}, {ID: "x"}}}, all, time.Time{})
	if d.Nodes[0].Props["pentester_tags"] != "Уязвимо, Проверено" || d.Nodes[0].Props["pentester_note"] == nil {
		t.Fatalf("annotate: %+v", d.Nodes[0].Props)
	}
	// clearing removes it
	if _, err := Set("example.com", "url:https://example.com/admin", Note{}); err != nil {
		t.Fatal(err)
	}
	if all, _ := Load("example.com"); len(all) != 0 {
		t.Fatalf("not removed: %v", all)
	}
}

func TestFindingStatus(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if _, err := Set("example.com", "finding:a", Note{Status: "bogus"}); err == nil {
		t.Error("unknown status accepted")
	}
	if _, err := Set("example.com", "finding:a", Note{Status: StatusReopened}); err == nil {
		t.Error("reopened is derived and must not be stored")
	}
	n, err := Set("example.com", "finding:a", Note{Status: StatusFixed})
	if err != nil {
		t.Fatal(err)
	}
	all, _ := Load("example.com")
	d := graph.Delta{Nodes: []*graph.Node{{ID: "finding:a"}}}
	status := func(at time.Time) any { return Annotate(d, all, at).Nodes[0].Props["pentester_status"] }
	if got := status(n.Updated.Add(-time.Hour)); got != StatusFixed {
		t.Errorf("fixed after the scan: %v, want fixed", got)
	}
	if got := status(n.Updated.Add(time.Hour)); got != StatusReopened {
		t.Errorf("a later scan still finds it: %v, want reopened", got)
	}
	if got := status(time.Time{}); got != StatusFixed {
		t.Errorf("unknown scan time: %v, want fixed", got)
	}
}

func TestUpdateKeepsOtherFields(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	fixed, text := StatusFixed, "retest later"
	first, err := Set("example.com", "finding:a", Note{Status: fixed, Tags: []string{"vuln"}})
	if err != nil {
		t.Fatal(err)
	}
	// Editing the text keeps status, tags and the date the status was set.
	n, err := Update("example.com", []string{"finding:a"}, Patch{Text: &text})
	if err != nil {
		t.Fatal(err)
	}
	if got := n["finding:a"]; got.Status != fixed || len(got.Tags) != 1 || got.Text != text || !got.Updated.Equal(first.Updated) {
		t.Errorf("text edit changed other fields: %+v", got)
	}
	// Bulk tagging adds to what each node already has.
	out, err := Update("example.com", []string{"finding:a", "finding:b"}, Patch{AddTag: "checked"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out["finding:a"].Tags) != 2 || len(out["finding:b"].Tags) != 1 {
		t.Errorf("bulk tags: %+v", out)
	}
	// All or nothing.
	if _, err := Update("example.com", []string{"finding:c", ""}, Patch{AddTag: "checked"}); err == nil {
		t.Error("empty id accepted")
	}
	if all, _ := Load("example.com"); len(all) != 2 {
		t.Errorf("a failed bulk update left traces: %+v", all)
	}
	if _, err := Update("example.com", []string{"x"}, Patch{AddTag: "bogus"}); err == nil {
		t.Error("unknown tag accepted")
	}
}
