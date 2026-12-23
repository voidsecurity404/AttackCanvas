// Package notes stores the pentester's own annotations on graph nodes — tags
// (vulnerable / checked / interesting / false positive) and free text — per
// target, so they survive rescans and show up in reports.
package notes

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/graph"
)

// Allowed tags and their human labels, in display order.
var Tags = []struct{ Key, Label string }{
	{"vuln", "Уязвимо"},
	{"checked", "Проверено"},
	{"interesting", "Интересно"},
	{"fp", "Ложное срабатывание"},
}

// Triage states of a finding or CVE. An empty status means "new": nobody has
// looked at it yet. False positives are the "fp" tag, as before.
const (
	StatusConfirmed = "confirmed" // verified by hand
	StatusFixed     = "fixed"     // the owner fixed it
	StatusAccepted  = "accepted"  // the owner accepts the risk
	// StatusReopened is never stored: it is what "fixed" becomes when a later
	// scan still finds the problem.
	StatusReopened = "reopened"
)

func validStatus(s string) bool {
	return s == "" || s == StatusConfirmed || s == StatusFixed || s == StatusAccepted
}

func validTag(t string) bool {
	for _, x := range Tags {
		if x.Key == t {
			return true
		}
	}
	return false
}

// TagLabel returns the human label of a tag key.
func TagLabel(t string) string {
	for _, x := range Tags {
		if x.Key == t {
			return x.Label
		}
	}
	return t
}

// Note is one node's annotation.
type Note struct {
	Tags    []string  `json:"tags,omitempty"`
	Text    string    `json:"text,omitempty"`
	Status  string    `json:"status,omitempty"` // triage state of a finding, see Status*
	Updated time.Time `json:"updated"`
}

// Empty reports whether the note carries nothing.
func (n Note) Empty() bool {
	return len(n.Tags) == 0 && n.Status == "" && strings.TrimSpace(n.Text) == ""
}

var mu sync.Mutex // serialises read-modify-write of the per-target files

func file(target string) (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	dir = filepath.Join(dir, "notes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return filepath.Join(dir, sanitize(target)+".json"), nil
}

// Load returns all notes of a target, keyed by node id.
func Load(target string) (map[string]Note, error) {
	mu.Lock()
	defer mu.Unlock()
	return load(target)
}

func load(target string) (map[string]Note, error) {
	out := map[string]Note{}
	p, err := file(target)
	if err != nil {
		return out, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return out, err
	}
	err = json.Unmarshal(b, &out)
	if out == nil { // the file holds "null"
		out = map[string]Note{}
	}
	return out, err
}

// Patch changes only the given fields of a note; nil keeps what is stored.
type Patch struct {
	Tags   *[]string
	Text   *string
	Status *string
	AddTag string // add one tag, keeping the others (bulk tagging)
}

// Set stores (or, when empty, removes) the note of one node.
func Set(target, nodeID string, n Note) (Note, error) {
	out, err := Update(target, []string{nodeID}, Patch{Tags: &n.Tags, Text: &n.Text, Status: &n.Status})
	return out[nodeID], err
}

// Update applies one patch to several nodes in a single write: either all of
// them change or none does. It returns the resulting notes.
func Update(target string, nodeIDs []string, p Patch) (map[string]Note, error) {
	if strings.TrimSpace(target) == "" || len(nodeIDs) == 0 {
		return nil, errors.New("нужно указать цель и узел")
	}
	for _, id := range nodeIDs {
		if id == "" {
			return nil, errors.New("нужно указать цель и узел")
		}
	}
	if p.Text != nil && len(*p.Text) > 20000 {
		return nil, errors.New("заметка слишком длинная")
	}
	if p.Status != nil && !validStatus(*p.Status) {
		return nil, errors.New("неизвестный статус находки")
	}
	if p.AddTag != "" && !validTag(p.AddTag) {
		return nil, errors.New("неизвестный тег")
	}

	mu.Lock()
	defer mu.Unlock()
	all, err := load(target)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Note, len(nodeIDs))
	now := time.Now()
	for _, id := range nodeIDs {
		n := all[id]
		tags := n.Tags
		if p.Tags != nil {
			tags = *p.Tags
		}
		if p.AddTag != "" {
			tags = append(append([]string{}, tags...), p.AddTag)
		}
		n.Tags = cleanTags(tags)
		if p.Text != nil {
			n.Text = strings.TrimSpace(*p.Text)
		}
		// Updated dates the status ("fixed on …"), which decides whether a
		// later scan reopens it: editing the text must not move that date.
		if p.Status != nil || n.Status == "" {
			n.Updated = now
		}
		if p.Status != nil {
			n.Status = *p.Status
		}
		if n.Empty() {
			delete(all, id)
		} else {
			all[id] = n
		}
		out[id] = n
	}
	return out, save(target, all)
}

func cleanTags(in []string) []string {
	seen := map[string]bool{}
	var tags []string
	for _, t := range in {
		if validTag(t) && !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	sort.Slice(tags, func(i, j int) bool { return tagOrder(tags[i]) < tagOrder(tags[j]) })
	return tags
}

func save(target string, all map[string]Note) error {
	p, err := file(target)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func tagOrder(t string) int {
	for i, x := range Tags {
		if x.Key == t {
			return i
		}
	}
	return len(Tags)
}

// Annotate returns a copy of the snapshot with each annotated node carrying
// "pentester_tags" / "pentester_note" / "pentester_status" props, which the
// reports and the risk ranking read. scannedAt is when the snapshot was taken
// (zero = unknown): something marked fixed BEFORE a scan that still found it is
// reported as reopened, so a wrong "fixed" can never hide a live problem.
func Annotate(d graph.Delta, all map[string]Note, scannedAt time.Time) graph.Delta {
	if len(all) == 0 {
		return d
	}
	out := graph.Delta{Edges: d.Edges, Partial: d.Partial, ScannedAt: d.ScannedAt}
	for _, n := range d.Nodes {
		note, ok := all[n.ID]
		if !ok || note.Empty() {
			out.Nodes = append(out.Nodes, n)
			continue
		}
		c := *n
		c.Props = make(map[string]any, len(n.Props)+3)
		for k, v := range n.Props {
			c.Props[k] = v
		}
		if len(note.Tags) > 0 {
			labels := make([]string, len(note.Tags))
			for i, t := range note.Tags {
				labels[i] = TagLabel(t)
			}
			c.Props["pentester_tags"] = strings.Join(labels, ", ")
		}
		if st := note.Status; st != "" {
			if st == StatusFixed && !scannedAt.IsZero() && note.Updated.Before(scannedAt) {
				st = StatusReopened
			}
			c.Props["pentester_status"] = st
		}
		if note.Text != "" {
			c.Props["pentester_note"] = note.Text
		}
		out.Nodes = append(out.Nodes, &c)
	}
	return out
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "target"
	}
	return b.String()
}
