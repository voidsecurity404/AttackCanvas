package core

import (
	"context"
	"sync"
	"testing"
	"time"

	"attackcanvas/internal/graph"
)

type progressRecorder struct {
	mu  sync.Mutex
	all []Progress
	got chan Progress
}

func (r *progressRecorder) EmitDelta(graph.Delta) {}
func (r *progressRecorder) EmitLog(LogLine)       {}
func (r *progressRecorder) EmitProgress(p Progress) {
	r.mu.Lock()
	r.all = append(r.all, p)
	r.mu.Unlock()
	r.got <- p
}

type waitSource struct {
	name string
	wait chan struct{}
}

func (s waitSource) Name() string           { return s.name }
func (s waitSource) Stage() Stage           { return StageDiscovery }
func (s waitSource) Applicable(Target) bool { return true }
func (s waitSource) Run(ctx context.Context, _ *Collector) error {
	if s.wait != nil {
		<-s.wait
	}
	return nil
}

// One slow source used to keep the whole stage at 0%.
func TestProgressMovesWithEverySource(t *testing.T) {
	slow := make(chan struct{})
	rec := &progressRecorder{got: make(chan Progress, 64)}
	p := NewPipeline(rec, graph.New(), waitSource{"slow", slow}, waitSource{"a", nil}, waitSource{"b", nil})
	finished := make(chan struct{})
	go func() { p.Run(context.Background(), Target{Domain: "example.com"}); close(finished) }()

	deadline := time.After(5 * time.Second)
	for seen := false; !seen; {
		select {
		case pr := <-rec.got:
			seen = pr.Done == 2 && pr.Running == "slow"
		case <-deadline:
			t.Fatal("progress did not move while one source was still running")
		}
	}
	close(slow)
	<-finished
	last := 0
	for _, pr := range rec.all {
		if pr.Done < last {
			t.Errorf("progress went back from %d to %d", last, pr.Done)
		}
		last = pr.Done
	}
	if end := rec.all[len(rec.all)-1]; !end.Finished || end.Done != 3 {
		t.Errorf("last update: %+v", end)
	}
}
