package core

import (
	"strings"
	"sync"
	"testing"

	"attackcanvas/internal/graph"
)

type logRecorder struct {
	mu    sync.Mutex
	lines []LogLine
}

func (r *logRecorder) EmitDelta(graph.Delta) {}
func (r *logRecorder) EmitLog(l LogLine) {
	r.mu.Lock()
	r.lines = append(r.lines, l)
	r.mu.Unlock()
}

// A panic inside a worker goroutine must be contained by Recover (the process
// must survive) and surfaced as an error on the collector. If Recover failed
// to recover, the unrecovered goroutine panic would abort this test binary.
func TestRecoverContainsPanicAndLogs(t *testing.T) {
	em := &logRecorder{}
	c := NewCollector(ParseTarget("example.com"), graph.New(), em)

	done := make(chan struct{})
	go func() {
		defer close(done) // runs last: only reached once Recover has recovered
		defer Recover(c)  // runs first: recovers the panic below
		panic("boom from a hostile target")
	}()
	<-done

	em.mu.Lock()
	defer em.mu.Unlock()
	for _, l := range em.lines {
		if l.Level == LogError && strings.Contains(l.Message, "boom from a hostile target") {
			return // contained and logged
		}
	}
	t.Fatalf("panic was not logged as an error; got %+v", em.lines)
}

// Recover must tolerate a nil collector: plumbing goroutines have none, and it
// must still contain the panic (process survives) by logging to the standard
// logger instead.
func TestRecoverNilCollector(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer Recover(nil)
		panic("boom")
	}()
	<-done // reaching here proves the panic was contained
}
