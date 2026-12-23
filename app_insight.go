package main

import (
	"errors"
	"net/http"
	"time"

	"attackcanvas/internal/demo"
	"attackcanvas/internal/graph"
	"attackcanvas/internal/history"
	"attackcanvas/internal/insight"
)

// Overview is the start page: the scan in one screen plus what changed.
type Overview struct {
	insight.Summary
	Target string  `json:"target"`
	Demo   bool    `json:"demo"`
	Change *Change `json:"change,omitempty"` // absent when there is nothing to compare with
}

// Change counts what is different from the previous stored scan.
type Change struct {
	Previous time.Time `json:"previous"`
	Added    int       `json:"added"`
	Removed  int       `json:"removed"`
}

func (a *App) currentAnnotated() (graph.Delta, string) {
	a.mu.Lock()
	g, target := a.g, a.target
	a.mu.Unlock()
	return a.annotated(g.Snapshot()), target
}

// Overview summarises the graph on screen.
func (a *App) Overview() Overview {
	d, target := a.currentAnnotated()
	o := Overview{Summary: insight.Summarize(d), Target: target, Demo: target == demo.Target}
	running, _ := a.Status()
	if target == "" || running || o.Demo {
		return o
	}
	// Only when the newest stored scan is the one on screen: an old scan opened
	// from the history must not show the difference between two other scans.
	if label, latest, ok := history.LatestOf(target); ok && label == target && latest.ScannedAt == d.ScannedAt && !latest.Partial {
		if diff, err := history.DiffLastTwo(target); err == nil && diff.HasPrevious {
			o.Change = &Change{Previous: diff.Previous, Added: len(diff.Added), Removed: len(diff.Removed)}
		}
	}
	return o
}

// OpenDemo shows the built-in sample scan. Nothing is requested from the
// network and nothing is written to the history.
func (a *App) OpenDemo() (graph.Delta, error) {
	d, timings := demo.Scan()
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return graph.Delta{}, errors.New("идёт сканирование — сначала остановите его")
	}
	a.g = graph.FromDelta(d)
	a.target = demo.Target
	a.timings = timings
	a.scannedAt = scanTime(d)
	a.scopeSet = false
	snap := a.g.Snapshot()
	a.mu.Unlock()
	a.publish(evtReset, map[string]string{"target": demo.Target})
	return snap, nil
}

// errDemo refuses anything that would contact a host of the sample scan: they
// do not exist, and the demo promises not to use the network.
var errDemo = errors.New("это демонстрационные данные — запросы к узлам отключены")

func (a *App) isDemo() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.target == demo.Target
}

func (a *App) registerInsightRoutes(mux *http.ServeMux) {
	a.registerAIRoutes(mux)
	mux.HandleFunc("PUT /api/language", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Lang string `json:"lang"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		if err := a.SetLanguage(req.Lang); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/overview", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, a.Overview())
	})
	mux.HandleFunc("GET /api/findings", func(w http.ResponseWriter, r *http.Request) {
		d, _ := a.currentAnnotated()
		writeJSON(w, insight.Findings(d))
	})
	mux.HandleFunc("GET /api/path", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		g := a.g
		a.mu.Unlock()
		writeJSON(w, insight.Path(g.Snapshot(), r.URL.Query().Get("id")))
	})
	mux.HandleFunc("POST /api/demo", func(w http.ResponseWriter, r *http.Request) {
		d, err := a.OpenDemo()
		if err != nil {
			writeErr(w, http.StatusConflict, err)
			return
		}
		writeJSON(w, d)
	})
}
