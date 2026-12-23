package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestThrottle(ratePerSec, maxConc int) *hostThrottle {
	return &hostThrottle{
		hosts:   map[string]*hostPolicy{},
		base:    time.Second / time.Duration(ratePerSec),
		maxWait: 5 * time.Second,
		maxConc: maxConc,
	}
}

// TestThrottlePacesRequests: requests to one host are spaced at roughly the
// configured interval, never fired all at once.
func TestThrottlePacesRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	thr := newTestThrottle(20, 8) // 50ms spacing
	client := &http.Client{Transport: &throttleTransport{base: http.DefaultTransport, thr: thr}}

	const n = 10
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Get(srv.URL)
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	// n requests at 50ms spacing must take at least ~ (n-1)*50ms, even though
	// they were all launched at once.
	if min := time.Duration(n-1) * 40 * time.Millisecond; elapsed < min {
		t.Errorf("10 paced requests took %v, expected at least %v — throttle not pacing", elapsed, min)
	}
}

// TestThrottleConcurrencyCap: never more than maxConc requests are in flight to
// one host at the same time.
func TestThrottleConcurrencyCap(t *testing.T) {
	var inflight, peak int32
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cur := atomic.AddInt32(&inflight, 1)
		mu.Lock()
		if cur > peak {
			peak = cur
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt32(&inflight, -1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	const cap = 3
	thr := newTestThrottle(1000, cap) // fast spacing; concurrency is the constraint
	client := &http.Client{Transport: &throttleTransport{base: http.DefaultTransport, thr: thr}}

	var wg sync.WaitGroup
	for i := 0; i < 15; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Get(srv.URL)
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	if peak > cap {
		t.Errorf("peak concurrency %d exceeded cap %d", peak, cap)
	}
}

// TestThrottleBacksOffOn429: a 429 grows the per-host interval and honours
// Retry-After, so the scanner slows down instead of hammering a host that is
// pushing back.
func TestThrottleBacksOffOn429(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	thr := newTestThrottle(50, 4) // 20ms base
	client := &http.Client{Transport: &throttleTransport{base: http.DefaultTransport, thr: thr}}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	host := srv.Listener.Addr().(interface{ String() string }).String()
	_ = host
	// The one host's interval must have grown toward the Retry-After (1s).
	var grew bool
	thr.mu.Lock()
	for _, p := range thr.hosts {
		p.mu.Lock()
		if p.interval >= 500*time.Millisecond {
			grew = true
		}
		p.mu.Unlock()
	}
	thr.mu.Unlock()
	if !grew {
		t.Error("interval did not grow after 429 with Retry-After: 1")
	}
}

func TestParseRetryAfter(t *testing.T) {
	if d := parseRetryAfter("5"); d != 5*time.Second {
		t.Errorf("seconds: got %v", d)
	}
	if d := parseRetryAfter(""); d != 0 {
		t.Errorf("empty: got %v", d)
	}
	if d := parseRetryAfter("garbage"); d != 0 {
		t.Errorf("garbage: got %v", d)
	}
	future := time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat)
	if d := parseRetryAfter(future); d < 20*time.Second || d > 31*time.Second {
		t.Errorf("http-date: got %v", d)
	}
}

// TestThrottleWaitHonoursContext: a cancelled context ends the wait promptly
// and returns the concurrency permit.
func TestThrottleWaitHonoursContext(t *testing.T) {
	thr := newTestThrottle(1, 1) // 1s spacing, single permit
	// First call takes the only permit and schedules the next far out.
	p := thr.wait(context.Background(), "example.test")
	if p == nil {
		t.Fatal("first wait returned nil")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan *hostPolicy, 1)
	go func() { done <- thr.wait(ctx, "example.test") }()
	select {
	case got := <-done:
		if got != nil {
			t.Error("cancelled wait should return nil")
		}
	case <-time.After(time.Second):
		t.Error("cancelled wait did not return promptly")
	}
	thr.observe(p, 200, 0, false)
}
