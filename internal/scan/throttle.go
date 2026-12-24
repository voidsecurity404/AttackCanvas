package scan

import (
	"context"
	"math/rand"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// A scan runs many sources at once (http probe, fuzzing, injection, web checks,
// bucket checks …), and before this file each paced itself independently — or
// not at all — so together they could hit one host hard enough to look like an
// attack and get the scanner's IP blocked. hostThrottle is the one gate every
// active request to a target passes through, per host:
//
//   - a minimum spacing between requests, with random jitter, so traffic never
//     arrives in a steady machine-gun burst;
//   - a cap on how many requests are in flight to a host at once;
//   - adaptive back-off: when a host answers 429/503 or starts failing, the
//     spacing grows (honouring Retry-After), and it eases back toward the base
//     only as the host recovers.
//
// The goal is a scan that a site barely notices: slower, but steady and safe.
type hostThrottle struct {
	mu      sync.Mutex
	hosts   map[string]*hostPolicy
	base    time.Duration // configured spacing between requests to one host
	maxWait time.Duration // ceiling for the adaptive spacing
	maxConc int           // most requests in flight to one host at once
}

type hostPolicy struct {
	mu       sync.Mutex
	next     time.Time     // earliest moment the next request may start
	interval time.Duration // current spacing (grows under back-off)
	inflight chan struct{} // per-host concurrency permit
}

// activeThrottle is shared by every HTTP client that talks to a target: the
// pooled probe/fuzz client (through throttleTransport) and the injector (which
// calls it directly so its own timing measurements stay clean).
var activeThrottle = &hostThrottle{
	hosts:   map[string]*hostPolicy{},
	base:    time.Second / 8, // 8 requests/second per host by default
	maxWait: 30 * time.Second,
	maxConc: 4,
}

// ConfigureThrottle sets the per-host politeness for a scan and clears the
// per-host state so one scan never inherits another's back-off. ratePerSec <= 0
// keeps the polite default; the value is also clamped so a careless setting
// cannot turn the scanner into a flood.
func ConfigureThrottle(ratePerSec int) {
	activeThrottle.mu.Lock()
	defer activeThrottle.mu.Unlock()
	if ratePerSec > 0 {
		if ratePerSec > 50 {
			ratePerSec = 50 // never faster than this, whatever the config says
		}
		activeThrottle.base = time.Second / time.Duration(ratePerSec)
	} else {
		activeThrottle.base = time.Second / 8
	}
	activeThrottle.hosts = map[string]*hostPolicy{}
}

func (t *hostThrottle) policy(host string) *hostPolicy {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.hosts[host]
	if p == nil {
		p = &hostPolicy{interval: t.base, inflight: make(chan struct{}, t.maxConc)}
		t.hosts[host] = p
	}
	return p
}

// wait blocks until a request to host may proceed: it takes a concurrency
// permit, then sleeps until this request's scheduled slot. It returns the
// policy (whose release/observe the caller must run) or nil if ctx ended first.
func (t *hostThrottle) wait(ctx context.Context, host string) *hostPolicy {
	p := t.policy(host)
	select {
	case p.inflight <- struct{}{}:
	case <-ctx.Done():
		return nil
	}

	p.mu.Lock()
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	start := p.next
	jitter := time.Duration(rand.Int63n(int64(p.interval)/2 + 1))
	p.next = start.Add(p.interval + jitter)
	p.mu.Unlock()

	if d := time.Until(start); d > 0 {
		tm := time.NewTimer(d)
		defer tm.Stop()
		select {
		case <-tm.C:
		case <-ctx.Done():
			<-p.inflight // give the permit back; this request never ran
			return nil
		}
	}
	return p
}

// observe records how the host responded, adjusts the spacing, and releases the
// concurrency permit. Call it exactly once for every wait that returned non-nil.
func (t *hostThrottle) observe(p *hostPolicy, status int, retryAfter time.Duration, failed bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	switch {
	case status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable:
		grown := p.interval * 2
		if retryAfter > grown {
			grown = retryAfter
		}
		p.interval = clampDur(grown, t.base, t.maxWait)
		// Hold off before the next request to this host.
		if hold := time.Now().Add(p.interval); hold.After(p.next) {
			p.next = hold
		}
	case failed:
		p.interval = clampDur(p.interval*3/2, t.base, t.maxWait)
	default:
		if p.interval > t.base { // recover gently toward the base rate
			p.interval = clampDur(p.interval*9/10, t.base, t.maxWait)
		}
	}
	p.mu.Unlock()
	<-p.inflight
}

func clampDur(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

// parseRetryAfter reads a Retry-After header (delta-seconds or an HTTP date).
func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// throttleTransport wraps a base RoundTripper so every request the pooled
// clients make is paced by a per-host throttle (the shared one unless thr is
// set, which only tests do).
type throttleTransport struct {
	base http.RoundTripper
	thr  *hostThrottle
}

func (tt *throttleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t := tt.thr
	if t == nil {
		t = activeThrottle
	}
	p := t.wait(req.Context(), req.URL.Host)
	if p == nil {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	resp, err := tt.base.RoundTrip(req)
	status, retryAfter := 0, time.Duration(0)
	if resp != nil {
		status = resp.StatusCode
		retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	t.observe(p, status, retryAfter, err != nil)
	return resp, err
}
