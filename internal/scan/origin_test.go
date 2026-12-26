package scan

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestOriginOverrideRedirectsDial proves the CDN/WAF-bypass behaviour: with an
// origin override, a request to a name that does not resolve is dialed to the
// mapped IP instead, while the Host header still carries the original name.
func TestOriginOverrideRedirectsDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Host", r.Host)
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	// .invalid is reserved to never resolve (RFC 2606), so any success is the
	// override dialing the loopback server rather than DNS.
	url := "http://origin.test.invalid:" + port + "/"
	client := &http.Client{Transport: baseTransport}

	// Without the override the name cannot resolve, so the request must fail.
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("expected failure without origin override, got a response")
	}

	// With the override the connection is sent to 127.0.0.1 and succeeds.
	ctx := WithOrigin(context.Background(), map[string]string{"Origin.Test.INVALID": "127.0.0.1"})
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := client.Do(req2)
	if err != nil {
		t.Fatalf("with origin override: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got, want := resp.Header.Get("X-Seen-Host"), "origin.test.invalid:"+port; got != want {
		t.Fatalf("Host header = %q, want %q (bypass must keep the original Host)", got, want)
	}
}
