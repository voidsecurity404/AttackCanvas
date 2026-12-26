package scan

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hdm/jarm-go"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// JARMSource fingerprints the TLS stack of every live HTTPS endpoint: ten
// crafted ClientHellos, whose answers hash to 62 characters. Equal hashes mean
// the same server software and configuration — useful to group hosts, spot the
// origin behind a CDN, and look the hash up in Shodan (ssl.jarm:<hash>).
type JARMSource struct{ Cfg config.Config }

func (JARMSource) Name() string                    { return "jarm" }
func (JARMSource) Stage() core.Stage               { return core.StageEnrich }
func (s JARMSource) Applicable(t core.Target) bool { return s.Cfg.JARM }

const jarmParallel = 4 // endpoints at once; the probes of one endpoint are sequential

func (s JARMSource) Run(ctx context.Context, c *core.Collector) error {
	ctx = withScope(ctx, c)
	eps := TLSSource(s).httpsEndpoints(c) // in scope and known to answer
	sem := make(chan struct{}, jarmParallel)
	var wg sync.WaitGroup
	for _, ep := range eps {
		wg.Add(1)
		sem <- struct{}{}
		go func(ep tlsTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			defer core.Recover(c)
			hash := jarmHash(ctx, ep.host, ep.port)
			if hash == "" {
				return
			}
			prop := "jarm"
			if ep.port != "443" {
				prop = "jarm_" + ep.port
			}
			id := c.HostID(ep.host)
			t, key, ok := strings.Cut(id, ":")
			if !ok {
				return
			}
			c.Node(graph.NodeType(t), key, "", map[string]any{prop: hash})
			c.Flush()
		}(ep)
	}
	wg.Wait()
	return nil
}

// jarmHash returns the fingerprint, or "" when the endpoint could not be
// fingerprinted (unreachable, or it refused every probe).
func jarmHash(ctx context.Context, host, port string) string {
	p, err := strconv.Atoi(port)
	if err != nil {
		return ""
	}
	var raw []string
	answered := false
	for i, probe := range jarm.GetProbes(host, p) {
		if ctx.Err() != nil {
			return ""
		}
		data, dialErr := jarmProbe(ctx, net.JoinHostPort(host, port), jarm.BuildProbe(probe))
		if dialErr != nil && i == 0 {
			return "" // nothing listens: do not wait for nine more timeouts
		}
		ans := "|||"
		if len(data) > 0 {
			ans = parseHello(data, probe)
		}
		if ans != "|||" {
			answered = true
		}
		raw = append(raw, ans)
	}
	if !answered {
		return ""
	}
	return jarm.RawHashToFuzzyHash(strings.Join(raw, ","))
}

func jarmProbe(ctx context.Context, addr string, hello []byte) ([]byte, error) {
	d := scopedDialer(5 * time.Second)
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(hello); err != nil {
		return nil, nil // refused after connecting: a valid (empty) answer
	}
	// The ServerHello is in the first record; its length is in the 5-byte header.
	buf := make([]byte, 1484)
	n, _ := io.ReadAtLeast(conn, buf, 5)
	if n >= 5 {
		want := min(5+(int(buf[3])<<8|int(buf[4])), len(buf))
		for n < want {
			m, err := conn.Read(buf[n:])
			n += m
			if err != nil {
				break
			}
		}
	}
	return buf[:n], nil
}

// parseHello never panics: the bytes come from the scanned server, and a panic
// in this goroutine would take the whole program down.
func parseHello(data []byte, probe jarm.JarmProbeOptions) (ans string) {
	defer func() {
		if recover() != nil {
			ans = "|||"
		}
	}()
	if a, err := jarm.ParseServerHello(data, probe); err == nil && a != "" {
		return a
	}
	return "|||"
}
