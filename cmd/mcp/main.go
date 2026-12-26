package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"attackcanvas/internal/config"
	"attackcanvas/internal/cve"
	"attackcanvas/internal/mcpscan"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Printf("config: %v (using defaults)", err)
	}

	// CVE enrichment is best-effort: without the store the scan still runs.
	var store *cve.Store
	if p, perr := cve.DefaultPath(); perr == nil {
		if st, oerr := cve.Open(p); oerr == nil {
			store = st
			defer store.Close()
		}
	}

	reg := mcpscan.New(cfg, store, nil)
	defer reg.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := newServer(reg).Run(ctx, &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
