// Command attackcanvas-mcp is a Model Context Protocol server that lets an AI
// coding agent (Claude Code, Codex, OpenCode) drive AttackCanvas: start a scan,
// poll it, and pull structured findings and reports. It speaks MCP over stdio
// and runs the same scan engine as the GUI and reconcli.
//
// Scans are asynchronous: start_scan returns a scan_id at once, and the agent
// polls scan_status / get_findings. Active probing runs only when the caller
// passes authorized:true — otherwise the server refuses, so an autonomous agent
// can never launch active probes by accident.
package main

import (
	"attackcanvas/internal/mcpscan"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const version = "dev"

// newServer builds the MCP server and registers every AttackCanvas tool against
// the given scan registry.
func newServer(reg *mcpscan.Registry) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "attackcanvas", Version: version}, nil)
	registerScanTools(s, reg)
	registerResultTools(s, reg)
	registerHistoryTools(s, reg)
	return s
}
