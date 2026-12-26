// Package gate evaluates a scan result against a CI severity threshold. It is
// shared by the reconcli CLI (-fail-on) and the MCP server's gate tool, so the
// pass/fail verdict is computed in exactly one place.
package gate

import (
	"fmt"
	"strings"

	"attackcanvas/internal/graph"
)

// severityRank orders severities for the CI gate.
var severityRank = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

// SeverityRank returns the ordinal of a severity (info=1 … critical=5), 0 for
// an unknown or empty value. Case-insensitive.
func SeverityRank(sev string) int { return severityRank[strings.ToLower(strings.TrimSpace(sev))] }

// Hit is one finding/CVE at or above the -fail-on threshold.
type Hit struct {
	Target, Severity, Label string
	KEV                     bool
}

// Evaluate returns the findings and CVEs whose severity is >= threshold.
// A CISA-KEV CVE always counts as critical: it is being exploited right now.
// When onlyIDs is non-nil, only those node ids are considered (new since the
// previous scan).
func Evaluate(target string, d graph.Delta, threshold string, onlyIDs map[string]bool) []Hit {
	min := SeverityRank(threshold)
	if min == 0 {
		return nil
	}
	var hits []Hit
	for _, n := range d.Nodes {
		if n.Type != graph.NodeFinding && n.Type != graph.NodeCVE {
			continue
		}
		if onlyIDs != nil && !onlyIDs[n.ID] {
			continue
		}
		sev, _ := n.Props["severity"].(string)
		sev = strings.ToLower(sev)
		kev, _ := n.Props["known_exploited"].(bool)
		rank := SeverityRank(sev)
		if kev {
			rank = severityRank["critical"]
		}
		if rank >= min {
			hits = append(hits, Hit{Target: target, Severity: sev, Label: n.Label, KEV: kev})
		}
	}
	return hits
}

// Describe renders a hit as a one-line, translatable summary.
func Describe(h Hit) string {
	kev := ""
	if h.KEV {
		kev = " [CISA KEV]"
	}
	return fmt.Sprintf("%s: [%s] %s%s", h.Target, h.Severity, h.Label, kev)
}
