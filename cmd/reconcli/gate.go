package main

import (
	"path/filepath"
	"strings"
)

// outPath derives a per-target report path. With one target the path is used
// as is; with several, "{target}" in the path is replaced, or the target is
// inserted before the extension (report.sarif → report_example.com.sarif).
func outPath(path, target string, multi bool) string {
	if path == "" || !multi {
		return strings.ReplaceAll(path, "{target}", target)
	}
	if strings.Contains(path, "{target}") {
		return strings.ReplaceAll(path, "{target}", target)
	}
	ext := filepath.Ext(path)
	return strings.TrimSuffix(path, ext) + "_" + target + ext
}
