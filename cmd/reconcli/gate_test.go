package main

import "testing"

func TestOutPath(t *testing.T) {
	cases := []struct {
		path, target string
		multi        bool
		want         string
	}{
		{"r.sarif", "a.com", false, "r.sarif"},
		{"r.sarif", "a.com", true, "r_a.com.sarif"},
		{"out/{target}.html", "a.com", true, "out/a.com.html"},
		{"out/{target}.html", "a.com", false, "out/a.com.html"},
		{"", "a.com", true, ""},
	}
	for _, c := range cases {
		if got := outPath(c.path, c.target, c.multi); got != c.want {
			t.Errorf("outPath(%q,%q,%v) = %q want %q", c.path, c.target, c.multi, got, c.want)
		}
	}
}
