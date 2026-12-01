package config

import (
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	good := map[string]time.Duration{
		"90":  90 * time.Second,
		"90s": 90 * time.Second,
		"5m":  5 * time.Minute,
		"12h": 12 * time.Hour,
		"7d":  7 * 24 * time.Hour,
		" 1h": time.Hour,
	}
	for in, want := range good {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}

	for _, in := range []string{"", "0", "-5m", "5x", "m", "1.5h"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) should fail", in)
		}
	}
}

func TestCompilePatternWrapsValues(t *testing.T) {
	re, err := CompilePattern(`user=(?P<username>{bad})$`, map[string]string{"bad": `root|admin\d*`})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"user=root", "user=admin42"} {
		if !re.MatchString(line) {
			t.Errorf("expected match for %q", line)
		}
	}
	// Without the (?:...) wrapper, "user=" would only bind to "root" and
	// "admin" would match anywhere at end of line.
	if re.MatchString("xadmin") {
		t.Error("alternation leaked out of its placeholder")
	}
}
