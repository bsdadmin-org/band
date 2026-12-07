package main

import (
	"testing"
	"time"
)

func TestFormatRemaining(t *testing.T) {
	cases := map[time.Duration]string{
		24*time.Hour - time.Minute:      "23h59m",
		24*time.Hour - 20*time.Second:   "1d",
		2 * time.Hour:                   "2h",
		45*time.Minute + 20*time.Second: "45m",
		7*24*time.Hour - time.Minute:    "6d23h59m",
		7 * 24 * time.Hour:              "7d",
		20 * time.Second:                "0s",
		-time.Minute:                    "0s",
	}
	for d, want := range cases {
		if got := formatRemaining(d); got != want {
			t.Errorf("formatRemaining(%v) = %q, want %q", d, got, want)
		}
	}
}
