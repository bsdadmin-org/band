package main

import (
	"reflect"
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

func TestFilterBans(t *testing.T) {
	bans := []banReply{
		{IP: "192.0.2.1"}, {IP: "192.0.2.15"}, {IP: "198.51.100.2"},
		{IP: "2001:db8::1"}, {IP: "2001:db8:ab::2"},
	}
	ips := func(bs []banReply) []string {
		var out []string
		for _, b := range bs {
			out = append(out, b.IP)
		}
		return out
	}

	cases := map[string][]string{
		"":          {"192.0.2.1", "192.0.2.15", "198.51.100.2", "2001:db8::1", "2001:db8:ab::2"},
		"192.0.2.":  {"192.0.2.1", "192.0.2.15"},
		"192.0.2.1": {"192.0.2.1", "192.0.2.15"}, // matches anywhere, so .15 too
		".2":        {"192.0.2.1", "192.0.2.15", "198.51.100.2"},
		"100":       {"198.51.100.2"},
		"2001:DB8:": {"2001:db8::1", "2001:db8:ab::2"}, // case ignored
		"::2":       {"2001:db8:ab::2"},
		"10.0.0.":   nil,
	}
	for pattern, want := range cases {
		if got := ips(filterBans(bans, pattern)); !reflect.DeepEqual(got, want) {
			t.Errorf("filterBans(%q) = %v, want %v", pattern, got, want)
		}
	}
}
