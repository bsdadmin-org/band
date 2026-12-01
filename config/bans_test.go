package config

import (
	"testing"
	"time"
)

func TestIgnored(t *testing.T) {
	b := BansConfig{Ignore: []string{"203.0.113.10", "198.51.100.0/24", "2001:db8:1::/48"}}
	if err := b.setup(); err != nil {
		t.Fatal(err)
	}

	ignored := []string{
		"203.0.113.10",     // single address
		"198.51.100.7",     // inside a network
		"2001:db8:1:2::9",  // inside an IPv6 network
		"127.0.0.1", "::1", // loopback, always
		"::ffff:203.0.113.10", // IPv4-mapped form of an ignored address
	}
	for _, ip := range ignored {
		if !b.Ignored(ip) {
			t.Errorf("%s should be ignored", ip)
		}
	}
	for _, ip := range []string{"203.0.113.11", "198.51.101.1", "2001:db8:2::1", "192.0.2.50", "not-an-ip"} {
		if b.Ignored(ip) {
			t.Errorf("%s should not be ignored", ip)
		}
	}
}

func TestIgnoreErrors(t *testing.T) {
	for _, entry := range []string{"192.0.2.300", "192.0.2.0/33", "example.com", "192.0.2.1/24"} {
		b := BansConfig{Ignore: []string{entry}}
		if err := b.setup(); err == nil {
			t.Errorf("ignore entry %q should be rejected", entry)
		}
	}
}

func TestEscalate(t *testing.T) {
	r := RepeatConfig{Factor: 2, MaxDuration: 24 * time.Hour}

	cases := []struct {
		base    time.Duration
		earlier int
		want    time.Duration
	}{
		{time.Hour, 0, time.Hour},
		{time.Hour, 1, 2 * time.Hour},
		{time.Hour, 3, 8 * time.Hour},
		{time.Hour, 5, 24 * time.Hour},      // 32h capped at max
		{time.Hour, 500, 24 * time.Hour},    // no overflow
		{48 * time.Hour, 2, 48 * time.Hour}, // base above max is not shortened
	}
	for _, c := range cases {
		if got := r.Escalate(c.base, c.earlier); got != c.want {
			t.Errorf("Escalate(%v, %d) = %v, want %v", c.base, c.earlier, got, c.want)
		}
	}

	off := RepeatConfig{Factor: 1, MaxDuration: 24 * time.Hour}
	if got := off.Escalate(time.Hour, 5); got != time.Hour {
		t.Errorf("factor 1 should not escalate, got %v", got)
	}
}

func TestRepeatErrors(t *testing.T) {
	for _, r := range []RepeatConfig{{Factor: -1}, {Factor: 101}, {Lookback: "soon"}, {Max: "0"}} {
		b := BansConfig{Repeat: r}
		if err := b.setup(); err == nil {
			t.Errorf("%+v should be rejected", r)
		}
	}
}

func TestManualRuleNameIsReserved(t *testing.T) {
	wantErr(t, map[string]string{"rules.d/r.conf": "rule manual { log maillog; filter f-any; rate 1 in 1m; action log; }\n"},
		`rule name "manual" is reserved for bans made by hand`)
}
