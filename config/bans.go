package config

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// ManualRule is the rule name recorded for bans made by hand through the
// API or the "band ban" command. No rule may use it as its name.
const ManualRule = "manual"

// BansConfig holds band.conf's ignore and repeat directives.
type BansConfig struct {
	// Ignore lists addresses and networks band never bans, e.g.
	// "203.0.113.10" or "198.51.100.0/24". Loopback is always added. Peers
	// are not: they can be banned like anyone, and keep their access to
	// band's API through pf (see pf.APIRuleset).
	Ignore []string

	Repeat RepeatConfig

	ignoreNets []netip.Prefix
}

// RepeatConfig lengthens bans for repeat offenders. Each earlier ban of the
// same IP within Lookback, under any rule, multiplies the bantime by Factor,
// up to Max:
//
//	bantime x Factor^(earlier bans)
//
// Factor 1 turns escalation off.
type RepeatConfig struct {
	Factor   int
	Lookback string
	Max      string

	LookbackDuration time.Duration
	MaxDuration      time.Duration
}

// Defaults used when band.conf has no repeat directive, or leaves a value out.
const (
	defaultRepeatFactor   = 1 // escalation off
	defaultRepeatLookback = "30d"
	defaultRepeatMax      = "30d"
)

// always-ignored networks: IPv4 and IPv6 loopback.
var loopback = []string{"127.0.0.0/8", "::1/128"}

// setup validates the bans section and builds the ignore list, adding
// loopback.
func (b *BansConfig) setup() error {
	entries := append([]string{}, loopback...)
	entries = append(entries, b.Ignore...)

	b.ignoreNets = nil
	for _, entry := range entries {
		prefix, err := parseIPOrNetwork(entry)
		if err != nil {
			return fmt.Errorf("ignore: %w", err)
		}
		b.ignoreNets = append(b.ignoreNets, prefix)
	}

	r := &b.Repeat
	if r.Factor == 0 {
		r.Factor = defaultRepeatFactor
	}
	if r.Factor < 1 || r.Factor > 100 {
		return fmt.Errorf("repeat factor must be a whole number from 1 to 100")
	}
	if r.Lookback == "" {
		r.Lookback = defaultRepeatLookback
	}
	if r.Max == "" {
		r.Max = defaultRepeatMax
	}
	var err error
	if r.LookbackDuration, err = ParseDuration(r.Lookback); err != nil {
		return fmt.Errorf("repeat lookback: %w", err)
	}
	if r.MaxDuration, err = ParseDuration(r.Max); err != nil {
		return fmt.Errorf("repeat max: %w", err)
	}
	return nil
}

// parseIPOrNetwork accepts "192.0.2.1", "2001:db8::1", "192.0.2.0/24" or
// "2001:db8::/32". A single address becomes a /32 or /128.
func parseIPOrNetwork(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an IP address or network", s)
		}
		if p != p.Masked() {
			return netip.Prefix{}, fmt.Errorf("%q has host bits set; did you mean %s?", s, p.Masked())
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or network", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Ignored reports whether ip is on the ignore list. An unparsable address
// is not ignored (the caller rejects it separately).
func (b BansConfig) Ignored(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range b.ignoreNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Escalate returns the bantime for an IP with the given number of earlier
// bans within the lookback period: base x Factor^earlier, capped at Max.
// A base bantime longer than Max is never shortened.
func (r RepeatConfig) Escalate(base time.Duration, earlier int) time.Duration {
	if r.Factor <= 1 || earlier <= 0 || base <= 0 {
		return base
	}
	d := base
	for i := 0; i < earlier; i++ {
		d *= time.Duration(r.Factor)
		if d >= r.MaxDuration || d <= 0 { // d <= 0 guards against overflow
			return max(r.MaxDuration, base)
		}
	}
	return d
}
