// Package pf manages band's blocks in pf(4) through pfctl(8).
//
// Each pf action from actions.conf gets its own anchor, band/<action>,
// containing a table of banned addresses, a rule that blocks what they send
// and one that blocks what this host sends them:
//
//	table <banned> persist
//	block drop in quick proto tcp from <banned> to any port { 25, 465, 587 }
//	block drop out quick proto tcp from any port { 25, 465, 587 } to <banned>
//
// The second rule matters because pf passes the packets of an existing
// connection before it checks any rule. If a service answers a banned
// address (FreeSWITCH replies to every INVITE it has already received),
// "pass out ... keep state" would open a new connection, and the banned
// address's packets would come back in as replies on it.
//
// band also keeps one anchor of its own, band-api, that lets loopback, the
// peers and each listener's allow list reach the API and blocks everyone
// else from its port:
//
//	table <allow_1> const { 127.0.0.0/8 ::1 192.0.2.0/28 198.51.100.0/24 }
//	pass in quick proto tcp from <allow_1> to 203.0.113.5 port 18443
//	block drop in quick proto tcp from any to 203.0.113.5 port 18443
//
// pf.conf needs two lines, in this order, before its own filter rules:
//
//	anchor "band-api"
//	anchor "band/*"
//
// band-api comes first so a peer that is banned (band/*) still reaches the
// API. The band/* line must not be limited to "in", or pf never checks the
// outgoing rules. Adding or changing pf actions never requires editing
// pf.conf.
package pf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/bsdadmin-org/band/config"
)

const (
	// Root is the parent anchor of every band anchor.
	Root = "band"

	// Table is the name of the address table inside each anchor.
	Table = "banned"

	// APIAnchor holds the rules for the API's listeners.
	APIAnchor = "band-api"

	// batchSize limits how many addresses go into one pfctl call.
	batchSize = 500

	timeout = 30 * time.Second
)

// Firewall runs pfctl.
type Firewall struct {
	pfctl string
}

// New returns a Firewall that uses the pfctl binary at path.
func New(path string) *Firewall {
	return &Firewall{pfctl: path}
}

// Anchor returns the anchor path for a pf action.
func Anchor(action string) string {
	return Root + "/" + action
}

// Ruleset returns the pf rules band loads into an action's anchor: a block
// of what banned addresses send to the action's ports, and of what this
// host sends them from those ports.
func Ruleset(a config.ActionEntry) string {
	proto := ""
	switch p := a.Proto; {
	case p == config.ProtoTCPUDP:
		proto = " proto { tcp udp }"
	case p == config.ProtoTCP || p == config.ProtoUDP:
		proto = " proto " + p
	case len(a.Ports) > 0:
		proto = " proto " + config.ProtoTCP // pf needs a protocol to match ports
	}
	ports := ""
	if len(a.Ports) > 0 {
		list := make([]string, len(a.Ports))
		for i, p := range a.Ports {
			list[i] = p.String()
		}
		ports = " port { " + strings.Join(list, ", ") + " }"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "table <%s> persist\n", Table)
	fmt.Fprintf(&b, "block drop in quick%s from <%s>", proto, Table)
	if ports != "" {
		b.WriteString(" to any" + ports)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "block drop out quick%s from any%s to <%s>\n", proto, ports, Table)
	return b.String()
}

// APIRuleset returns the rules for the band-api anchor: for each listener
// not on loopback, pass loopback, the peers and its allow list to its port,
// then block everyone else from it. It is empty when every listener is on
// loopback.
func APIRuleset(listeners []config.ListenConfig) string {
	var b strings.Builder
	n := 0
	for _, l := range listeners {
		if l.IsLocal() {
			continue
		}
		n++
		to := l.IP
		if ip := net.ParseIP(l.IP); ip != nil && ip.IsUnspecified() {
			to = "any"
		}
		nets := make([]string, 0)
		for _, p := range l.AllowNets() {
			if p.IsSingleIP() {
				nets = append(nets, p.Addr().String())
			} else {
				nets = append(nets, p.String())
			}
		}
		table := fmt.Sprintf("allow_%d", n)
		fmt.Fprintf(&b, "table <%s> const { %s }\n", table, strings.Join(nets, " "))
		fmt.Fprintf(&b, "pass in quick proto tcp from <%s> to %s port %d\n", table, to, l.Port)
		fmt.Fprintf(&b, "block drop in quick proto tcp from any to %s port %d\n", to, l.Port)
	}
	return b.String()
}

// LoadAPI replaces the band-api anchor's rules and tables with ruleset, and
// returns the pass and block rules as pf reports them. An empty ruleset
// clears the anchor.
func (f *Firewall) LoadAPI(ruleset string) ([]string, error) {
	if ruleset == "" {
		return nil, f.ClearAPI()
	}
	if _, err := f.run(ruleset, "-a", APIAnchor, "-f", "-"); err != nil {
		return nil, err
	}
	out, err := f.run("", "-a", APIAnchor, "-s", "rules")
	if err != nil {
		return nil, fmt.Errorf("checking %s after loading: %w", APIAnchor, err)
	}
	var rules []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "pass") || strings.HasPrefix(line, "block") {
			rules = append(rules, line)
		}
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("pfctl reported success but %s has no rules", APIAnchor)
	}
	return rules, nil
}

// ClearAPI removes the band-api anchor's rules and tables.
func (f *Firewall) ClearAPI() error {
	_, rulesErr := f.run("", "-a", APIAnchor, "-F", "rules")
	_, tablesErr := f.run("", "-a", APIAnchor, "-F", "Tables")
	return errors.Join(rulesErr, tablesErr)
}

// Load gives an action's anchor its block rules and an empty table, then
// reads the rules back to confirm pf has them. It returns the block rules as
// pf reports them: pf expands a port list into one rule per port, and
// tcp/udp into one rule per protocol, so an action with three ports over
// tcp/udp has six in each direction.
//
// Loading with -f replaces whatever rules the anchor had, so the anchor does
// not need clearing first; the table is emptied explicitly afterwards.
func (f *Firewall) Load(action string, a config.ActionEntry) ([]string, error) {
	anchor := Anchor(action)
	if _, err := f.run(Ruleset(a), "-a", anchor, "-f", "-"); err != nil {
		return nil, err
	}
	if _, err := f.run("", "-a", anchor, "-t", Table, "-T", "flush"); err != nil {
		return nil, err
	}

	out, err := f.Rules(action)
	if err != nil {
		return nil, fmt.Errorf("checking %s after loading: %w", anchor, err)
	}
	var rules []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "block") {
			rules = append(rules, line)
		}
	}
	hasIn, hasOut := false, false
	for _, r := range rules {
		hasIn = hasIn || strings.HasPrefix(r, "block drop in ")
		hasOut = hasOut || strings.HasPrefix(r, "block drop out ")
	}
	switch {
	case !hasIn:
		return nil, fmt.Errorf("pfctl reported success but %s has no block rule", anchor)
	case !hasOut:
		return nil, fmt.Errorf("pfctl reported success but %s has no block rule for outgoing packets", anchor)
	}
	return rules, nil
}

// Rules returns the rules pf has in an action's anchor, as pfctl -s rules
// prints them.
func (f *Firewall) Rules(action string) (string, error) {
	return f.run("", "-a", Anchor(action), "-s", "rules")
}

// Clear removes the rules and the table from an action's anchor. Rules and
// tables are flushed separately (never "-F all", which also covers global
// pf state), and both are attempted even if one fails.
func (f *Firewall) Clear(action string) error {
	anchor := Anchor(action)
	_, rulesErr := f.run("", "-a", anchor, "-F", "rules")
	_, tablesErr := f.run("", "-a", anchor, "-F", "Tables")
	return errors.Join(rulesErr, tablesErr)
}

// Add puts addresses into an action's table.
func (f *Firewall) Add(action string, ips ...string) error {
	for len(ips) > 0 {
		n := min(len(ips), batchSize)
		args := append([]string{"-a", Anchor(action), "-t", Table, "-T", "add"}, ips[:n]...)
		if _, err := f.run("", args...); err != nil {
			return err
		}
		ips = ips[n:]
	}
	return nil
}

// Delete removes an address from an action's table. Removing an address that
// is not in the table is not an error.
func (f *Firewall) Delete(action, ip string) error {
	_, err := f.run("", "-a", Anchor(action), "-t", Table, "-T", "delete", ip)
	return err
}

// KillStates drops every connection pf has with any of ips, in either
// direction, and returns how many it dropped. It lists pf's states and kills
// each match by its id: "pfctl -k host" does not reach a connection this
// host opened to the address (seen on FreeBSD 15.1, also with
// "-k 0.0.0.0/0 -k host"), and such a connection passes the address's
// packets as replies. A state that ends between the listing and the kill
// is not an error.
func (f *Firewall) KillStates(ips ...string) (int, error) {
	var targets []netip.Prefix
	for _, ip := range ips {
		p, err := parsePrefix(ip)
		if err != nil {
			return 0, err
		}
		targets = append(targets, p)
	}
	if len(targets) == 0 {
		return 0, nil
	}
	out, err := f.run("", "-s", "states", "-vv")
	if err != nil {
		return 0, err
	}
	killed := 0
	var errs []error
	for _, id := range MatchStates(out, targets) {
		if _, err := f.run("", "-k", "id", "-k", id); err != nil {
			errs = append(errs, err)
			continue
		}
		killed++
	}
	return killed, errors.Join(errs...)
}

// parsePrefix reads an address or a network.
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("not an address or network: %q", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an address or network: %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// MatchStates reads the output of "pfctl -s states -vv" and returns the ids,
// as ID/CREATORID, of the states with an address in targets on either side.
// Each state starts with an unindented line such as
//
//	vtnet0 udp 203.0.113.5:5060 -> 192.0.2.7:65337       MULTIPLE:MULTIPLE
//	all tcp 2001:db8::5[22] <- 2001:db8::7[50000] (2001:db8::8[50000])       ESTABLISHED:ESTABLISHED
//
// followed by indented lines, one of them "id: 4823e84500000003 creatorid:
// ec931450".
func MatchStates(out string, targets []netip.Prefix) []string {
	var ids []string
	match := false
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			match = stateHas(line, targets)
			continue
		}
		f := strings.Fields(line)
		if match && len(f) >= 4 && f[0] == "id:" && f[2] == "creatorid:" {
			ids = append(ids, f[1]+"/"+f[3])
			match = false
		}
	}
	return ids
}

// stateHas reports whether a state's first line names an address in
// targets. Addresses are written ADDR:PORT (IPv4), ADDR[PORT] (IPv6) or
// bare, and may be in parentheses (the address before NAT).
func stateHas(line string, targets []netip.Prefix) bool {
	for _, w := range strings.Fields(line) {
		w = strings.Trim(w, "()")
		if i := strings.IndexByte(w, '['); i > 0 {
			w = w[:i]
		} else if strings.Count(w, ":") == 1 {
			w = w[:strings.IndexByte(w, ':')]
		}
		a, err := netip.ParseAddr(w)
		if err != nil {
			continue
		}
		a = a.Unmap()
		for _, t := range targets {
			if t.Contains(a) {
				return true
			}
		}
	}
	return false
}

// Anchors lists the action names that have an anchor under Root, including
// ones left over from actions since removed from actions.conf.
func (f *Firewall) Anchors() ([]string, error) {
	out, err := f.run("", "-a", Root, "-s", "Anchors")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		name := strings.TrimPrefix(strings.TrimSpace(line), Root+"/")
		if name != "" && !strings.Contains(name, "/") {
			names = append(names, name)
		}
	}
	return names, nil
}

// Check returns warnings if pf would not act on band's anchors: pf is
// disabled, the loaded ruleset has no anchor "band/*" line or limits it to
// one direction, or (when api is set, for listeners off loopback) has no
// anchor "band-api" line before it.
func (f *Firewall) Check(api bool) []string {
	info, err := f.run("", "-s", "info")
	if err != nil {
		return []string{fmt.Sprintf("could not query pf: %v", err)}
	}

	var warnings []string
	if strings.Contains(info, "Status: Disabled") {
		warnings = append(warnings, "pf is disabled (enable it with pfctl -e); bans will have no effect")
	}
	rules, err := f.run("", "-s", "rules")
	if err != nil {
		return warnings
	}
	bans := strings.Index(rules, `anchor "`+Root+`/*"`)
	if bans < 0 {
		warnings = append(warnings, `the pf ruleset has no 'anchor "`+Root+`/*"' line; bans will have no effect`)
	} else {
		line := rules[bans:]
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		switch {
		case slices.Contains(f, "in"):
			warnings = append(warnings, `'anchor "`+Root+`/*"' in pf.conf is limited to incoming packets ("in"); `+
				`remove "in", or a banned address can still get through on a connection this host opens to it`)
		case slices.Contains(f, "out"):
			warnings = append(warnings, `'anchor "`+Root+`/*"' in pf.conf is limited to outgoing packets ("out"); `+
				`remove "out", or bans will have no effect`)
		}
	}
	if api {
		apiAt := strings.Index(rules, `anchor "`+APIAnchor+`"`)
		switch {
		case apiAt < 0:
			warnings = append(warnings, `the pf ruleset has no 'anchor "`+APIAnchor+`"' line; pf does not limit who reaches the API `+
				`(band still refuses others itself), and a banned peer cannot reach it`)
		case bans >= 0 && apiAt > bans:
			warnings = append(warnings, `'anchor "`+APIAnchor+`"' comes after 'anchor "`+Root+`/*"' in pf.conf; `+
				`move it before, or a banned peer cannot reach the API`)
		}
	}
	return warnings
}

// run executes pfctl quietly and returns its standard output.
func (f *Firewall) run(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, f.pfctl, append([]string{"-q"}, args...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("pfctl %s: %v: %s", strings.Join(args, " "), err,
			strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}
