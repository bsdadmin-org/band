package pf

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bsdadmin-org/band/config"
)

func ports(t *testing.T, specs ...string) []config.PortRange {
	t.Helper()
	var out []config.PortRange
	for _, s := range specs {
		p, err := config.ParsePortRange(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func TestRuleset(t *testing.T) {
	cases := []struct {
		name   string
		action config.ActionEntry
		want   string
	}{
		{
			"all traffic",
			config.ActionEntry{Type: "pf"},
			"block drop in quick from <banned>\n" +
				"block drop out quick from any to <banned>",
		},
		{
			"ports default to tcp",
			config.ActionEntry{Type: "pf", Ports: ports(t, "25", "465", "587")},
			"block drop in quick proto tcp from <banned> to any port { 25, 465, 587 }\n" +
				"block drop out quick proto tcp from any port { 25, 465, 587 } to <banned>",
		},
		{
			"range and both protocols",
			config.ActionEntry{Type: "pf", Proto: "tcp/udp", Ports: ports(t, "53", "8000-8100")},
			"block drop in quick proto { tcp udp } from <banned> to any port { 53, 8000:8100 }\n" +
				"block drop out quick proto { tcp udp } from any port { 53, 8000:8100 } to <banned>",
		},
		{
			"protocol without ports",
			config.ActionEntry{Type: "pf", Proto: "udp"},
			"block drop in quick proto udp from <banned>\n" +
				"block drop out quick proto udp from any to <banned>",
		},
	}
	for _, c := range cases {
		want := "table <banned> persist\n" + c.want + "\n"
		if got := Ruleset(c.action); got != want {
			t.Errorf("%s:\n got: %q\nwant: %q", c.name, got, want)
		}
	}
}

// fakePfctl is a stand-in for pfctl(8) written in sh. It records every call,
// stores rules loaded with -f per anchor and prints them for -s rules, and
// fails "-F all". If a file named "drop" exists next to it, it accepts -f
// but keeps no rules, like a load that silently does nothing. If a file
// named "pfout" exists, -s rules prints it instead, to imitate real pfctl
// output. -s states prints the file "states".
const fakePfctl = `#!/bin/sh
dir=$(dirname "$0")
echo "$*" >> "$dir/calls"
anchor=""
while [ $# -gt 0 ]; do
	case "$1" in
	-a) anchor=$(echo "$2" | tr / _); shift ;;
	-f) if [ -f "$dir/drop" ]; then cat > /dev/null; else cat > "$dir/rules.$anchor"; fi ;;
	-s) if [ "$2" = rules ]; then
	        if [ -f "$dir/pfout" ]; then cat "$dir/pfout"; else cat "$dir/rules.$anchor" 2>/dev/null; fi
	    fi
	    [ "$2" = states ] && cat "$dir/states" 2>/dev/null; shift ;;
	-F) [ "$2" = all ] && { echo "pfctl: -F all failed" >&2; exit 1; }
	    [ "$2" = rules ] && rm -f "$dir/rules.$anchor"; shift ;;
	esac
	shift
done
exit 0
`

func newFake(t *testing.T) (*Firewall, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "pfctl")
	if err := os.WriteFile(path, []byte(fakePfctl), 0755); err != nil {
		t.Fatal(err)
	}
	return New(path), dir
}

func calls(t *testing.T, dir string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "calls"))
	return string(b)
}

func TestLoadDoesNotDependOnFlushAll(t *testing.T) {
	fw, dir := newFake(t)

	rules, err := fw.Load("block-ssh", config.ActionEntry{Type: "pf", Ports: ports(t, "22")})
	if err != nil {
		t.Fatalf("Load failed: %v\ncalls:\n%s", err, calls(t, dir))
	}
	want := []string{
		"block drop in quick proto tcp from <banned> to any port { 22 }",
		"block drop out quick proto tcp from any port { 22 } to <banned>",
	}
	if !slices.Equal(rules, want) {
		t.Errorf("Load returned %q, want %q", rules, want)
	}
	if strings.Contains(calls(t, dir), "-F all") {
		t.Errorf("Load must not use -F all; calls:\n%s", calls(t, dir))
	}
	for _, want := range []string{"-a band/block-ssh -f -", "-a band/block-ssh -t banned -T flush", "-a band/block-ssh -s rules"} {
		if !strings.Contains(calls(t, dir), want) {
			t.Errorf("expected call %q; calls:\n%s", want, calls(t, dir))
		}
	}
}

// pf expands a port list into one rule per port and protocol; Load must
// return all of them, as real pfctl prints them on FreeBSD.
func TestLoadReturnsEveryExpandedRule(t *testing.T) {
	fw, dir := newFake(t)
	pfout := `table <banned> persist
block drop in quick proto tcp from <banned> to any port = http
block drop in quick proto tcp from <banned> to any port = https
block drop in quick proto udp from <banned> to any port = http
block drop in quick proto udp from <banned> to any port = https
block drop out quick proto tcp from any port = http to <banned>
block drop out quick proto tcp from any port = https to <banned>
block drop out quick proto udp from any port = http to <banned>
block drop out quick proto udp from any port = https to <banned>
`
	if err := os.WriteFile(filepath.Join(dir, "pfout"), []byte(pfout), 0644); err != nil {
		t.Fatal(err)
	}
	rules, err := fw.Load("block-web", config.ActionEntry{Type: "pf", Proto: "tcp/udp", Ports: ports(t, "80", "443")})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSpace(pfout), "\n")[1:]
	if strings.Join(rules, "\n") != strings.Join(want, "\n") {
		t.Errorf("Load returned\n%s\nwant\n%s", strings.Join(rules, "\n"), strings.Join(want, "\n"))
	}
}

func TestLoadReportsMissingRules(t *testing.T) {
	fw, dir := newFake(t)
	if err := os.WriteFile(filepath.Join(dir, "drop"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Load("block-ssh", config.ActionEntry{Type: "pf"}); err == nil ||
		!strings.Contains(err.Error(), "no block rule") {
		t.Errorf("Load should report that the anchor has no rule, got %v", err)
	}
}

// A load that keeps the incoming rule but not the outgoing one is an error:
// without it, a connection this host opens to a banned address passes the
// address's packets.
func TestLoadReportsMissingOutgoingRule(t *testing.T) {
	fw, dir := newFake(t)
	pfout := "table <banned> persist\nblock drop in quick proto tcp from <banned> to any port = ssh\n"
	if err := os.WriteFile(filepath.Join(dir, "pfout"), []byte(pfout), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Load("block-ssh", config.ActionEntry{Type: "pf", Ports: ports(t, "22")}); err == nil ||
		!strings.Contains(err.Error(), "no block rule for outgoing packets") {
		t.Errorf("Load should report the missing outgoing rule, got %v", err)
	}
}

func TestClearFlushesRulesAndTables(t *testing.T) {
	fw, dir := newFake(t)
	if _, err := fw.Load("block-ssh", config.ActionEntry{Type: "pf"}); err != nil {
		t.Fatal(err)
	}
	if err := fw.Clear("block-ssh"); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	got := calls(t, dir)
	for _, want := range []string{"-a band/block-ssh -F rules", "-a band/block-ssh -F Tables"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected call %q; calls:\n%s", want, got)
		}
	}
	if strings.Contains(got, "-F all") {
		t.Errorf("Clear must not use -F all; calls:\n%s", got)
	}
	if rules, _ := fw.Rules("block-ssh"); rules != "" {
		t.Errorf("rules left after Clear: %q", rules)
	}
}

func TestParsePortRangeErrors(t *testing.T) {
	for _, s := range []string{"0", "65536", "abc", "100-50", "1-", "-5", "22-x"} {
		if _, err := config.ParsePortRange(s); err == nil {
			t.Errorf("ParsePortRange(%q) should fail", s)
		}
	}
}

// loadListeners loads the sample configuration with band.conf replaced,
// its peer lines going to peers.conf, and returns its listeners.
func loadListeners(t *testing.T, bandConf string) []config.ListenConfig {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../conf")); err != nil {
		t.Fatal(err)
	}
	var band, peers []string
	for _, l := range strings.SplitAfter(bandConf, "\n") {
		if strings.HasPrefix(l, "peer ") {
			peers = append(peers, l)
		} else {
			band = append(band, l)
		}
	}
	bandConf = strings.Join(band, "") + "email { to root@example.com; }\n"
	if err := os.WriteFile(filepath.Join(dir, "band.conf"), []byte(bandConf), 0600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "peers.conf")
	if err := os.WriteFile(p, []byte(strings.Join(peers, "")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Band.Listen
}

func TestAPIRuleset(t *testing.T) {
	ls := loadListeners(t, `
listen 127.0.0.1 8080;
listen 203.0.113.5 18443 allow 198.51.100.0/24;
listen :: 9443;
peer mx2 { url http://192.0.2.10:18443; secret "a long enough secret"; address 192.0.2.16/28 2001:db8:10::/64; }
peer mx3 { url http://[2001:db8::3]:18443; secret "another long secret!"; }
`)
	want := `table <allow_1> const { 127.0.0.0/8 ::1 198.51.100.0/24 192.0.2.16/28 2001:db8:10::/64 192.0.2.10 2001:db8::3 }
pass in quick proto tcp from <allow_1> to 203.0.113.5 port 18443
block drop in quick proto tcp from any to 203.0.113.5 port 18443
table <allow_2> const { 127.0.0.0/8 ::1 192.0.2.16/28 2001:db8:10::/64 192.0.2.10 2001:db8::3 }
pass in quick proto tcp from <allow_2> to any port 9443
block drop in quick proto tcp from any to any port 9443
`
	if got := APIRuleset(ls); got != want {
		t.Errorf("APIRuleset:\n%s\nwant\n%s", got, want)
	}
	if got := APIRuleset(loadListeners(t, "listen 127.0.0.1 8080;\nlisten ::1 8081;\n")); got != "" {
		t.Errorf("loopback listeners only: %q", got)
	}
}

func TestLoadAPIAndClear(t *testing.T) {
	fw, dir := newFake(t)
	rules, err := fw.LoadAPI("table <allow_1> const { ::1 }\npass in quick proto tcp from <allow_1> to any port 18443\n" +
		"block drop in quick proto tcp from any to any port 18443\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || !strings.HasPrefix(rules[0], "pass") || !strings.HasPrefix(rules[1], "block") {
		t.Errorf("LoadAPI returned %q", rules)
	}
	if !strings.Contains(calls(t, dir), "-a band-api -f -") {
		t.Errorf("calls:\n%s", calls(t, dir))
	}
	// an empty ruleset clears the anchor
	if _, err := fw.LoadAPI(""); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-a band-api -F rules", "-a band-api -F Tables"} {
		if !strings.Contains(calls(t, dir), want) {
			t.Errorf("expected call %q; calls:\n%s", want, calls(t, dir))
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "drop"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := fw.LoadAPI("pass in quick all\n"); err == nil || !strings.Contains(err.Error(), "no rules") {
		t.Errorf("a load that keeps nothing: %v", err)
	}
}

func TestCheckAPIAnchorOrder(t *testing.T) {
	cases := []struct {
		rules, want string
	}{
		{"anchor \"band-api\" all\nanchor \"band/*\" all\n", ""},
		{"anchor \"band/*\" all\n", `no 'anchor "band-api"' line`},
		{"anchor \"band/*\" all\nanchor \"band-api\" all\n", `'anchor "band-api"' comes after 'anchor "band/*"'`},
	}
	for _, c := range cases {
		fw, dir := newFake(t)
		if err := os.WriteFile(filepath.Join(dir, "pfout"), []byte(c.rules), 0644); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(fw.Check(true), "\n")
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("rules %q: warnings %q, want %q", c.rules, got, c.want)
		}
		if w := fw.Check(false); len(w) != 0 {
			t.Errorf("without public listeners, band-api is not checked: %q", w)
		}
	}
}

func TestCheckAnchorDirection(t *testing.T) {
	cases := []struct {
		rules, want string
	}{
		{"anchor \"band/*\" all\n", ""},
		{"anchor \"band/*\" on vtnet0 all\n", ""},
		{"anchor \"band/*\" in on vtnet0 all\n", `limited to incoming packets`},
		{"anchor \"band/*\" in all\n", `limited to incoming packets`},
		{"anchor \"band/*\" out on vtnet0 all\n", `limited to outgoing packets`},
		// only the band/* line counts
		{"anchor \"blocklistd/*\" in on vtnet0 all\nanchor \"band/*\" on vtnet0 all\npass in all\n", ""},
	}
	for _, c := range cases {
		fw, dir := newFake(t)
		if err := os.WriteFile(filepath.Join(dir, "pfout"), []byte(c.rules), 0644); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(fw.Check(false), "\n")
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("rules %q: warnings %q, want %q", c.rules, got, c.want)
		}
	}
}

// statesOut is "pfctl -s states -vv" output as FreeBSD 15.1 prints it, with
// a NAT state and a TCP state's extra line.
const statesOut = `No ALTQ support in kernel
vtnet0 udp 203.0.113.5:5060 -> 192.0.2.7:65337       MULTIPLE:MULTIPLE
   age 00:10:02, expires in 00:02:00, 2101:2101 pkts, 851313:612000 bytes, rule 31
   id: 40a7106b00000000 creatorid: ec931450
   origif: vtnet0
vtnet0 udp 203.0.113.5:5060 <- 192.0.2.7:65337       MULTIPLE:MULTIPLE
   age 00:10:05, expires in 00:02:00, 3:3 pkts, 1200:1100 bytes, rule 12
   id: 40a7106b00000001 creatorid: ec931450
   origif: vtnet0
vtnet0 tcp 203.0.113.5:22 <- 192.0.2.70:50000       ESTABLISHED:ESTABLISHED
   [1447316884 + 65536] wscale 8  [508889117 + 65792] wscale 12
   age 00:01:20, expires in 23:59:52, 6:6 pkts, 366:2061 bytes, rule 9
   id: 40a7106b00000002 creatorid: ec931450
   origif: vtnet0
all tcp 2001:db8::5[443] <- 2001:db8::7[50000]       ESTABLISHED:ESTABLISHED
   [862411075 + 66560] wscale 8  [3854184694 + 66304] wscale 10
   age 00:01:20, expires in 23:59:10, 12:13 pkts, 2939:6730 bytes, rule 9
   id: 40a7106b00000003 creatorid: 00000002
   origif: vtnet0
vtnet0 tcp 198.51.100.9:40000 (10.0.0.9:40000) -> 192.0.2.80:25       ESTABLISHED:ESTABLISHED
   age 00:00:05, expires in 23:59:55, 4:4 pkts, 300:300 bytes, rule 40
   id: 40a7106b00000004 creatorid: ec931450
   origif: vtnet0
vtnet0 icmp 203.0.113.5:4711 <- 192.0.2.77:4711       0:0
   age 00:00:01, expires in 00:00:10, 1:1 pkts, 84:84 bytes, rule 11
   id: 40a7106b00000005 creatorid: ec931450
   origif: vtnet0
`

func TestMatchStates(t *testing.T) {
	cases := []struct {
		targets []string
		want    []string
	}{
		// both directions, the outgoing one included
		{[]string{"192.0.2.7"}, []string{"40a7106b00000000/ec931450", "40a7106b00000001/ec931450"}},
		// only the exact address: 192.0.2.70 and .77 are not 192.0.2.7
		{[]string{"192.0.2.70"}, []string{"40a7106b00000002/ec931450"}},
		{[]string{"2001:DB8::7"}, []string{"40a7106b00000003/00000002"}},
		// an address before NAT, in parentheses
		{[]string{"10.0.0.9"}, []string{"40a7106b00000004/ec931450"}},
		{[]string{"192.0.2.77"}, []string{"40a7106b00000005/ec931450"}},
		{[]string{"192.0.2.80", "2001:db8::7"}, []string{"40a7106b00000003/00000002", "40a7106b00000004/ec931450"}},
		{[]string{"192.0.2.64/28"}, []string{"40a7106b00000002/ec931450", "40a7106b00000005/ec931450"}},
		{[]string{"198.51.100.200"}, nil},
	}
	for _, c := range cases {
		var targets []netip.Prefix
		for _, s := range c.targets {
			p, err := parsePrefix(s)
			if err != nil {
				t.Fatal(err)
			}
			targets = append(targets, p)
		}
		if got := MatchStates(statesOut, targets); !slices.Equal(got, c.want) {
			t.Errorf("%v: got %q, want %q", c.targets, got, c.want)
		}
	}
}

func TestKillStatesByID(t *testing.T) {
	fw, dir := newFake(t)
	if err := os.WriteFile(filepath.Join(dir, "states"), []byte(statesOut), 0644); err != nil {
		t.Fatal(err)
	}
	n, err := fw.KillStates("192.0.2.7", "2001:db8::7")
	if err != nil || n != 3 {
		t.Fatalf("KillStates: %d, %v\ncalls:\n%s", n, err, calls(t, dir))
	}
	got := calls(t, dir)
	for _, want := range []string{"-q -s states -vv", "-q -k id -k 40a7106b00000000/ec931450",
		"-q -k id -k 40a7106b00000001/ec931450", "-q -k id -k 40a7106b00000003/00000002"} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("expected call %q; calls:\n%s", want, got)
		}
	}
	if strings.Count(got, "-s states") != 1 {
		t.Errorf("the states are listed once for all addresses; calls:\n%s", got)
	}
	if strings.Contains(got, "-k 192.0.2.7") {
		t.Errorf("kills go by id, not by address; calls:\n%s", got)
	}

	if n, err := fw.KillStates(); n != 0 || err != nil {
		t.Errorf("no addresses: %d, %v", n, err)
	}
	if _, err := fw.KillStates("192.0.2.300"); err == nil {
		t.Error("an invalid address is an error")
	}
}
