package pf

import (
	"os"
	"path/filepath"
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
			"block drop in quick from <banned>",
		},
		{
			"ports default to tcp",
			config.ActionEntry{Type: "pf", Ports: ports(t, "25", "465", "587")},
			"block drop in quick proto tcp from <banned> to any port { 25, 465, 587 }",
		},
		{
			"range and both protocols",
			config.ActionEntry{Type: "pf", Proto: "tcp/udp", Ports: ports(t, "53", "8000-8100")},
			"block drop in quick proto { tcp udp } from <banned> to any port { 53, 8000:8100 }",
		},
		{
			"protocol without ports",
			config.ActionEntry{Type: "pf", Proto: "udp"},
			"block drop in quick proto udp from <banned>",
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
// output.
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
	    fi; shift ;;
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
	if want := "block drop in quick proto tcp from <banned> to any port { 22 }"; len(rules) != 1 || rules[0] != want {
		t.Errorf("Load returned %q, want [%q]", rules, want)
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

// loadListeners loads the sample configuration with band.conf replaced, and
// returns its listeners.
func loadListeners(t *testing.T, bandConf string) []config.ListenConfig {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../conf")); err != nil {
		t.Fatal(err)
	}
	bandConf += "email { to root@example.com; }\n"
	if err := os.WriteFile(filepath.Join(dir, "band.conf"), []byte(bandConf), 0600); err != nil {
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
