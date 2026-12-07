package config

// Tests of loading configuration directories: the directive syntax as each
// file uses it, every error message the specification requires, defaults,
// rules.local and overrides.

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bsdadmin-org/band/internal/testcert"
)

// baseFiles is a minimal valid configuration. layout writes it, with files
// replacing or adding to it ("" deletes a file).
var baseFiles = map[string]string{
	"band.conf":    "listen 127.0.0.1 8080;\nuser admin secret s3cret;\n",
	"logs.conf":    "log authlog /var/log/auth.log;\nlog maillog /var/log/maillog;\n",
	"actions.conf": "pf block-ssh ports 22;\npf block-all;\nexec notify cmd \"/bin/echo {ip}\" unban \"/bin/echo un {ip}\";\n",
	"filters.d/a.conf": `
filter f-user {
    pattern 'Invalid user (?P<username>(?i:{bad})) from (?P<ip>[0-9a-f.:]+)$';
    vars    bad;
}
filter f-any {
    pattern 'Failed for \S+ from (?P<ip>[0-9a-f.:]+)$';
}
filter f-user2 {
    pattern 'Bad login (?P<username>(?i:{bad})) from (?P<ip>[0-9a-f.:]+)$';
    vars    bad;
}
filter f-domain {
    pattern 'Bad login \S+@(?P<domain>{dom}) from (?P<ip>[0-9a-f.:]+)$';
    vars    dom;
}
`,
	"rules.d/r.conf": `
rule r1 {
    log    authlog;
    filter f-user bad='root';
    filter f-user2 bad='root';
    filter f-domain dom='spam\.example';
    rate   2 in 10m;
    action block-ssh bantime 1h;
    action log;
}
rule r2 {
    log    authlog;
    filter f-any;
    rate   3 in 10m;
    action block-ssh bantime 15m;
}
`,
}

func layout(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	all := map[string]string{}
	for k, v := range baseFiles {
		all[k] = v
	}
	for k, v := range files {
		all[k] = v
	}
	for name, body := range all {
		if body == "" {
			continue
		}
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func mustLoad(t *testing.T, files map[string]string) *Config {
	t.Helper()
	cfg, err := Load(layout(t, files))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg
}

func wantErr(t *testing.T, files map[string]string, want string) {
	t.Helper()
	_, err := Load(layout(t, files))
	if err == nil {
		t.Errorf("want error containing %q, loaded without error", want)
		return
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("want error containing\n  %s\ngot\n  %s", want, err)
	}
}

// ── syntax ──────────────────────────────────────────────────────────────────

func TestSyntaxForms(t *testing.T) {
	cfg := mustLoad(t, map[string]string{"actions.conf": "# comment\npf block-ssh   # trailing comment\n" +
		"   ports 22\n   kill_states no;\n" +
		"exec x cmd \"/bin/echo a \\\"b\\\"\nsecond line\" flush '/bin/echo \\d';\n"})
	a := cfg.Actions.Actions["block-ssh"]
	if !reflect.DeepEqual(a.Ports, []PortRange{{22, 22}}) || a.ShouldKillStates() {
		t.Errorf("a directive may wrap lines: %+v", a)
	}
	if got := cfg.Actions.Actions["x"].Cmd; got != "/bin/echo a \"b\"\nsecond line" {
		t.Errorf("a string spans lines and keeps its escapes: %q", got)
	}
	if got := cfg.Actions.Actions["x"].Flush; got != `/bin/echo \d` {
		t.Errorf("a literal string keeps backslashes: %q", got)
	}
}

func TestSyntaxErrors(t *testing.T) {
	cases := []struct {
		files map[string]string
		want  string
	}{
		{map[string]string{"logs.conf": "# logs\nlog authlog /var/log/auth.log\nlog maillog /var/log/maillog;\n"},
			`logs.conf: line 2: missing ";" after "log authlog /var/log/auth.log"`},
		{map[string]string{"logs.conf": "log authlog /var/log/auth.log"},
			`logs.conf: line 1: missing ";" after "log authlog /var/log/auth.log"`},
		{map[string]string{"rules.d/r.conf": "rule r1 {\n  log authlog;\n  filter f-any;\n  rate 1 in 1m;\n  action log;\n\n"},
			"rules.d/r.conf: line 7: unexpected end of file; the block opened at line 1 is not closed"},
		{map[string]string{"band.conf": "listen 127.0.0.1 8080;\nlisen 198.51.100.4 1;\n"},
			`band.conf: line 2: unknown directive "lisen"; band.conf takes listen, tls, database, retention, mta, email, pf, ignore, repeat and user`},
		{map[string]string{"band.conf": "listen 127.0.0.1 8080;\nuser admin role x;\n"},
			`band.conf: line 2: user "admin": unknown keyword "role"; user takes secret`},
		{map[string]string{"rules.d/r.conf": "rule r1 {\n  log authlog;\n  limt 2;\n}\n"},
			`rules.d/r.conf: line 3: rule "r1": unknown directive "limt"; a rule takes log, filter, rate, action and repeat`},
		{map[string]string{"rules.d/r.conf": "rule r1 { log authlog; filter f-any; rate 1 in 1m; action log; }\nrule r1 { log authlog; filter f-any; rate 1 in 1m; action log; }\n"},
			`rules.d/r.conf: line 2: rule "r1" already defined at line 1`},
		{map[string]string{"band.conf": "listen 127.0.0.1;\n"}, "listen takes an address and a port"},
		{map[string]string{"band.conf": "listen 127.0.0.1 8080 9090;\n"}, "too many arguments"},
		{map[string]string{"band.conf": "user admin secret x;\n"}, "band.conf: listen is required"},
		{map[string]string{"logs.conf": "log \"authlog\" /var/log/auth.log;\n"}, `a log name must be a bare word, not "authlog"`},
		{map[string]string{"band.conf": "listen 127.0.0.1 8080;\ndatabase /a.db;\ndatabase /b.db;\n"},
			`band.conf: line 3: "database" is already given at line 2`},
		{map[string]string{"logs.conf": "log a /x;\nlog a /y;\n"}, `logs.conf: line 2: log "a" already defined at line 1`},
		{map[string]string{"logs.conf": "log a /x/[ab;\n"}, "malformed wildcard"},
		{map[string]string{"logs.conf": "log a /x /y/*.log z.log;\n"}, `log "a": "z.log" must be an absolute path`},
		{map[string]string{"logs.conf": "log a /x/*.log /y /x/*.log;\n"}, `log "a": /x/*.log is given twice`},
		{map[string]string{"logs.conf": "log a /x /y/[ab;\n"}, `malformed wildcard in "/y/[ab"`},
		{map[string]string{"logs.conf": "log a;\n"}, "log takes a name and one or more paths"},
		{map[string]string{"logs.conf": "log a x.log;\n"}, "must be an absolute path"},
		{map[string]string{"band.conf": "listen 127.0.0.1 8080;\n}\n"}, `unexpected "}"`},
		{map[string]string{"rules.d/r.conf": "rule r1 { log authlog; filter f-any bad = 'x'; rate 1 in 1m; action log; }\n"}, `unexpected "="`},
		{map[string]string{"rules.d/r.conf": "rule r1 { log authlog; filter f-any; rate 1 in 1m; action log bantme 1h; }\n"},
			`unknown keyword "bantme"; an action line takes bantime`},
		{map[string]string{"band.conf": "listen 127.0.0.1 8080;\nemail to x@example.com;\n"}, `"email" needs a block`},
		{map[string]string{"band.conf": "listen 127.0.0.1 8080 { }\n"}, `"listen" takes no block`},
		{map[string]string{"band.conf": "listen 127.0.0.1 8080;\nuser admin secret 'unterminated;\n"}, "unterminated '...' string"},
	}
	for _, c := range cases {
		wantErr(t, c.files, c.want)
	}
}

// ── filters ─────────────────────────────────────────────────────────────────

func TestFilterErrors(t *testing.T) {
	cases := []struct{ filters, rules, want string }{
		{"filter f { pattern 'no ip here'; }\n", "rule r1 { log authlog; filter f; rate 1 in 1m; action log; }\n", "captures no address"},
		{"filter f { pattern '(?P<ip>x)(a'; }\n", "", `filter "f": invalid pattern`},
		{"filter f { pattern '(?P<ip>x)(a)\\1'; }\n", "", "invalid pattern"},
		{"filter f { pattern '(?P<ip>x){a}'; }\n", "", "the pattern uses {a} but vars does not declare a"},
		{"filter f { pattern '(?P<ip>x)'; vars a; }\n", "", "vars declares a but the pattern has no {a}"},
		{"filter f { capture '(?P<ip>x)'; }\n", "", `filter "f": has no pattern`},
		{"filter f { pattern '(?P<ip>x)'; patern 'y'; }\n", "", `filter "f": unknown directive "patern"; a filter takes pattern, capture and vars`},
	}
	for _, c := range cases {
		files := map[string]string{"filters.d/a.conf": c.filters}
		if c.rules != "" {
			files["rules.d/r.conf"] = c.rules
		} else {
			files["rules.d/r.conf"] = "rule r0 { log authlog; filter f; rate 1 in 1m; action log; }\n"
			if !strings.Contains(c.filters, "{a}") && !strings.Contains(c.filters, "vars") {
				files["filters.d/b.conf"] = ""
			}
		}
		wantErr(t, files, c.want)
	}
}

func TestPlaceholdersSkipCountsAndEscapes(t *testing.T) {
	got := Placeholders(`\d{4} \{x} \p{L}+ {bad-users} {a_1} {bad-users}`)
	if !reflect.DeepEqual(got, []string{"bad-users", "a_1"}) {
		t.Errorf("Placeholders = %v", got)
	}
}

func TestCompilePatternIsSinglePass(t *testing.T) {
	re, err := CompilePattern(`^{a}-{b}$`, map[string]string{"a": `\{b\}`, "b": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !re.MatchString("{b}-x") {
		t.Errorf("text put in from one value must not be scanned again: %s", re)
	}
}

func TestRuleVariables(t *testing.T) {
	wantErr(t, map[string]string{"rules.d/r.conf": "rule r1 { log authlog; filter f-user; rate 1 in 1m; action log; }\n"},
		`rule "r1" filter "f-user": needs bad`)
	wantErr(t, map[string]string{"rules.d/r.conf": "rule r1 { log authlog; filter f-any x='1'; rate 1 in 1m; action log; }\n"},
		`rule "r1" filter "f-any": does not take x`)
	wantErr(t, map[string]string{"rules.d/r.conf": "rule r1 { log authlog; filter f-user bad='a' bad='b'; rate 1 in 1m; action log; }\n"},
		"variable bad is given twice")
}

// ── rules ───────────────────────────────────────────────────────────────────

func TestRuleErrors(t *testing.T) {
	cases := []struct{ rules, want string }{
		{"rule r1 { log nosuchlog; filter f-any; rate 1 in 1m; action log; }\n",
			`rules.d/r.conf: rule "r1" references unknown log "nosuchlog"`},
		{"rule r1 { log authlog; filter nosuch; rate 1 in 1m; action log; }\n", `references unknown filter "nosuch"`},
		{"rule r1 { log authlog; filter f-any; rate 1 in 1m; action nosuch; }\n", `references unknown action "nosuch"`},
		{"rule r1 { log authlog; filter f-any; rate 1 in 1m; action log bantime 1h; }\n",
			`action "log" takes no bantime; only pf and exec actions do`},
		{"rule r1 { log authlog; filter f-any; rate 0 in 1m; action log; }\n", "the rate limit must be greater than 0"},
		{"rule r1 { log authlog; filter f-any; rate 1 per 1m; action log; }\n", "rate takes N in DURATION"},
		{"rule r1 { log authlog; filter f-any; rate 1 in soon; action log; }\n", `rate window: invalid duration "soon"`},
		{"rule r1 { filter f-any; rate 1 in 1m; action log; }\n", `rule "r1": has no log`},
		{"rule r1 { log authlog; rate 1 in 1m; action log; }\n", `rule "r1": has no filter`},
		{"rule r1 { log authlog; filter f-any; action log; }\n", `rule "r1": has no rate`},
		{"rule r1 { log authlog; filter f-any; rate 1 in 1m; }\n", `rule "r1": has no action`},
		{"rule manual { log authlog; filter f-any; rate 1 in 1m; action log; }\n", `rule name "manual" is reserved`},
		{"rule r1 { log authlog; log maillog; filter f-any; rate 1 in 1m; action log; }\n", `"log" is already given at line 1`},
	}
	for _, c := range cases {
		wantErr(t, map[string]string{"rules.d/r.conf": c.rules}, c.want)
	}
}

func TestExecWithBantimeButNoUnbanStillLoads(t *testing.T) {
	cfg := mustLoad(t, map[string]string{
		"actions.conf":   "exec notify cmd \"/bin/echo {ip}\";\n",
		"rules.d/r.conf": "rule r1 { log authlog; filter f-any; rate 1 in 1m; action notify bantime 1h; }\n",
	})
	if cfg.Rules.Rules["r1"].Actions[0].BantimeDuration != time.Hour {
		t.Error("bantime not parsed")
	}
}

// ── directories ─────────────────────────────────────────────────────────────

func TestDirectoriesIgnoreOtherFiles(t *testing.T) {
	cfg := mustLoad(t, map[string]string{
		"filters.d/README":          "not a config file {",
		"filters.d/a.conf.sample":   "garbage {",
		"filters.d/b.conf~":         "garbage {",
		"rules.d/README":            "x",
		"rules.d/x.conf.sample":     "y {",
		"filters.d/sub.conf/x.conf": "nested {",
	})
	if len(cfg.Filters.Filters) != 4 {
		t.Errorf("only *.conf files are read: %d filters", len(cfg.Filters.Filters))
	}
	if cfg.Filters.Filters["f-any"].Source != "filters.d/a.conf" || cfg.Rules.Rules["r1"].Source != "rules.d/r.conf" {
		t.Error("each definition records its file")
	}
}

func TestDirectoryErrors(t *testing.T) {
	wantErr(t, map[string]string{"rules.d/s.conf": "rule r1 { log authlog; filter f-any; rate 1 in 1m; action log; }\n"},
		`rules.d/s.conf: rule "r1" is defined in both rules.d/r.conf and rules.d/s.conf`)
	wantErr(t, map[string]string{"filters.d/b.conf": "filter f-any { pattern 'x(?P<ip>.)'; }\n"},
		`filter "f-any" is defined in both filters.d/a.conf and filters.d/b.conf`)
	wantErr(t, map[string]string{"filters.d/a.conf": ""}, "no filter files")
	wantErr(t, map[string]string{"rules.d/r.conf": ""}, "no rule files")
	wantErr(t, map[string]string{"filters.d/a.conf": "filter f-any {\n  pattern 'x(?P<ip>.)';\n  patern 'y';\n}\n"},
		`filters.d/a.conf: line 3: filter "f-any": unknown directive "patern"`)
}

// ── band.conf ───────────────────────────────────────────────────────────────

func TestBandConfValues(t *testing.T) {
	cfg := mustLoad(t, map[string]string{"band.conf": `
listen    ::1 9090;
database  /tmp/x/band.db;
retention 7d;
mta       /usr/local/sbin/sendmail;
ignore    203.0.113.10;
ignore    198.51.100.0/24 2001:db8::/48;
repeat    factor 3 max 7d;
user      admin secret "a b";
user      ops secret x;
`, "peers.conf": `
peer mx2 {
    url     https://192.0.2.5:18443;
    secret  "p s";
    address 2001:db8::5;
}
peer mx3 { secret "q r"; send no; address 192.0.2.6; }
`})
	b := cfg.Band
	if len(b.Listen) != 1 || b.Listen[0].IP != "::1" || b.Listen[0].Port != 9090 || b.Listen[0].Addr() != "[::1]:9090" || b.Listen[0].TLS {
		t.Errorf("listen: %+v", b.Listen)
	}
	if b.Database.Path != "/tmp/x/band.db" || b.Database.RetentionDuration != 7*24*time.Hour || b.MTA.Path != "/usr/local/sbin/sendmail" {
		t.Errorf("database/mta: %+v %+v", b.Database, b.MTA)
	}
	if b.Bans.Repeat.Factor != 3 || b.Bans.Repeat.LookbackDuration != 30*24*time.Hour || b.Bans.Repeat.MaxDuration != 7*24*time.Hour {
		t.Errorf("repeat: %+v", b.Bans.Repeat)
	}
	if len(b.Peers) != 2 || b.Peers[0].Secret != "p s" || len(b.Users) != 2 || b.Users[0].Secret != "a b" {
		t.Errorf("peers/users: %+v %+v", b.Peers, b.Users)
	}
	mx2, mx3 := b.Peers[0], b.Peers[1]
	if mx2.Name != "mx2" || mx2.URL != "https://192.0.2.5:18443" || !mx2.Send || !mx2.Receive ||
		strings.Join(mx2.Addresses, " ") != "2001:db8::5 192.0.2.5" || mx2.Manual != nil {
		t.Errorf("peer mx2: %+v", mx2)
	}
	if mx3.Send || !mx3.Receive || mx3.URL != "" {
		t.Errorf("peer mx3: %+v", mx3)
	}
	for _, ip := range []string{"203.0.113.10", "198.51.100.7", "2001:db8::1", "127.0.0.1", "::1"} {
		if !b.Bans.Ignored(ip) {
			t.Errorf("%s should be ignored", ip)
		}
	}
	for _, ip := range []string{"192.0.2.5"} {
		if b.Bans.Ignored(ip) {
			t.Errorf("peer address %s is not ignored: peers can be banned", ip)
		}
	}
}

func TestListenTLSAndAllow(t *testing.T) {
	cert, key := testCert(t)
	b := mustLoad(t, map[string]string{"band.conf": fmt.Sprintf(`
listen 127.0.0.1 8080;
listen 0.0.0.0 18443 tls allow 198.51.100.0/24 192.0.2.10;
tls { cert %s; key %s; }
user admin secret x;
`, cert, key), "peers.conf": `
peer mx2 { url https://192.0.2.5:18443; secret "long enough secret here"; address 2001:db8::5; }
`}).Band
	if len(b.Listen) != 2 || b.Listen[0].TLS || !b.Listen[1].TLS || b.TLS.Cert != cert || b.TLS.Key != key {
		t.Fatalf("listen: %+v tls %+v", b.Listen, b.TLS)
	}
	pub := b.Listen[1]
	for ip, want := range map[string]bool{"198.51.100.9": true, "192.0.2.10": true, "::ffff:192.0.2.10": true,
		"127.0.0.1": true, "::1": true, "192.0.2.5": true, "2001:db8::5": true, // loopback, the peer
		"192.0.2.11": false, "2001:db8::1": false} {
		if pub.Allowed(ip) != want {
			t.Errorf("Allowed(%s) = %v", ip, !want)
		}
	}
	plain := b.Listen[0]
	for ip, want := range map[string]bool{"127.0.0.1": true, "192.0.2.5": true, "198.51.100.9": false, "203.0.113.1": false} {
		if plain.Allowed(ip) != want {
			t.Errorf("without allow, Allowed(%s) = %v: only loopback and peers", ip, !want)
		}
	}
	if pub.Admits() != "loopback, peers and 198.51.100.0/24 192.0.2.10" || plain.Admits() != "loopback, peers" {
		t.Errorf("Admits: %q, %q", pub.Admits(), plain.Admits())
	}

	// a key that does not fit the certificate
	_, otherKey := testCert(t)
	wantErr(t, map[string]string{"band.conf": fmt.Sprintf("listen 127.0.0.1 18443 tls;\ntls { cert %s; key %s; }\n", cert, otherKey)},
		"private key does not match public key")
}

func TestLogWithSeveralPaths(t *testing.T) {
	cfg := mustLoad(t, map[string]string{"logs.conf": `
log authlog /var/log/auth.log;
log maillog /var/log/maillog
            /var/log/ispconfig/httpd/*/*access.log
            '/var/log/with space.log';
`})
	if got := cfg.Logs.Logs["maillog"].Paths; strings.Join(got, "|") != "/var/log/maillog|/var/log/ispconfig/httpd/*/*access.log|/var/log/with space.log" {
		t.Errorf("paths: %q", got)
	}
	if got := cfg.Logs.Logs["authlog"].Paths; len(got) != 1 {
		t.Errorf("one path: %q", got)
	}
	if got := strings.Join(cfg.DescribeRule("r1"), "\n"); !strings.Contains(got, "# /var/log/auth.log") {
		t.Errorf("band -t:\n%s", got)
	}
}

func TestPeerAddressRanges(t *testing.T) {
	b := mustLoad(t, map[string]string{"band.conf": `
listen 127.0.0.1 8080;
listen 203.0.113.5 18443;
`, "peers.conf": `
peer mx2 {
    url     https://[2001:db8:20::1]:18443;
    secret  "a long enough peer secret";
    address 192.0.2.0/28 2001:db8:10::/64 198.51.100.7 ::ffff:198.51.100.8;
}
`}).Band
	p := b.Peers[0]
	if got := strings.Join(p.Addresses, " "); got != "192.0.2.0/28 2001:db8:10::/64 198.51.100.7 198.51.100.8 2001:db8:20::1" {
		t.Errorf("addresses: %s", got)
	}
	for ip, want := range map[string]bool{
		"192.0.2.0": true, "192.0.2.15": true, "192.0.2.16": false, "::ffff:192.0.2.9": true,
		"2001:db8:10::1": true, "2001:db8:10:0:ffff:ffff:ffff:ffff": true, "2001:db8:11::1": false,
		"198.51.100.7": true, "198.51.100.8": true, "198.51.100.9": false,
		"2001:db8:20::1": true, "2001:db8:20::2": false, "nonsense": false,
	} {
		if p.HasAddress(ip) != want {
			t.Errorf("HasAddress(%s) = %v", ip, !want)
		}
		if ip != "nonsense" && b.Listen[1].Allowed(ip) != want {
			t.Errorf("listener Allowed(%s) = %v", ip, !want)
		}
		if ip != "nonsense" && b.Bans.Ignored(ip) {
			t.Errorf("peer address %s is ignored; peers can be banned", ip)
		}
	}
}

func TestPeerManualAndCA(t *testing.T) {
	cert, _ := testCert(t)
	cfg := mustLoad(t, map[string]string{"band.conf": `
listen 127.0.0.1 8080;
pf { bantime 2h; }
`, "peers.conf": fmt.Sprintf(`
peer a { url https://a.example.com:18443; secret one; address 192.0.2.7; ca %s; manual block-all bantime 1d; }
peer b { url http://b.example.com; secret two; manual block-all; receive no; }
`, cert)})
	a, b := cfg.Band.Peers[0], cfg.Band.Peers[1]
	if a.Manual == nil || a.Manual.Action != "block-all" || a.Manual.BantimeDuration != 24*time.Hour || a.CAPool == nil {
		t.Errorf("peer a: %+v %+v", a, a.Manual)
	}
	if b.Manual == nil || b.Manual.BantimeDuration != 2*time.Hour || b.Receive {
		t.Errorf("peer b: %+v %+v", b, b.Manual)
	}
	if p, ok := cfg.Band.Peer("b"); !ok || p.URL != "http://b.example.com" {
		t.Errorf("Peer(b) = %+v %v", p, ok)
	}
}

// peer_secret is the secret of every peer without its own; peers sharing
// a secret are told apart by address, and a peer with one of this host's
// own addresses is this server.
func TestPeerSecretShared(t *testing.T) {
	defer func(f func() []netip.Addr) { localAddrs = f }(localAddrs)
	localAddrs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("198.51.100.9")}
	}
	b := mustLoad(t, map[string]string{"peers.conf": `
peer a { url https://a.example.com:18443; address 192.0.2.1 2001:db8::1; }
peer b { url https://b.example.com:18443; address 192.0.2.2 2001:db8::2; }
peer c { url https://c.example.com:18443; address 192.0.2.3; secret "c has a secret of its own"; }
peer d { url https://d.example.com:18443; address 198.51.100.0/24; }
peer_secret "the one long shared secret";
`}).Band
	if b.PeerSecret != "the one long shared secret" {
		t.Errorf("PeerSecret = %q", b.PeerSecret)
	}
	var got []string
	for _, p := range b.Peers {
		got = append(got, p.Name+"="+p.Secret)
	}
	// b is this host; d's network holds this host's address, but a network
	// is not taken for this host.
	want := "a=the one long shared secret c=c has a secret of its own d=the one long shared secret"
	if strings.Join(got, " ") != want {
		t.Errorf("peers = %q, want %q", strings.Join(got, " "), want)
	}
	if len(b.Self) != 1 || b.Self[0].Name != "b" || b.Self[0].SelfAddr != "2001:db8::2" {
		t.Errorf("Self = %+v", b.Self)
	}
	if b.Listen[0].Allowed("192.0.2.2") {
		t.Error("this host's own peer block is not a peer: its address is not admitted")
	}
}

// testCert writes a self-signed certificate and its key and returns their
// paths.
func testCert(t *testing.T) (string, string) {
	t.Helper()
	cert, key, err := testcert.Write(t.TempDir(), "band")
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestBandConfDefaults(t *testing.T) {
	b := mustLoad(t, nil).Band
	if b.Database.Path != defaultDatabasePath || b.Database.Retention != "30d" || b.MTA.Path != defaultMTAPath ||
		b.PF.Pfctl != defaultPfctlPath || b.Bans.Repeat.Factor != 1 || b.Email.Defaults.Subject != builtinEmailSubject {
		t.Errorf("defaults: %+v", b)
	}
}

func TestBandConfErrors(t *testing.T) {
	cases := []struct{ band, want string }{
		{"listen 127.0.0.1 70000;\n", "listen: the port must be from 1 to 65535, not 70000"},
		{"listen nohost 8080;\n", `listen: "nohost" is not an IP address`},
		{"listen 127.0.0.1 8080;\nignore 192.0.2.300;\n", `ignore: "192.0.2.300" is not an IP address or network`},
		{"listen 127.0.0.1 8080;\nignore 192.0.2.0/33;\n", `ignore: "192.0.2.0/33" is not an IP address or network`},
		{"listen 127.0.0.1 8080;\nignore example.com;\n", `"example.com" is not an IP address or network`},
		{"listen 127.0.0.1 8080;\nignore 192.0.2.1/24;\n", `"192.0.2.1/24" has host bits set; did you mean 192.0.2.0/24?`},
		{"listen 127.0.0.1 8080;\nrepeat factor -1;\n", "repeat factor must be a whole number from 1 to 100, not -1"},
		{"listen 127.0.0.1 8080;\nrepeat factor 101;\n", "repeat factor must be a whole number from 1 to 100, not 101"},
		{"listen 127.0.0.1 8080;\nrepeat max 0;\n", `repeat max: invalid duration "0": it must be greater than zero`},
		{"listen 127.0.0.1 8080;\nrepeat lookback soon;\n", `repeat lookback: invalid duration "soon"`},
		{"listen 127.0.0.1 8080;\nrepeat facter 2;\n", `unknown keyword "facter"; repeat takes factor, lookback and max`},
		{"listen 127.0.0.1 8080;\nrepeat;\n", "repeat needs factor, lookback or max"},
		{"listen 127.0.0.1 8080;\nretention 1.5h;\n", `retention: invalid duration "1.5h"`},
		{"listen 127.0.0.1 8080;\nlisten 127.0.0.1 8080;\n", "line 2: listen 127.0.0.1:8080: already given at line 1"},
		{"listen 127.0.0.1 8080 tls;\n", "listen with tls needs a tls { cert ...; key ...; } block"},
		{"listen 127.0.0.1 8080 tsl;\n", `unknown keyword "tsl"; listen takes tls and allow`},
		{"listen 127.0.0.1 8080 allow;\n", "allow needs one or more addresses or networks"},
		{"listen 127.0.0.1 8080 allow 10.0.0.300;\n", `allow: "10.0.0.300" is not an IP address or network`},
		{"listen 127.0.0.1 8080 tls tls;\n", `keyword "tls" is given twice`},
		{"listen 127.0.0.1 8080;\ntls { cert /a.pem; }\n", "tls: needs key"},
		{"listen 127.0.0.1 8080;\ntls { cert a.pem; key /b.pem; }\n", `tls: cert: "a.pem" must be an absolute path`},
		{"listen 127.0.0.1 8080 tls;\ntls { cert /nonexistent/a.pem; key /nonexistent/b.pem; }\n", "tls: open /nonexistent/a.pem"},
		{"listen 127.0.0.1 8080;\nuser a secret x;\nuser a secret y;\n", `user "a": already defined at line 2`},
		{"listen 127.0.0.1 8080;\nuser a secret \"\";\n", `user "a": the secret is empty`},
		{"listen 127.0.0.1 8080;\ndatabase band.db;\n", `database: "band.db" must be an absolute path`},
	}
	for _, c := range cases {
		wantErr(t, map[string]string{"band.conf": c.band}, c.want)
	}
}

func TestPeersConfErrors(t *testing.T) {
	cases := []struct{ peers, want string }{
		{"peer 192.0.2.5 secret x;\n", "line 1: peer: band 0.9 writes a peer as a block with a name"},
		{"peer mx2 { url https://mx2.example.com; address 192.0.2.5; }\n", `line 1: peer mx2: needs a secret: peer_secret "..."; for every peer`},
		{"peer mx2 { secret abc; }\n", "line 1: peer mx2: needs a url to send to"},
		{"peer mx2 { secret abc; url https://mx2.example.com; }\n", "line 1: peer mx2: needs address with the peer's IP addresses"},
		{"peer mx2 { secret x; send no; receive no; }\npeer mx2 { secret y; send no; receive no; }\n", "line 2: peer mx2: already defined at line 1"},
		{"peer a { secret x; send no; address 192.0.2.0/28; }\npeer b { secret x; send no; address 192.0.2.7; }\n",
			"line 2: peer b: has the same secret as peer a (line 1) and also the address 192.0.2.7"},
		{"peer_secret x;\npeer a { send no; address 192.0.2.7; }\npeer b { send no; address 2001:db8::7 192.0.2.7; }\n",
			"line 3: peer b: has the same secret as peer a (line 2) and also the address 192.0.2.7"},
		{"peer_secret;\n", "peer_secret takes one string"},
		{"peer_secret a b;\n", "peer_secret takes one string"},
		{"peer_secret \"\";\n", "peer_secret: the secret is empty"},
		{"peer_secret a;\npeer_secret b;\n", `line 2: "peer_secret" is already given at line 1`},
		{"peer a { secret x; url ftp://h; }\n", "line 1: peer a: url must be like https://mx2.example.com:18443, not ftp://h"},
		{"peer a { secret x; url https://h/band; }\n", "url must be like"},
		{"peer a { secret x; send no; address mx2; }\n", `peer a: address: "mx2" is not an IP address or network`},
		{"peer a { secret x; send no; address 192.0.2.1/28; }\n", `peer a: address: "192.0.2.1/28" has host bits set; did you mean 192.0.2.0/28?`},
		{"peer a { secret x; send no; address 2001:db8::/129; }\n", `peer a: address: "2001:db8::/129" is not an IP address or network`},
		{"peer a { secret x; send maybe; }\n", "peer a: send must be yes or no, not maybe"},
		{"peer a { secret x; send no; ca relative.pem; }\n", `ca: "relative.pem" must be an absolute path`},
		{"peer a { secret x; send no; ca /nonexistent.pem; }\n", "peer a: ca: open /nonexistent.pem"},
		{"peer a { secret x; send no; secrt y; }\n", `peer a: unknown directive "secrt"; a peer block takes url, secret, address, ca, manual, send and receive`},
		{"peer a;\n", `peer a: "peer" needs a block`},
		{"peer a { secret x; send no; receive no; manual no-such; }\n", `peer a: manual: "no-such" is not a pf or exec action in actions.conf`},
		{"peer a { secret x; send no; receive no; manual block-all; }\n", "peer a: manual: needs a bantime"},
		{"peer a { secret x; send no; receive no; manual block-all bantime soon; }\n", `bantime: invalid duration "soon"`},
		{"listen 127.0.0.1 8080;\n", `line 1: unknown directive "listen"; peers.conf takes peer_secret and peer`},
	}
	for _, c := range cases {
		wantErr(t, map[string]string{"peers.conf": c.peers}, c.want)
	}
	// peers and their secret do not go in band.conf
	wantErr(t, map[string]string{"band.conf": "listen 127.0.0.1 8080;\npeer_secret x;\n"},
		"band.conf: line 2: peer_secret belongs in peers.conf, beside band.conf")
	wantErr(t, map[string]string{"band.conf": "listen 127.0.0.1 8080;\npeer a { secret x; send no; }\n"},
		"band.conf: line 2: peer belongs in peers.conf")
}

// peers.conf holds secrets: band reads one only when the group and others
// have no access to it. One with comments only may have any mode.
func TestPeersConfMode(t *testing.T) {
	dir := layout(t, map[string]string{"peers.conf": "peer_secret \"a long enough shared secret\";\n"})
	p := filepath.Join(dir, "peers.conf")
	if _, err := Load(dir); err != nil {
		t.Fatalf("mode 0600: %v", err)
	}
	for _, mode := range []os.FileMode{0640, 0604, 0660} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir)
		if want := fmt.Sprintf("is mode %04o and holds the peers' secrets; make it readable by root only: chmod 0600", mode); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("mode %04o: %v", mode, err)
		}
	}
	if err := os.WriteFile(p, []byte("# no peers yet\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err != nil {
		t.Errorf("comments only, mode 0644: %v", err)
	}
	if os.Geteuid() == 0 {
		if err := os.WriteFile(p, []byte("peer_secret \"a long enough shared secret\";\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, 65534, -1); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "is owned by uid 65534") {
			t.Errorf("owned by another user: %v", err)
		}
	}
}

// ── pf defaults ─────────────────────────────────────────────────────────────

func TestBuiltInPFDefaults(t *testing.T) {
	cfg := mustLoad(t, map[string]string{
		"actions.conf":   "pf ports-only ports 25;\npf ports-udp ports 53 proto udp;\npf all-traffic;\npf keep-conns kill_states no;\n",
		"rules.d/r.conf": "rule r { log maillog; filter f-any; rate 1 in 1m; action ports-only bantime 1h; }\n",
	})
	a := cfg.Actions.Actions
	if a["ports-only"].Proto != ProtoTCP {
		t.Errorf("an action with ports gets tcp, got %q", a["ports-only"].Proto)
	}
	for _, name := range []string{"ports-only", "ports-udp", "all-traffic"} {
		if !a[name].ShouldKillStates() {
			t.Errorf("%s: built-in kill_states should be yes", name)
		}
	}
	if a["keep-conns"].ShouldKillStates() {
		t.Error("an explicit kill_states no must win")
	}
	if a["all-traffic"].Proto != "" {
		t.Error("an action without ports keeps no proto")
	}
}

func TestUserPFDefaults(t *testing.T) {
	cfg := mustLoad(t, map[string]string{
		"band.conf":      "listen 127.0.0.1 8080;\npf { proto tcp/udp; kill_states yes; bantime 2h; }\n",
		"actions.conf":   "pf ports-only ports 25;\npf ports-udp ports 53 proto udp;\npf all-traffic;\npf keep-conns ports 1 kill_states no;\n",
		"rules.d/r.conf": "rule r { log maillog; filter f-any; rate 1 in 1m; action ports-only; action ports-udp bantime 5m; }\n",
	})
	a := cfg.Actions.Actions
	if a["ports-only"].Proto != ProtoTCPUDP || a["ports-udp"].Proto != ProtoUDP || a["all-traffic"].Proto != "" {
		t.Errorf("protos: %q %q %q", a["ports-only"].Proto, a["ports-udp"].Proto, a["all-traffic"].Proto)
	}
	if !a["ports-only"].ShouldKillStates() || a["keep-conns"].ShouldKillStates() {
		t.Error("kill_states defaults")
	}
	refs := cfg.Rules.Rules["r"].Actions
	if refs[0].Bantime != "2h" || refs[0].BantimeDuration != 2*time.Hour || !refs[0].BantimeFromDefault {
		t.Errorf("rule without bantime got %+v, want default 2h", refs[0])
	}
	if refs[1].BantimeDuration != 5*time.Minute || refs[1].BantimeFromDefault {
		t.Errorf("rule's own bantime should win, got %+v", refs[1])
	}
}

func TestPFErrors(t *testing.T) {
	wantErr(t, map[string]string{"rules.d/r.conf": "rule r1 { log authlog; filter f-any; rate 1 in 1m; action block-ssh; }\n"},
		`rule "r1" action "block-ssh" needs a bantime: write action block-ssh bantime 1h; or set pf { bantime 1h; } in band.conf`)
	for band, want := range map[string]string{
		"pf { proto icmp; }":        "proto must be tcp, udp or tcp/udp",
		"pf { bantime forever; }":   `invalid duration "forever"`,
		"pf { kill_states maybe; }": "kill_states must be yes or no",
		"pf { protocol tcp; }":      `pf: unknown directive "protocol"; pf takes pfctl, proto, kill_states and bantime`,
		"pf { pfctl pfctl; }":       "pfctl must be an absolute path",
	} {
		wantErr(t, map[string]string{"band.conf": "listen 127.0.0.1 8080;\n" + band + "\n"}, want)
	}
	for actions, want := range map[string]string{
		"pf p1 port 22;\n":                          `pf "p1": unknown keyword "port"; pf takes ports, proto and kill_states`,
		"exec notify cmd \"/bin/echo\" ports 22;\n": `exec "notify": unknown keyword "ports"; exec takes cmd, unban and flush`,
		"pf p1 ports 70000;\n":                      `"70000" is not a port from 1 to 65535`,
		"pf p1 ports 10-5;\n":                       `port range "10-5" runs backwards`,
		"pf p1 ports http;\n":                       `"http" is not a port`,
		"pf p.1;\n":                                 "may use only letters, digits, - and _",
		"pf p1 ports;\n":                            "ports needs a value",
		"block p1;\n":                               `unknown directive "block"; actions.conf takes pf, email, exec and log`,
		"exec x;\n":                                 `exec "x": needs cmd`,
		"exec x cmd \"echo {ip}\";\n":               "cmd must start with an absolute path",
		"pf a;\npf a;\n":                            `line 2: action "a" already defined at line 1`,
	} {
		wantErr(t, map[string]string{"actions.conf": actions}, want)
	}
}

func TestBuiltinLogAction(t *testing.T) {
	cfg := mustLoad(t, map[string]string{"actions.conf": "pf block-ssh ports 22;\n"})
	if cfg.Actions.Actions["log"].Type != ActionTypeLog {
		t.Error("log exists without a definition")
	}
	cfg = mustLoad(t, map[string]string{"actions.conf": "pf block-ssh ports 22;\nexec log cmd \"/bin/echo {ip}\";\n"})
	if cfg.Actions.Actions["log"].Type != ActionTypeExec {
		t.Error("a definition in actions.conf wins")
	}
}

// ── email defaults ──────────────────────────────────────────────────────────

func TestEmailDefaults(t *testing.T) {
	cfg := mustLoad(t, map[string]string{
		"band.conf":    "listen 127.0.0.1 8080;\nemail {\n  to a@example.com, b@example.com;\n  from band@example.com;\n  subject \"S {ip}\";\n}\n",
		"actions.conf": "pf block-ssh;\nemail e1;\nemail e2 to c@example.com d@example.com subject \"own\";\n",
	})
	e1, e2 := cfg.Actions.Actions["e1"], cfg.Actions.Actions["e2"]
	if e1.To != "a@example.com, b@example.com" || e1.From != "band@example.com" || e1.Subject != "S {ip}" || e1.Body != builtinEmailBody {
		t.Errorf("defaults not applied: %+v", e1)
	}
	if e2.To != "c@example.com, d@example.com" || e2.Subject != "own" || e2.From != "band@example.com" {
		t.Errorf("action fields win: %+v", e2)
	}
	cfg = mustLoad(t, map[string]string{
		"band.conf":    "listen 127.0.0.1 8080;\nemail { to a@example.com; }\n",
		"actions.conf": "pf block-ssh;\nemail e1;\n",
	})
	if cfg.Actions.Actions["e1"].Subject != builtinEmailSubject {
		t.Error("built-in subject")
	}
}

func TestEmailErrors(t *testing.T) {
	wantErr(t, map[string]string{"actions.conf": "email e1;\n"},
		`email "e1": has no recipient: set to on the action or email { to } in band.conf`)
	for band, want := range map[string]string{
		"email { to not-an-address; }":                                  `"not-an-address" is not a valid email address`,
		"email { to a@example.com; from a@example.com b@example.com; }": "from takes one address",
		"email { too a@example.com; }":                                  `email: unknown directive "too"; email takes to, from, subject and body`,
	} {
		wantErr(t, map[string]string{"band.conf": "listen 127.0.0.1 8080;\n" + band + "\n"}, want)
	}
}

// ── rules.local ─────────────────────────────────────────────────────────────

func TestRulesLocalEnabling(t *testing.T) {
	cfg := mustLoad(t, nil)
	if !cfg.Rules.IsEnabled("r1") || !cfg.Rules.IsEnabled("r2") || cfg.Rules.HasLocal {
		t.Error("without rules.local every rule runs")
	}
	cfg = mustLoad(t, map[string]string{"rules.local": "enable r2;\n"})
	if cfg.Rules.IsEnabled("r1") || !cfg.Rules.IsEnabled("r2") {
		t.Errorf("only enabled rules run: %v", cfg.Rules.EnabledNames())
	}
	for _, local := range []string{"#enable r1;\n#enable r2;\n", "# only comments\n\n# here\n"} {
		if cfg := mustLoad(t, map[string]string{"rules.local": local}); len(cfg.Rules.EnabledNames()) != 0 || !cfg.Rules.HasLocal {
			t.Errorf("%q: nothing runs", local)
		}
	}
	if cfg := mustLoad(t, map[string]string{"rules.local": "enable r1;\nenable r1;\n"}); !reflect.DeepEqual(cfg.Rules.EnabledNames(), []string{"r1"}) {
		t.Error("a name enabled twice is harmless")
	}
	wantErr(t, map[string]string{"rules.local": "enable r1;\nenable r4;\n"}, `rules.local: line 2: rule "r4" is not defined in rules.d/*.conf`)
	wantErr(t, map[string]string{"rules.local": "enabled r1;\n"}, `rules.local: line 1: unknown directive "enabled"; rules.local takes enable and override`)
	wantErr(t, map[string]string{"rules.local": "enable r1 r2;\n"}, "enable takes one rule name; write one enable line per rule")
}

func TestOverrideVarsReachEveryFilterThatTakesThem(t *testing.T) {
	cfg := mustLoad(t, map[string]string{
		"rules.d/s.conf": "rule r3 { log authlog; filter f-user bad='root'; rate 1 in 1m; action log; }\n",
		"rules.local":    "enable r1;\noverride r1 {\n  var bad 'admin\\d*';\n}\n",
	})
	for _, f := range cfg.Rules.Rules["r1"].Filters {
		switch f.Name {
		case "f-user", "f-user2":
			if f.Vars["bad"] != `admin\d*` {
				t.Errorf("var did not reach %s: %v", f.Name, f.Vars)
			}
		case "f-domain":
			if f.Vars["dom"] != `spam\.example` || len(f.Vars) != 1 {
				t.Errorf("a filter that does not take the variable is unchanged: %v", f.Vars)
			}
		}
	}
	if got := cfg.Rules.Rules["r3"].Filters[0].Vars["bad"]; got != "root" {
		t.Errorf("an override must not change another rule, got %q", got)
	}
	if !reflect.DeepEqual(cfg.Rules.Rules["r1"].Overridden, []string{"var bad"}) {
		t.Errorf("recorded parts: %v", cfg.Rules.Rules["r1"].Overridden)
	}
}

func TestOverrideRateActionsLogRepeat(t *testing.T) {
	cfg := mustLoad(t, map[string]string{"rules.local": `
override r1 {
    repeat factor 3;
    action block-all bantime 2h;
    rate   5 in 1h;
    var    bad 'x';
    log    maillog;
}
`})
	r := cfg.Rules.Rules["r1"]
	if r.Rate.Limit != 5 || r.Rate.WindowDuration != time.Hour {
		t.Errorf("rate replaces limit and window: %+v", r.Rate)
	}
	if len(r.Actions) != 1 || r.Actions[0].Name != "block-all" || r.Actions[0].BantimeDuration != 2*time.Hour {
		t.Errorf("action lines replace the list: %+v", r.Actions)
	}
	if r.Log != "maillog" || r.RepeatEffective.Factor != 3 {
		t.Errorf("log %q, repeat %+v", r.Log, r.RepeatEffective)
	}
	if want := []string{"log", "var bad", "rate", "action", "repeat"}; !reflect.DeepEqual(r.Overridden, want) {
		t.Errorf("recorded parts in order log, var, rate, action, repeat: %v", r.Overridden)
	}
}

func TestOverrideDoesNotEnable(t *testing.T) {
	cfg := mustLoad(t, map[string]string{"rules.local": "enable r2;\noverride r1 { rate 4 in 1m; }\n"})
	if cfg.Rules.IsEnabled("r1") || cfg.Rules.Rules["r1"].Rate.Limit != 4 {
		t.Error("an override changes a rule but does not enable it")
	}
}

// A rule that is not enabled may read a log logs.conf lacks (a rule an
// upgrade added, before you copy its log from logs.conf.sample); once it is
// enabled, or its log is set in rules.local, the log must exist.
func TestUnknownLogOfDisabledRule(t *testing.T) {
	rule := "rule r9 { log nosuchlog; filter f-any; rate 1 in 1m; action log; }\n"
	mustLoad(t, map[string]string{"rules.d/z.conf": rule, "rules.local": "enable r1;\n"})
	wantErr(t, map[string]string{"rules.d/z.conf": rule, "rules.local": "enable r9;\n"},
		`rule "r9" references unknown log "nosuchlog"`)
	wantErr(t, map[string]string{"rules.d/z.conf": rule}, // no rules.local: every rule runs
		`rule "r9" references unknown log "nosuchlog"`)

	// the same for an action
	rule = "rule r9 { log authlog; filter f-any; rate 1 in 1m; action block-new bantime 1h; }\n"
	mustLoad(t, map[string]string{"rules.d/z.conf": rule, "rules.local": "enable r1;\n"})
	wantErr(t, map[string]string{"rules.d/z.conf": rule, "rules.local": "enable r9;\n"},
		`rule "r9" references unknown action "block-new"`)
}

func TestOverrideErrors(t *testing.T) {
	cases := []struct{ local, want string }{
		{"enable r2;\noverride r1 { var nosuch 'x'; }\n",
			`rules.local: override "r1": var nosuch: no filter in the rule takes this variable`},
		{"override r9 { rate 1 in 1m; }\n", `rules.local: line 1: override "r9": rule "r9" is not defined in rules.d/*.conf`},
		{"override r1 { rate -1 in 1m; }\n", "the rate limit must be greater than 0"},
		{"override r1 { action; }\n", "action needs an action name"},
		{"override r1 { action nosuch; }\n",
			`rules.d/r.conf with overrides from rules.local: rule "r1" references unknown action "nosuch"`},
		{"override r1 { log nosuchlog; }\n", `references unknown log "nosuchlog"`},
		{"override r1 { action block-all; }\n", `action "block-all" needs a bantime`},
		{"override r1 {\n  filter f-user bad='x';\n}\n",
			`rules.local: line 2: override "r1": unknown directive "filter"; an override does not name filters: write var bad-users '...'; and the variable is set on every filter in the rule that takes it`},
		{"override r1 {\n  limit 1;\n}\n", `unknown directive "limit"; write rate 1 in DURATION;`},
		{"override r1 {\n  window 10m;\n}\n", `unknown directive "window"; write rate N in 10m;`},
		{"override r1 {\n  factor 3;\n}\n", `unknown directive "factor"; write repeat factor 3;`},
		{"override r1 {\n  bantime 48h;\n}\n", `unknown directive "bantime"; a bantime belongs to an action: action NAME bantime 48h;`},
		{"override r1 {\n  vars bad 'x';\n}\n", `unknown directive "vars"; an override takes log, var, rate, action and repeat`},
		{"\n\n\noverride r1 {\n  repeat facter 2;\n}\n",
			`rules.local: line 5: override "r1": unknown keyword "facter"; repeat takes factor, lookback and max`},
		{"override r1 { repeat factor 101; }\n", "repeat factor must be a whole number from 1 to 100, not 101"},
		{"override r1 { rate 1 in 1m; }\noverride r1 { rate 2 in 1m; }\n", `line 2: override "r1": already given at line 1`},
		{"override r1 { var bad 'a'; var bad 'b'; }\n", "variable bad is already set at line 1"},
	}
	for _, c := range cases {
		wantErr(t, map[string]string{"rules.local": c.local}, c.want)
	}
}

// ── repeat per rule ─────────────────────────────────────────────────────────

func TestRuleRepeat(t *testing.T) {
	day := 24 * time.Hour
	cfg := mustLoad(t, map[string]string{
		"band.conf": "listen 127.0.0.1 8080;\nrepeat factor 2 lookback 30d max 30d;\n",
		"rules.d/s.conf": "rule a { log authlog; filter f-any; rate 1 in 1m; action log; repeat factor 1; }\n" +
			"rule b { log authlog; filter f-any; rate 1 in 1m; action log; repeat lookback 90d; }\n",
		"rules.local": "enable r1;\nenable a;\nenable b;\nenable r2;\noverride r2 { repeat factor 3 max 7d; }\n",
	})
	check := func(rule string, factor int, lookback, max time.Duration) {
		r := cfg.Rules.Rules[rule].RepeatEffective
		if r.Factor != factor || r.LookbackDuration != lookback || r.MaxDuration != max {
			t.Errorf("%s: repeat %+v, want factor %d lookback %v max %v", rule, r, factor, lookback, max)
		}
	}
	check("r1", 2, 30*day, 30*day)
	check("a", 1, 30*day, 30*day)
	check("b", 2, 90*day, 30*day)
	check("r2", 3, 30*day, 7*day)
	if r := cfg.Band.Bans.Repeat; r.Factor != 2 || r.LookbackDuration != 30*day {
		t.Errorf("band.conf's values are unchanged: %+v", r)
	}

	describe := func(rule string) string { return strings.Join(cfg.DescribeRule(rule), "\n") }
	if d := describe("a"); !strings.Contains(d, "repeat  factor 1 lookback 30d max 30d;") || !strings.Contains(d, "# band.conf, off") {
		t.Errorf("band -t shows factor 1 as off:\n%s", d)
	}
	if d := describe("b"); !strings.Contains(d, "repeat  factor 2 lookback 90d max 30d;") {
		t.Errorf("band -t shows lookback from the rule:\n%s", d)
	}
	if d := describe("r2"); !strings.Contains(d, "factor 3 lookback 30d max 7d;") || !strings.Contains(d, "# band.conf, rules.local") {
		t.Errorf("band -t marks rules.local repeat:\n%s", d)
	}
}

// ── band -t ─────────────────────────────────────────────────────────────────

func TestDescribeRule(t *testing.T) {
	cfg := mustLoad(t, map[string]string{
		"band.conf":   "listen 127.0.0.1 8080;\npf { bantime 2h; }\nrepeat factor 2;\n",
		"rules.local": "enable r1;\noverride r1 {\n  var bad 'admin\\d*';\n  rate 1 in 5m;\n  action block-ssh;\n  action log;\n}\n",
	})
	got := cfg.DescribeRule("r1")
	want := []string{
		`rule r1 {                                    # rules.d/r.conf`,
		`    log     authlog;                         # /var/log/auth.log`,
		`    filter  f-user bad='admin\d*';           # rules.local`,
		`    filter  f-user2 bad='admin\d*';          # rules.local`,
		`    filter  f-domain dom='spam\.example';`,
		`    rate    1 in 5m;                         # rules.local`,
		`    repeat  factor 2 lookback 30d max 30d;   # band.conf`,
		`    action  block-ssh bantime 2h;            # rules.local, band.conf`,
		`    action  log;                             # rules.local`,
		`}`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DescribeRule:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// What band -t prints for a rule can be pasted back into a rules file.
func TestDescribeRuleIsValidSyntax(t *testing.T) {
	cfg := mustLoad(t, map[string]string{"rules.local": "override r1 { var bad \"it's|a\\\\d\"; }\n"})
	text := strings.Join(cfg.DescribeRule("r1"), "\n") + "\n"
	if !strings.Contains(text, `bad="it's|a\\d"`) {
		t.Errorf("a value holding a single quote is written in double quotes:\n%s", text)
	}
	again := mustLoad(t, map[string]string{"rules.d/r.conf": text +
		"rule r2 { log authlog; filter f-any; rate 3 in 10m; action block-ssh bantime 15m; }\n"})
	a, b := cfg.Rules.Rules["r1"], again.Rules.Rules["r1"]
	for i := range a.Filters {
		if !reflect.DeepEqual(a.Filters[i].Vars, b.Filters[i].Vars) {
			t.Errorf("filter %d: %v, pasted back %v", i, a.Filters[i].Vars, b.Filters[i].Vars)
		}
	}
	if a.Rate != b.Rate || len(a.Actions) != len(b.Actions) {
		t.Errorf("pasted back differently:\n%s", text)
	}
}
