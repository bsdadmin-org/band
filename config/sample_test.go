package config_test

// These tests load the shipped sample configuration in ../conf. They check
// that it is valid, that every sample rule matches the log lines it should,
// that the bad-users / bad-domains examples documented in
// conf/rules.d/README behave exactly as the tables there say, and that
// conf/rules.local lists every sample rule.

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/bsdadmin-org/band/config"
	"github.com/bsdadmin-org/band/internal/testcert"
	"github.com/bsdadmin-org/band/matcher"
)

func saslLine(login string) string {
	return "Nov  3 08:15:01 mail postfix/smtpd[42]: warning: unknown[192.0.2.1]: " +
		"SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=" + login
}

func loadSample(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load("../conf")
	if err != nil {
		t.Fatalf("sample configuration does not load: %v", err)
	}
	return cfg
}

// Each row of the example tables in conf/rules.d/README.
func TestRulesConfExamples(t *testing.T) {
	cfg := loadSample(t)

	rows := []struct {
		filter, varName, entry string
		blocks, allows         []string
	}{
		{"smtp-sasl-bad-user", "bad-users", `root`,
			[]string{"root", "ROOT"}, []string{"root@example.com", "rooter"}},
		{"smtp-sasl-bad-user", "bad-users", `admin\d*`,
			[]string{"admin", "admin1", "admin42"}, []string{"administrator"}},
		{"smtp-sasl-bad-user", "bad-users", `test\d*`,
			[]string{"test", "test7"}, []string{"tester"}},
		{"smtp-sasl-bad-user", "bad-users", `bob@example\.com`,
			[]string{"bob@example.com"}, []string{"bob", "bob@other.com"}},
		{"smtp-sasl-bad-user", "bad-users", `root(@.*)?`,
			[]string{"root", "root@any.domain"}, []string{"rooter"}},
		{"smtp-sasl-bad-user", "bad-users", `info@.*`,
			[]string{"info@a.example", "info@b.test"}, []string{"info"}},
		{"smtp-sasl-bad-domain", "bad-domains", `spam\.example`,
			[]string{"x@spam.example"}, []string{"x@sub.spam.example", "x@spamXexample"}},
		{"smtp-sasl-bad-domain", "bad-domains", `(sub|mail)\.spam\.example`,
			[]string{"x@sub.spam.example"}, []string{"x@spam.example"}},
		{"smtp-sasl-bad-domain", "bad-domains", `([^@.]+\.)*spam\.example`,
			[]string{"x@spam.example", "x@a.spam.example", "x@a.b.spam.example"}, []string{"x@notspam.example"}},
		{"smtp-sasl-bad-domain", "bad-domains", `junk\.(test|example)`,
			[]string{"x@junk.test", "x@junk.example"}, nil},
	}

	for _, r := range rows {
		entry := cfg.Filters.Filters[r.filter]
		re, err := config.CompilePattern(entry.Pattern, map[string]string{r.varName: r.entry})
		if err != nil {
			t.Fatalf("%s: %v", r.entry, err)
		}
		f := matcher.Filter{Name: r.filter, Pattern: re, Capture: entry.CompiledCapture}

		for _, login := range r.blocks {
			if caps, ok := matcher.Test(f, saslLine(login)); !ok || caps["ip"] != "192.0.2.1" {
				t.Errorf("%s %q should block %q", r.varName, r.entry, login)
			}
		}
		for _, login := range r.allows {
			if _, ok := matcher.Test(f, saslLine(login)); ok {
				t.Errorf("%s %q should not block %q", r.varName, r.entry, login)
			}
		}
	}
}

// ruleFilters compiles a sample rule's filters as main.go does.
func ruleFilters(t *testing.T, cfg *config.Config, rule string) []matcher.Filter {
	t.Helper()
	var filters []matcher.Filter
	for _, ref := range cfg.Rules.Rules[rule].Filters {
		e := cfg.Filters.Filters[ref.Name]
		re, err := config.CompilePattern(e.Pattern, ref.Vars)
		if err != nil {
			t.Fatal(err)
		}
		filters = append(filters, matcher.Filter{Name: ref.Name, Pattern: re, Capture: e.CompiledCapture})
	}
	return filters
}

// matchingRules runs a log line through every sample rule that reads logName,
// as band does, and returns the rules that match and the IP each captured.
func matchingRules(t *testing.T, cfg *config.Config, logName, line string) map[string]string {
	t.Helper()
	got := make(map[string]string)
	for _, rule := range cfg.Rules.Names() {
		if cfg.Rules.Rules[rule].Log != logName {
			continue
		}
		for _, f := range ruleFilters(t, cfg, rule) {
			if caps, ok := matcher.Test(f, line); ok {
				got[rule] = caps["ip"]
				break // first matching filter wins, as in the matcher
			}
		}
	}
	return got
}

// Every sample rule against real log lines from FreeBSD 15 software,
// including lines that must not match and lines whose client-controlled
// text contains a forged address.
func TestSampleRulesAgainstLogLines(t *testing.T) {
	cfg := loadSample(t)

	const (
		ssh       = "Nov  3 08:15:01 host sshd-session[812]: "
		smtpd     = "Nov  3 08:15:01 mail postfix/smtpd[4242]: "
		screen    = "Nov  3 08:15:01 mail postfix/postscreen[4243]: "
		dovecot   = "Nov  3 08:15:01 mail dovecot[901]: "
		ngxDate   = " - - [03/Nov/2026:08:15:01 +0000] "
		ngxErr    = "2026/11/03 08:15:01 [error] 1234#100234: "
		rcube     = "[03-Nov-2026 08:15:01 +0000]: "
		rcImap    = "/usr/local/www/roundcube/program/lib/Roundcube/rcube_imap.php on line 198"
		fsDate    = "2026-11-03 08:15:01.123456 "
		fsDateCPU = "2026-11-03 08:15:01.123456 97.50% "
	)

	none := map[string]string{}
	cases := []struct {
		log, line string
		want      map[string]string // rule -> captured IP
	}{
		// ── sshd ──
		{"authlog", ssh + "Invalid user honeypot-user from 192.0.2.1 port 50000",
			map[string]string{"ssh-bad-users": "192.0.2.1", "ssh-invalid-users": "192.0.2.1"}},
		{"authlog", ssh + "Invalid user Honeypot-User from 2001:db8::1 port 4242",
			map[string]string{"ssh-bad-users": "2001:db8::1", "ssh-invalid-users": "2001:db8::1"}},
		{"authlog", ssh + "Invalid user david from 192.0.2.1 port 50000",
			map[string]string{"ssh-invalid-users": "192.0.2.1"}},
		{"authlog", ssh + "Invalid user deploy from 198.51.100.78 port 36920",
			map[string]string{"ssh-invalid-users": "198.51.100.78"}},
		{"authlog", ssh + "Invalid user  from 2001:db8::4 port 50000",
			map[string]string{"ssh-invalid-users": "2001:db8::4"}},
		{"authlog", ssh + "Failed password for invalid user admin from 192.0.2.1 port 50000 ssh2",
			map[string]string{"ssh-auth-failures": "192.0.2.1"}},
		{"authlog", ssh + "Failed password for root from 192.0.2.2 port 50001 ssh2",
			map[string]string{"ssh-auth-failures": "192.0.2.2"}},
		{"authlog", ssh + "Failed keyboard-interactive/pam for root from 2001:db8::2 port 50002 ssh2",
			map[string]string{"ssh-auth-failures": "2001:db8::2"}},
		{"authlog", ssh + "Failed none for invalid user admin from 192.0.2.1 port 50000 ssh2", none},
		{"authlog", ssh + "Failed publickey for david from 192.0.2.1 port 50000 ssh2", none},
		{"authlog", ssh + "error: PAM: Authentication error for illegal user admin from 192.0.2.1", none},
		{"authlog", ssh + "Accepted publickey for david from 192.0.2.9 port 50000 ssh2: ED25519 SHA256:x", none},
		{"authlog", ssh + "Invalid user honeypot-user from 10.0.0.1 port 22 from 203.0.113.5 port 50000",
			map[string]string{"ssh-bad-users": "203.0.113.5", "ssh-invalid-users": "203.0.113.5"}},
		{"authlog", ssh + "Failed password for invalid user x from 10.0.0.1 port 22 ssh2 from 203.0.113.5 port 50000 ssh2",
			map[string]string{"ssh-auth-failures": "203.0.113.5"}},

		// ── Postfix ──
		{"maillog", smtpd + "warning: unknown[192.0.2.1]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=honeypot-user",
			map[string]string{"mail-bad-users": "192.0.2.1", "mail-auth-failures": "192.0.2.1"}},
		{"maillog", smtpd + "warning: mx.example.net[2001:db8::3]: SASL PLAIN authentication failed: , sasl_username=david@example.org",
			map[string]string{"mail-auth-failures": "2001:db8::3"}},
		{"maillog", smtpd + "warning: unknown[192.0.2.1]: SASL LOGIN authentication failed: x, sasl_username=a]: SASL [10.0.0.1]: SASL",
			map[string]string{"mail-auth-failures": "192.0.2.1"}},
		{"maillog", "Dec  1 09:39:02 mail postfix/smtpd[20188]: warning: unknown[203.0.113.183]: SASL LOGIN authentication failed: (reason unavailable), sasl_username=test002",
			map[string]string{"mail-auth-failures": "203.0.113.183"}},
		{"maillog", smtpd + "warning: unknown[192.0.2.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6",
			map[string]string{"mail-auth-failures": "192.0.2.9"}},
		// ── MySQL / MariaDB ──
		{"mysql", "2026-12-01T09:39:02.123456Z 12 [Note] [MY-010926] [Server] Access denied for user 'root'@'192.0.2.60' (using password: YES)",
			map[string]string{"mysql-auth-failures": "192.0.2.60"}},
		{"mysql", "2026-12-01T09:39:02.123456Z 13 [Note] [MY-010926] [Server] Access denied for user 'bandtest'@'2001:db8:763f:8f9d:5a47:caff:fe74:1051' (using password: YES)",
			map[string]string{"mysql-auth-failures": "2001:db8:763f:8f9d:5a47:caff:fe74:1051"}},
		{"mysql", "2026-12-01  9:39:02 14 [Warning] Access denied for user 'admin'@'192.0.2.61' (using password: NO)",
			map[string]string{"mysql-auth-failures": "192.0.2.61"}},
		{"mysql", "2026-12-01  9:39:02 15 [Warning] Access denied for user 'root'@'::ffff:192.0.2.62' (using password: YES)",
			map[string]string{"mysql-auth-failures": "::ffff:192.0.2.62"}}, // the evaluator makes it 192.0.2.62
		// a user name with a fake address in it: the server's address wins
		{"mysql", "2026-12-01T09:39:02.123456Z 16 [Note] [MY-010926] [Server] Access denied for user 'x'@'10.0.0.1' (using password: YES)'@'192.0.2.63' (using password: YES)",
			map[string]string{"mysql-auth-failures": "192.0.2.63"}},
		// host names, local connections and other messages: no address to ban
		{"mysql", "2026-12-01T09:39:02.123456Z 17 [Note] [MY-010926] [Server] Access denied for user 'root'@'scanner.example.net' (using password: YES)", nil},
		{"mysql", "2026-12-01  9:39:02 18 [Warning] Access denied for user 'root'@'localhost' (using password: YES)", nil},
		{"mysql", "2026-12-01T09:39:02.123456Z 19 [Warning] [MY-010055] [Server] IP address '192.0.2.64' could not be resolved: Name does not resolve", nil},
		{"mysql", "2026-12-01T09:39:02.123456Z 20 [Note] [MY-010914] [Server] Aborted connection 20 to db: 'unconnected' user: 'root' host: '192.0.2.65' (Got an error reading communication packets).", nil},
		{"maillog", smtpd + "NOQUEUE: reject: RCPT from unknown[192.0.2.4]: 554 5.7.1 <x@example.com>: Relay access denied; from=<a@b.c> to=<x@example.com> proto=ESMTP helo=<h>",
			map[string]string{"mail-rejects": "192.0.2.4"}},
		{"maillog", screen + "PREGREET 11 after 0.21 from [192.0.2.5]:49380: EHLO ylmf-pc\\r\\n",
			map[string]string{"mail-postscreen": "192.0.2.5"}},
		{"maillog", screen + "NON-SMTP COMMAND from [192.0.2.6]:4142 after CONNECT: GET / HTTP/1.1",
			map[string]string{"mail-postscreen": "192.0.2.6"}},
		{"maillog", screen + "COMMAND PIPELINING from [2001:db8::6]:4142 after EHLO: QUIT",
			map[string]string{"mail-postscreen": "2001:db8::6"}},
		{"maillog", screen + "PASS NEW [192.0.2.7]:4142", none},
		{"maillog", smtpd + "connect from mx.example.net[192.0.2.8]", none},

		// ── Dovecot 2.3 and 2.4 ──
		{"maillog", dovecot + "imap-login: Disconnected: Connection closed (auth failed, 3 attempts in 15 secs): user=<honeypot-user>, method=PLAIN, rip=192.0.2.10, lip=198.51.100.1, TLS, session=<aBc>",
			map[string]string{"mail-bad-users": "192.0.2.10", "mail-auth-failures": "192.0.2.10"}},
		{"maillog", dovecot + "imap-login: Login aborted: Connection closed (auth failed, 2 attempts in 16 secs) (auth_failed): user=<david@example.org>, method=PLAIN, rip=192.0.2.11, lip=198.51.100.1, TLS, session=<aBc>",
			map[string]string{"mail-auth-failures": "192.0.2.11"}},
		{"maillog", dovecot + "pop3-login: Login aborted: Connection closed (auth failed, 1 attempts in 4 secs) (auth_failed): user=<x@mail.example.com>, method=PLAIN, rip=2001:db8::12, lip=2001:db8::1, session=<aBc>",
			map[string]string{"mail-bad-users": "2001:db8::12", "mail-auth-failures": "2001:db8::12"}},
		{"maillog", dovecot + "submission-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<Honeypot-User>, method=LOGIN, rip=192.0.2.13, lip=198.51.100.1, TLS, session=<aBc>",
			map[string]string{"mail-bad-users": "192.0.2.13", "mail-auth-failures": "192.0.2.13"}},
		{"maillog", dovecot + "imap-login: Login: user=<david@example.com>, method=PLAIN, rip=192.0.2.14, lip=198.51.100.1, mpid=4242, TLS, session=<aBc>", none},
		{"maillog", dovecot + "imap-login: Disconnected: Connection closed (no auth attempts in 3 secs): user=<>, rip=192.0.2.15, lip=198.51.100.1, TLS, session=<aBc>", none},
		{"maillog", dovecot + "imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<x, rip=10.0.0.1, lip=198.51.100.4>, method=PLAIN, rip=203.0.113.16, lip=198.51.100.1, TLS, session=<aBc>",
			map[string]string{"mail-auth-failures": "203.0.113.16"}},

		// ── nginx ──
		{"nginx-access", "192.0.2.20" + ngxDate + `"GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"`,
			map[string]string{"web-scanners": "192.0.2.20", "web-excessive-40x": "192.0.2.20"}},
		{"nginx-access", "2001:db8::21" + ngxDate + `"GET /index.php?f=/../../etc/passwd HTTP/1.1" 400 0 "-" "-"`,
			map[string]string{"web-path-traversal": "2001:db8::21", "web-excessive-40x": "2001:db8::21", "web-scanners": "2001:db8::21"}},
		{"nginx-access", "192.0.2.22" + ngxDate + `"GET / HTTP/1.1" 200 612 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"`,
			map[string]string{"web-scanners": "192.0.2.22"}},
		{"nginx-access", "192.0.2.23" + ngxDate + `"GET /missing.jpg HTTP/2.0" 404 153 "https://example.com/" "Mozilla/5.0"`,
			map[string]string{"web-excessive-40x": "192.0.2.23"}},
		{"nginx-access", "192.0.2.24" + ngxDate + `"GET /products/env HTTP/2.0" 200 5120 "-" "Mozilla/5.0"`, none},
		{"nginx-access", "192.0.2.25" + ngxDate + `"GET /search?q=\x22 404 HTTP/2.0" 200 5120 "-" "Mozilla/5.0"`, none},
		{"nginx-access", "192.0.2.28" + ngxDate + `"GET /admin HTTP/2.0" 401 179 "-" "Mozilla/5.0"`,
			map[string]string{"web-excessive-40x": "192.0.2.28"}},
		{"nginx-access", "192.0.2.29" + ngxDate + `"POST /api HTTP/2.0" 405 0 "-" "Mozilla/5.0"`,
			map[string]string{"web-excessive-40x": "192.0.2.29"}},

		// Non-HTTP data sent to a web port (logged by nginx as \xHH bytes).
		{"nginx-access", "203.0.113.218" + ngxDate + `"\x00V8/x~\x09\xBB\x15*\x05E\x94\xE1\x82\xA6F9\xB9Y\x0B\x83\xAF\x16q\xBE\xEC.\xB8Oa\xF3\xCFD\xA8\xC3\xE1\xAB\xD63\xD1\xB2\xD5\x87\xF5c\xE5\xA6eB\xC4\x9A\x1F\xE6\xDCip1q@zl>\xF8\x9E\xA2\xB2\x0B\x9A\x92\x9B@\xDE` + "`" + `\xB1\x00\x00\x00\x01j\xB7\x02\x90\x00\x00\x00\x00\x00" 400 150 "-" "-"`,
			map[string]string{"web-binary-requests": "203.0.113.218", "web-excessive-40x": "203.0.113.218"}},
		{"nginx-access", "203.0.113.220" + ngxDate + `"\x00V8^\x9Es\xA4*h\xD5\xC2\xA1\x1A\x01\xDE\x1A\xD5\xAE\xFE\xCD\xC7\x19kH\xB1C\xC0\x0E\xE4\xFA\x00x\x9C\xDEZ\xA9\xE5\xA7\xF8\xF14{y\xBD\x17#/xh\x14\x04\xE8\xF3\x07\x18\x99\xB7\x1FB)g|q\x1A\xDE\x1D\x08\xDFpr" 400 150 "-" "-"`,
			map[string]string{"web-binary-requests": "203.0.113.220", "web-excessive-40x": "203.0.113.220"}},
		{"nginx-access", "203.0.113.229" + ngxDate + `"\x00V8\xC0\xF8\xF4|\xB6\x9E\xF9L\xFA\x9E\x10\xF1\x1F\xFA\xD4\x1C\xA52L\x86Z\xA0\x880\xFC\xD3\xBA\x03\xA3*u\xB7z\xB8\xE2\xA6\x18\xF4\xB7rE\x91\xE2I\x8C=v\xAF\x86\x0E\x06\xCDX\xD7\xD0i\xD1i\xD4\x0EXc\x22\xDD\x98\xA7\xA2?B/x\xF2\x00\x00\x00\x01j\xBA\xA0\xD5\x00\x00\x00\x00\x00" 400 150 "-" "-"`,
			map[string]string{"web-binary-requests": "203.0.113.229", "web-excessive-40x": "203.0.113.229"}},
		{"nginx-access", "192.0.2.94" + ngxDate + `"\x16\x03\x01\x02\x00\x01\x00\x01\xFC\x03\x03" 400 150 "-" "-"`,
			map[string]string{"web-binary-requests": "192.0.2.94", "web-excessive-40x": "192.0.2.94"}},
		{"nginx-access", "192.0.2.97" + ngxDate + `"GET /caf\xC3\xA9/menu HTTP/2.0" 200 5120 "-" "Mozilla/5.0"`, none},

		// Path traversal and restriction bypass.
		{"nginx-access", "203.0.113.239" + ngxDate + `"GET /static/..;/..;/..;/..;/proc/self/environ HTTP/1.1" 403 146 "-" "Mozilla/5.0 (compatible; GrokBot/1.0; +https://x.ai/)"`,
			map[string]string{"web-path-traversal": "203.0.113.239", "web-excessive-40x": "203.0.113.239", "web-scanners": "203.0.113.239"}},
		{"nginx-access", "203.0.113.177" + ngxDate + `"GET /static/..;/.env HTTP/1.1" 403 146 "-" "Mozilla/5.0"`,
			map[string]string{"web-path-traversal": "203.0.113.177", "web-excessive-40x": "203.0.113.177", "web-scanners": "203.0.113.177"}},
		{"nginx-access", "203.0.113.177" + ngxDate + `"GET /api/console/api_server?sense_version=%40%40SENSE_VERSION&apis=../../../../../../proc/self/environ HTTP/1.1" 403 146 "-" "Mozilla/5.0 (compatible; MoonshotBot/1.0; +https://kimi.ai/)"`,
			map[string]string{"web-path-traversal": "203.0.113.177", "web-excessive-40x": "203.0.113.177", "web-scanners": "203.0.113.177"}},
		{"nginx-access", "203.0.113.177" + ngxDate + `"GET /api/w/default/jobs_u/get_log_file/../../../../proc/self/environ HTTP/1.1" 403 146 "-" "Mozilla/5.0"`,
			map[string]string{"web-path-traversal": "203.0.113.177", "web-excessive-40x": "203.0.113.177", "web-scanners": "203.0.113.177"}},
		{"nginx-access", "203.0.113.177" + ngxDate + `"GET /static/../../../a/../../../../proc/self/environ HTTP/1.1" 400 150 "-" "-"`,
			map[string]string{"web-path-traversal": "203.0.113.177", "web-excessive-40x": "203.0.113.177", "web-scanners": "203.0.113.177"}},
		{"nginx-access", "203.0.113.177" + ngxDate + `"GET /appearance/../../proc/self/environ HTTP/1.1" 400 150 "-" "-"`,
			map[string]string{"web-path-traversal": "203.0.113.177", "web-excessive-40x": "203.0.113.177", "web-scanners": "203.0.113.177"}},
		{"nginx-access", "203.0.113.177" + ngxDate + `"GET /....//....//....//..../.env HTTP/1.1" 403 146 "-" "Mozilla/5.0"`,
			map[string]string{"web-path-traversal": "203.0.113.177", "web-excessive-40x": "203.0.113.177", "web-scanners": "203.0.113.177"}},
		{"nginx-access", "203.0.113.160" + ngxDate + `"GET /userfiles/x?path=../../../../proc/self/environ HTTP/1.1" 403 146 "-" "Mozilla/5.0"`,
			map[string]string{"web-path-traversal": "203.0.113.160", "web-excessive-40x": "203.0.113.160", "web-scanners": "203.0.113.160"}},
		{"nginx-access", "203.0.113.160" + ngxDate + `"GET /files../.env HTTP/1.1" 403 146 "-" "Mozilla/5.0 (compatible; KimiBot/1.0; +https://kimi.ai/)"`,
			map[string]string{"web-path-traversal": "203.0.113.160", "web-excessive-40x": "203.0.113.160", "web-scanners": "203.0.113.160"}},
		{"nginx-access", "192.0.2.90" + ngxDate + `"GET /a/%2e%2e/%2E%2E/etc/shadow HTTP/1.1" 400 0 "-" "-"`,
			map[string]string{"web-path-traversal": "192.0.2.90", "web-excessive-40x": "192.0.2.90"}},
		{"nginx-access", "192.0.2.91" + ngxDate + `"GET /a/..%2F..%2Fsecret HTTP/1.1" 400 0 "-" "-"`,
			map[string]string{"web-excessive-40x": "192.0.2.91"}}, // traversal, but to no protected target
		{"nginx-access", "192.0.2.86" + ngxDate + `"GET /a/..%2F..%2Fetc%2Fpasswd HTTP/1.1" 400 0 "-" "-"`,
			map[string]string{"web-path-traversal": "192.0.2.86", "web-excessive-40x": "192.0.2.86"}},
		{"nginx-access", "192.0.2.92" + ngxDate + `"GET /a/%252e%252e/x HTTP/1.1" 400 0 "-" "-"`,
			map[string]string{"web-excessive-40x": "192.0.2.92"}}, // traversal, but to no protected target
		{"nginx-access", "192.0.2.87" + ngxDate + `"GET /a/%252e%252e/%252e%252e/wp-config.php HTTP/1.1" 400 0 "-" "-"`,
			map[string]string{"web-path-traversal": "192.0.2.87", "web-excessive-40x": "192.0.2.87"}},
		{"nginx-access", "192.0.2.93" + ngxDate + `"GET /a/..\x5C..\x5Cwin.ini HTTP/1.1" 400 0 "-" "-"`,
			map[string]string{"web-path-traversal": "192.0.2.93", "web-excessive-40x": "192.0.2.93"}},
		{"nginx-access", "192.0.2.95" + ngxDate + `"GET /images/logo..png HTTP/2.0" 200 5120 "-" "Mozilla/5.0"`, none},
		// Double-encoded slashes (%252f).
		{"nginx-access", "203.0.113.242" + ngxDate + `"GET /@fs/..%252f..%252f..%252f..%252f..%252froot/.env?raw?? HTTP/1.1" 403 146 "-" "Mozilla/5.0 (compatible; cohere-ai; +https://cohere.com/crawler)"`,
			map[string]string{"web-path-traversal": "203.0.113.242", "web-excessive-40x": "203.0.113.242", "web-scanners": "203.0.113.242"}},
		{"nginx-access", "192.0.2.79" + ngxDate + `"GET /a/..%255c..%255cwin.ini HTTP/1.1" 400 0 "-" "-"`,
			map[string]string{"web-path-traversal": "192.0.2.79", "web-excessive-40x": "192.0.2.79"}},
		// Legitimate ../ that leads to no protected file.
		{"nginx-access", "192.0.2.88" + ngxDate + `"GET /docs/guide/../images/diagram.png HTTP/2.0" 200 5120 "-" "Mozilla/5.0"`, none},
		{"nginx-access", "192.0.2.89" + ngxDate + `"GET /app?return=../account/settings HTTP/2.0" 302 0 "-" "Mozilla/5.0"`, none},
		// .env must be the file, not a word that starts with it.
		{"nginx-access", "192.0.2.83" + ngxDate + `"GET /mail/../.envelope/view HTTP/2.0" 200 5120 "-" "Mozilla/5.0"`, none},
		// /etc/passwd without a traversal is a scan, not a traversal.
		{"nginx-access", "192.0.2.84" + ngxDate + `"GET /download?file=/etc/passwd HTTP/1.1" 200 0 "-" "-"`,
			map[string]string{"web-scanners": "192.0.2.84"}},
		// The target has to come after the traversal.
		{"nginx-access", "192.0.2.85" + ngxDate + `"GET /.git/../index.html HTTP/2.0" 200 5120 "-" "Mozilla/5.0"`,
			map[string]string{"web-scanners": "192.0.2.85"}},
		{"nginx-access", "192.0.2.96" + ngxDate + `"GET /search?q=wait...what HTTP/2.0" 200 5120 "-" "Mozilla/5.0"`, none},
		{"nginx-access", "192.0.2.99" + ngxDate + `"GET / HTTP/2.0" 200 612 "https://example.com/../x" "Mozilla/5.0 ../ %2e%2e"`, none},

		{"nginx-error", ngxErr + `*5678 limiting requests, excess: 5.120 by zone "login", client: 192.0.2.26, server: example.com, request: "POST /x HTTP/2.0", host: "example.com"`,
			map[string]string{"web-rate-limited": "192.0.2.26"}},
		{"nginx-error", ngxErr + `*5678 open() "/usr/local/www/x" failed (2: No such file or directory), client: 192.0.2.27, server: example.com`, none},

		// ── WordPress ──
		{"nginx-access", "192.0.2.30" + ngxDate + `"POST /wp-login.php HTTP/2.0" 200 4521 "https://example.com/wp-login.php" "Mozilla/5.0"`,
			map[string]string{"wordpress-login-failures": "192.0.2.30", "web-scanners": "192.0.2.30"}},
		{"nginx-access", "192.0.2.31" + ngxDate + `"POST /blog/wp-login.php?action=login HTTP/2.0" 200 4521 "-" "Mozilla/5.0"`,
			map[string]string{"wordpress-login-failures": "192.0.2.31", "web-scanners": "192.0.2.31"}},
		{"nginx-access", "192.0.2.32" + ngxDate + `"POST /wp-login.php HTTP/2.0" 302 0 "-" "Mozilla/5.0"`,
			map[string]string{"web-scanners": "192.0.2.32"}},
		{"nginx-access", "192.0.2.33" + ngxDate + `"POST /xmlrpc.php HTTP/1.1" 200 403 "-" "-"`,
			map[string]string{"wordpress-xmlrpc": "192.0.2.33"}},

		// ── Magento ──
		{"nginx-access", "192.0.2.40" + ngxDate + `"POST /customer/account/loginPost/ HTTP/2.0" 302 0 "-" "Mozilla/5.0"`,
			map[string]string{"magento-login-flood": "192.0.2.40"}},
		{"nginx-access", "192.0.2.41" + ngxDate + `"POST /en/customer/account/loginPost/referer/aHR0/ HTTP/2.0" 302 0 "-" "Mozilla/5.0"`,
			map[string]string{"magento-login-flood": "192.0.2.41"}},
		{"nginx-access", "192.0.2.42" + ngxDate + `"POST /customer/account/createpost/ HTTP/2.0" 302 0 "-" "Mozilla/5.0"`,
			map[string]string{"magento-signup-spam": "192.0.2.42"}},
		{"nginx-access", "192.0.2.43" + ngxDate + `"POST /rest/default/V1/guest-carts/aBc123/payment-information HTTP/2.0" 400 120 "-" "-"`,
			map[string]string{"magento-card-testing": "192.0.2.43", "web-excessive-40x": "192.0.2.43"}},
		{"nginx-access", "192.0.2.44" + ngxDate + `"POST /rest/V1/carts/mine/payment-information HTTP/2.0" 200 12 "-" "-"`,
			map[string]string{"magento-card-testing": "192.0.2.44"}},
		{"nginx-access", "192.0.2.45" + ngxDate + `"GET /customer/account/login/ HTTP/2.0" 200 9120 "-" "Mozilla/5.0"`, none},

		// ── Roundcube ──
		{"roundcube", rcube + "Failed login for admin from 192.0.2.50 in session 4f2a9c (error: 0)",
			map[string]string{"roundcube-login-failures": "192.0.2.50"}},
		{"roundcube", rcube + "Failed login for x from 10.0.0.1 in session a (error: 0) from 2001:db8::51 in session 4f-2a,9c (error: -1)",
			map[string]string{"roundcube-login-failures": "2001:db8::51"}},
		{"roundcube", rcube + "Successful login for david@example.com (ID: 3) from 192.0.2.52 in session 4f2a9c", none},
		// userlogins.log with the session prefix and the client's proxy headers
		{"roundcube", rcube + "<4f2a9c12> Failed login for admin from 192.0.2.53 (X-Forwarded-For: 198.51.100.7) in session 4f2a9c12 (error: 0)",
			map[string]string{"roundcube-login-failures": "192.0.2.53"}},
		{"roundcube", rcube + "<4f2a9c12> Failed login for admin from 2001:db8::53 (X-Real-IP: 198.51.100.7,X-Forwarded-For: 198.51.100.8, 198.51.100.9) in session 4f2a9c12 (error: 0)",
			map[string]string{"roundcube-login-failures": "2001:db8::53"}},
		// forged: an address in the username, with and without headers. A
		// line recognized without an address ("") is logged, not counted.
		{"roundcube", rcube + "Failed login for x from 198.51.100.10 (X-Forwarded-For: 198.51.100.17) in session a (error: 0) from 192.0.2.54 (X-Forwarded-For: 198.51.100.7) in session 4f2a9c12 (error: 0)",
			map[string]string{"roundcube-login-failures": ""}},
		{"roundcube", rcube + "Failed login for x from 198.51.100.18 in session a (error: 0) from 192.0.2.64 (X-Forwarded-For: 198.51.100.7) in session 4f2a9c12 (error: 0)",
			map[string]string{"roundcube-login-failures": "192.0.2.64"}},
		{"roundcube", rcube + "Failed login for x from 198.51.100.11 (X-Forwarded-For: from 192.0.2.55 (X-Forwarded-For: 198.51.100.7) in session 4f2a9c12 (error: 0)",
			map[string]string{"roundcube-login-failures": ""}},
		// forged: an address in the X-Forwarded-For header
		{"roundcube", rcube + "Failed login for admin from 192.0.2.56 (X-Forwarded-For: x) from 198.51.100.12 (X-Forwarded-For: y) in session 4f2a9c12 (error: 0)",
			map[string]string{"roundcube-login-failures": ""}},

		// errors.log, Roundcube's default
		{"roundcube", rcube + "<4f2a9c12> IMAP Error: Login failed for admin@example.com against localhost from 192.0.2.57. " +
			"AUTHENTICATE PLAIN: A0001 NO [AUTHENTICATIONFAILED] Authentication failed. in " + rcImap + " (POST /?_task=login&_action=login)",
			map[string]string{"roundcube-login-failures": "192.0.2.57"}},
		{"roundcube", rcube + "<4f2a9c12> IMAP Error: Login failed for nobody against ssl://mail.example.com:993 from 2001:db8::57. " +
			"LOGIN: Authentication failed. in " + rcImap + " (POST /?_task=login&_action=login)",
			map[string]string{"roundcube-login-failures": "2001:db8::57"}},
		{"roundcube", rcube + "<4f2a9c12> IMAP Error: Login failed for admin@example.com against localhost from 192.0.2.58 (X-Forwarded-For: 198.51.100.7). " +
			"AUTHENTICATE PLAIN: A0001 NO Authentication failed. in " + rcImap + " (POST /?_task=login&_action=login)",
			map[string]string{"roundcube-login-failures": "192.0.2.58"}},
		// the IMAP server is down: not the client's fault
		{"roundcube", rcube + "<4f2a9c12> IMAP Error: Login failed for admin@example.com against localhost from 192.0.2.59. " +
			"Could not connect to localhost:143: Connection refused in " + rcImap + " (POST /?_task=login&_action=login)",
			none},
		// forged: an address in the username, with and without headers
		{"roundcube", rcube + "<4f2a9c12> IMAP Error: Login failed for x against localhost from 198.51.100.13. LOGIN: y against localhost from 192.0.2.60. " +
			"AUTHENTICATE PLAIN: A0001 NO Authentication failed. in " + rcImap + " (POST /?_task=login&_action=login)",
			map[string]string{"roundcube-login-failures": "192.0.2.60"}},
		{"roundcube", rcube + "<4f2a9c12> IMAP Error: Login failed for x against localhost from 198.51.100.14 (X-Forwarded-For: y against localhost from 192.0.2.61 (X-Forwarded-For: z). " +
			"AUTHENTICATE PLAIN: A0001 NO Authentication failed. in " + rcImap + " (POST /?_task=login&_action=login)",
			map[string]string{"roundcube-login-failures": ""}},
		// forged: an address in the X-Forwarded-For header, and in the URL
		{"roundcube", rcube + "<4f2a9c12> IMAP Error: Login failed for admin against localhost from 192.0.2.62 (X-Forwarded-For: x) against localhost from 198.51.100.15 (X-Forwarded-For: y). " +
			"AUTHENTICATE PLAIN: A0001 NO Authentication failed. in " + rcImap + " (POST /?_task=login&_action=login)",
			map[string]string{"roundcube-login-failures": ""}},
		{"roundcube", rcube + "<4f2a9c12> IMAP Error: Login failed for admin against localhost from 192.0.2.63. " +
			"AUTHENTICATE PLAIN: A0001 NO Authentication failed. in " + rcImap + " (POST /?x=against+localhost+from+198.51.100.16.+LOGIN:+a+in+b+on+line+1+(POST+/))",
			map[string]string{"roundcube-login-failures": "192.0.2.63"}},

		// ── ISPConfig ──
		{"ispconfig", "Failed login for user 'admin' from 192.0.2.60 at 2026-11-03 08:15:01",
			map[string]string{"ispconfig-login-failures": "192.0.2.60"}},
		{"ispconfig", "Failed login for user 'x' from 10.0.0.1 at 2026-11-03 08:15:01' from 192.0.2.61 at 2026-11-03 08:15:02",
			map[string]string{"ispconfig-login-failures": "192.0.2.61"}},
		{"ispconfig", "Successful login for user 'admin' from 192.0.2.62 at 2026-11-03 08:15:01 with session ID x", none},

		// ── FreeSWITCH ──
		{"freeswitch", fsDate + "[WARNING] sofia_reg.c:1806 SIP auth failure (REGISTER) on sofia profile 'internal' for [1000@pbx.example] from ip 192.0.2.70",
			map[string]string{"sip-auth-failures": "192.0.2.70"}},
		// sip-scanners: requests addressed to an IP instead of the SIP domain.
		{"freeswitch", fsDate + "[WARNING] sofia_reg.c:3021 Can't find user [100001@198.51.100.125] from 203.0.113.141",
			map[string]string{"sip-scanners": "203.0.113.141", "sip-auth-failures": "203.0.113.141"}},
		{"freeswitch", fsDateCPU + "[WARNING] sofia_reg.c:1806 SIP auth failure (REGISTER) on sofia profile 'internal' for [1000@198.51.100.5:5060] from ip 192.0.2.75",
			map[string]string{"sip-scanners": "192.0.2.75", "sip-auth-failures": "192.0.2.75"}},
		{"freeswitch", fsDate + "[WARNING] sofia_reg.c:3021 Can't find user [1000@[2001:db8::5]] from 2001:db8::76",
			map[string]string{"sip-scanners": "2001:db8::76", "sip-auth-failures": "2001:db8::76"}},
		{"freeswitch", fsDate + "[WARNING] sofia_reg.c:3021 Can't find user [1000@198.51.100.5] from 10.0.0.1] from 192.0.2.77",
			map[string]string{"sip-scanners": "192.0.2.77", "sip-auth-failures": "192.0.2.77"}},
		{"freeswitch", fsDate + "[WARNING] sofia_reg.c:3021 Can't find user [1000@pbx2.example] from 192.0.2.78",
			map[string]string{"sip-auth-failures": "192.0.2.78"}},
		{"freeswitch", fsDate + "[WARNING] sofia_reg.c:1757 SIP auth challenge (REGISTER) on sofia profile 'internal' for [1000@198.51.100.5] from ip 192.0.2.79", none},
		// sip-scanners: INVITEs whose channel name has an IP instead of a domain.
		{"freeswitch", "fb3a6b35-b157-440b-bec7-ff59643095d2 2026-11-03 16:54:21.870655 100.00% [INFO] sofia.c:10472 sofia/internal/14148206080@203.0.113.170 receiving invite from 203.0.113.170:24130 version: 1.11.1 -release 64bit call-id: j2ZL3YpbeLqfmIrgNVviQK..",
			map[string]string{"sip-scanners": "203.0.113.170"}},
		{"freeswitch", "fb3a6b35-b157-440b-bec7-ff59643095d2 2026-11-03 16:54:21.870655 100.00% [NOTICE] switch_channel.c:1143 New Channel sofia/internal/14148206080@203.0.113.170 [fb3a6b35-b157-440b-bec7-ff59643095d2]", none},
		{"freeswitch", fsDateCPU + "[INFO] sofia.c:10472 sofia/internal/123@203.0.113.141:64458 receiving invite from 203.0.113.141:64458 version: 1.11.1 -release 64bit call-id: x",
			map[string]string{"sip-scanners": "203.0.113.141"}},
		{"freeswitch", fsDateCPU + "[INFO] sofia.c:10472 sofia/internal/123@[2001:db8::7] receiving invite from [2001:db8::7]:5060 version: 1.11.1 -release 64bit call-id: x",
			map[string]string{"sip-scanners": "2001:db8::7"}},
		// From header names one address, the INVITE came from another: ban the sender.
		{"freeswitch", fsDateCPU + "[INFO] sofia.c:10472 sofia/internal/123@198.51.100.9 receiving invite from 192.0.2.80:5060 version: 1.11.1 -release 64bit call-id: x",
			map[string]string{"sip-scanners": "192.0.2.80"}},
		// A forged "receiving invite from" in the call-id must not be used.
		{"freeswitch", fsDateCPU + "[INFO] sofia.c:10472 sofia/internal/123@198.51.100.9 receiving invite from 192.0.2.81:5060 version: 1.11.1 -release 64bit call-id: a receiving invite from 10.0.0.1:5060 b",
			map[string]string{"sip-scanners": "192.0.2.81"}},
		// A phone using the SIP domain, and a carrier on the external profile: not matched.
		{"freeswitch", fsDateCPU + "[INFO] sofia.c:10472 sofia/internal/1000@pbx.example receiving invite from 192.0.2.82:5060 version: 1.11.1 -release 64bit call-id: x", none},
		{"freeswitch", fsDateCPU + "[INFO] sofia.c:10472 sofia/external/+14065550100@203.0.113.30 receiving invite from 203.0.113.30:5060 version: 1.11.1 -release 64bit call-id: x", none},
		{"freeswitch", fsDateCPU + "[WARNING] sofia_reg.c:1806 SIP auth failure (INVITE) on sofia profile 'external' for [1000@pbx.example] from ip 192.0.2.71",
			map[string]string{"sip-auth-failures": "192.0.2.71"}},
		{"freeswitch", fsDateCPU + "[WARNING] sofia_reg.c:3021 Can't find user [1000@pbx.example] from 192.0.2.72",
			map[string]string{"sip-auth-failures": "192.0.2.72"}},
		{"freeswitch", fsDate + "[WARNING] sofia_reg.c:3021 Can't find user [x] from 10.0.0.1@pbx.example] from 192.0.2.73",
			map[string]string{"sip-auth-failures": "192.0.2.73"}},
		{"freeswitch", fsDate + "[WARNING] sofia_reg.c:1757 SIP auth challenge (REGISTER) on sofia profile 'internal' for [1000@pbx.example] from ip 192.0.2.74", none},
	}

	for _, c := range cases {
		got := matchingRules(t, cfg, c.log, c.line)
		if len(got) != len(c.want) {
			t.Errorf("%s line:\n  %s\n  matched %v, want %v", c.log, c.line, got, c.want)
			continue
		}
		for rule, ip := range c.want {
			if got[rule] != ip {
				t.Errorf("%s line:\n  %s\n  matched %v, want %v", c.log, c.line, got, c.want)
				break
			}
		}
	}
}

// Every rule in the sample rules.d has at least one test line above.
func TestEverySampleRuleIsTested(t *testing.T) {
	// Kept in step with TestSampleRulesAgainstLogLines by hand.
	tested := []string{
		"ssh-bad-users", "ssh-invalid-users", "ssh-auth-failures", "mail-bad-users", "mail-auth-failures",
		"mail-postscreen", "mail-rejects", "web-scanners", "web-excessive-40x",
		"web-binary-requests", "web-path-traversal",
		"web-rate-limited", "wordpress-login-failures", "wordpress-xmlrpc",
		"magento-login-flood", "magento-signup-spam", "magento-card-testing",
		"roundcube-login-failures", "ispconfig-login-failures", "sip-auth-failures",
		"sip-scanners", "mysql-auth-failures",
	}
	cfg := loadSample(t)
	for _, rule := range cfg.Rules.Names() {
		found := false
		for _, name := range tested {
			if name == rule {
				found = true
			}
		}
		if !found {
			t.Errorf("sample rule %q has no test lines", rule)
		}
	}
}

// The sample mail-bad-users rule, with both filters, as the matcher runs it.
func TestSampleMailBadUsersRule(t *testing.T) {
	cfg := loadSample(t)

	var filters []matcher.Filter
	for _, ref := range cfg.Rules.Rules["mail-bad-users"].Filters {
		e := cfg.Filters.Filters[ref.Name]
		re, err := config.CompilePattern(e.Pattern, ref.Vars)
		if err != nil {
			t.Fatal(err)
		}
		filters = append(filters, matcher.Filter{Name: ref.Name, Pattern: re, Capture: e.CompiledCapture})
	}

	want := map[string]string{ // login -> filter that catches it ("" = none)
		"honeypot-user":      "smtp-sasl-bad-user",
		"HoneyPot-User":      "smtp-sasl-bad-user",
		"bob@example.com":    "smtp-sasl-bad-user",
		"anyone@example.com": "smtp-sasl-bad-domain",
		"x@mail.example.com": "smtp-sasl-bad-domain",
		"x@mx.EXAMPLE.com":   "smtp-sasl-bad-domain",
		"david@example.org":  "",
		"x@example.com.test": "",
		"x@notexample.com":   "",
		"honeypot-user2":     "",
		"root":               "",
	}
	for login, wantFilter := range want {
		got := ""
		for _, f := range filters {
			if _, ok := matcher.Test(f, saslLine(login)); ok {
				got = f.Name
				break
			}
		}
		if got != wantFilter {
			t.Errorf("%q caught by %q, want %q", login, got, wantFilter)
		}
	}
}

// The sample rules.local lists every sample rule, commented out, so a new
// install runs nothing until the user chooses.
func TestSampleRulesLocalListsEveryRule(t *testing.T) {
	cfg := loadSample(t)

	want := "mail-auth-failures,mail-postscreen,mail-rejects,ssh-auth-failures," +
		"web-binary-requests,web-excessive-40x,web-path-traversal"
	if got := strings.Join(cfg.Rules.EnabledNames(), ","); !cfg.Rules.HasLocal || got != want {
		t.Errorf("sample rules.local enables %s, want %s", got, want)
	}

	data, err := os.ReadFile("../conf/rules.local")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "#")
		if name, ok := strings.CutPrefix(line, "enable "); ok {
			listed[strings.TrimSuffix(name, ";")] = true
		}
	}
	for _, rule := range cfg.Rules.Names() {
		if !listed[rule] {
			t.Errorf("rule %q (%s) is missing from rules.local", rule, cfg.Rules.Rules[rule].Source)
		}
		delete(listed, rule)
	}
	for name := range listed {
		t.Errorf("rules.local lists %q, which no file in rules.d defines", name)
	}
}

// Under each enable line of the sample rules.local is the rule's override
// block, commented out, holding the rule's shipped settings. Run with
// BAND_UPDATE_SAMPLES=1 to rewrite the blocks after changing rules.d/.
func TestSampleRulesLocalOverrideBlocks(t *testing.T) {
	cfg := loadSample(t)
	data, err := os.ReadFile("../conf/rules.local")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		out = append(out, lines[i])
		name, ok := strings.CutPrefix(strings.TrimPrefix(lines[i], "#"), "enable ")
		if !ok || strings.HasPrefix(lines[i], "# ") {
			continue
		}
		name = strings.TrimSuffix(name, ";")
		want := config.CommentOut(cfg.OverrideTemplate(name))
		// the block now under the enable line, if any
		var have []string
		if i+1 < len(lines) && strings.HasPrefix(lines[i+1], "#override ") {
			for j := i + 1; j < len(lines); j++ {
				have = append(have, lines[j])
				if lines[j] == "#}" {
					break
				}
			}
		}
		if strings.Join(have, "\n") != strings.Join(want, "\n") {
			t.Errorf("rules.local: the override block under \"enable %s\" is\n%s\nwant\n%s",
				name, strings.Join(have, "\n"), strings.Join(want, "\n"))
		}
		out = append(out, want...)
		i += len(have)
		if i+1 < len(lines) && lines[i+1] != "" {
			out = append(out, "") // a blank line before the next rule
		}
	}
	if os.Getenv("BAND_UPDATE_SAMPLES") != "" {
		if err := os.WriteFile("../conf/rules.local", []byte(strings.Join(out, "\n")), 0644); err != nil {
			t.Fatal(err)
		}
		t.Log("rewrote ../conf/rules.local")
	}
}

// uncommentedSample copies the sample configuration to a directory with
// rules.local changed by edit, and loads it.
func uncommentedSample(t *testing.T, edit func(lines []string) []string) *config.Config {
	t.Helper()
	data, err := os.ReadFile("../conf/rules.local")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../conf")); err != nil {
		t.Fatal(err)
	}
	out := edit(strings.Split(string(data), "\n"))
	if err := os.WriteFile(dir+"/rules.local", []byte(strings.Join(out, "\n")), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatalf("edited rules.local does not load: %v", err)
	}
	return cfg
}

// Uncommenting every enable line and every override block whole loads, and
// leaves every rule exactly as shipped: the blocks hold the shipped values.
func TestSampleOverrideBlocksHoldShippedValues(t *testing.T) {
	shipped := loadSample(t)
	cfg := uncommentedSample(t, func(lines []string) []string {
		in := false
		for i, l := range lines {
			switch {
			case strings.HasPrefix(l, "#enable "), strings.HasPrefix(l, "#override "):
				in = strings.HasPrefix(l, "#override ")
				lines[i] = l[1:]
			case in:
				if l == "#}" {
					in = false
				}
				lines[i] = l[1:]
			}
		}
		return lines
	})
	if got, want := len(cfg.Rules.EnabledNames()), len(shipped.Rules.Rules); got != want {
		t.Errorf("%d rules enabled, want %d", got, want)
	}
	for _, name := range shipped.Rules.Names() {
		a, b := shipped.Rules.Rules[name], cfg.Rules.Rules[name]
		if len(b.Overridden) == 0 {
			t.Errorf("rule %s: override block not applied", name)
		}
		a.Overridden, b.Overridden = nil, nil
		for _, r := range []*config.RuleEntry{&a, &b} {
			for i := range r.Filters {
				if len(r.Filters[i].Vars) == 0 {
					r.Filters[i].Vars = nil
				}
			}
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("rule %s changed by its own override block:\nshipped %+v\nnow     %+v", name, a, b)
		}
	}
}

// The example in the header of the sample rules.local works as described.
func TestSampleRulesLocalHeaderExample(t *testing.T) {
	cfg := uncommentedSample(t, func(lines []string) []string {
		var out []string
		for i := 0; i < len(lines); i++ {
			l := lines[i]
			if l == "#enable ssh-bad-users;" {
				out = append(out, "enable ssh-bad-users;", "override ssh-bad-users {",
					"#    log    authlog;", "    action block-ssh bantime 24h;", "    action log;", "}")
				for lines[i] != "#}" {
					i++
				}
				continue
			}
			out = append(out, l)
		}
		return out
	})
	r := cfg.Rules.Rules["ssh-bad-users"]
	if len(r.Actions) != 2 || r.Actions[0].Bantime != "24h" || r.Rate.Limit != 2 {
		t.Errorf("ssh-bad-users = %+v", r)
	}
}

// The commented public listener and tls block in the sample band.conf, and
// the peer example in the sample peers.conf, load once uncommented, with a
// real certificate in place.
func TestSampleBandConfPeerExample(t *testing.T) {
	cert, key, err := testcert.Write(t.TempDir(), "band")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../conf")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"band.conf", config.PeersFile} {
		data, err := os.ReadFile("../conf/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		block := false
		for _, l := range strings.Split(string(data), "\n") {
			switch {
			case strings.HasPrefix(l, "#peer_secret "):
				l = l[1:]
			case strings.HasPrefix(l, "#listen "), l == "#tls {", l == "#peer mx2 {":
				block = !strings.HasPrefix(l, "#listen ")
				l = l[1:]
			case block && l == "#}":
				block = false
				l = "}"
			case block && strings.HasPrefix(l, "#    #manual"), block && strings.HasPrefix(l, "#    #send"),
				block && strings.HasPrefix(l, "#    #receive"):
				l = "    " + strings.TrimPrefix(l, "#    #")
			case block:
				l = l[1:]
			}
			l = strings.ReplaceAll(l, "/usr/local/etc/ssl/acme/DOMAIN/fullchain.pem", cert)
			l = strings.ReplaceAll(l, "/usr/local/etc/ssl/acme/private/DOMAIN/key.pem", key)
			out = append(out, l)
		}
		if err := os.WriteFile(dir+"/"+name, []byte(strings.Join(out, "\n")), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir+"/"+name, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatalf("uncommented example does not load: %v", err)
	}
	b := cfg.Band
	if len(b.Listen) != 2 || !b.Listen[1].TLS || len(b.Listen[1].Allow) != 1 {
		t.Errorf("listen: %+v", b.Listen)
	}
	pub := b.Listen[1]
	if !pub.Allowed("198.51.100.7") || !pub.Allowed("192.0.2.10") || !pub.Allowed("2001:db8::10") || pub.Allowed("203.0.113.9") {
		t.Error("the public listener admits the admin network and the peer only")
	}
	p, ok := b.Peer("mx2")
	if !ok || p.Manual == nil || p.Manual.Action != "block-all" || !p.Send || !p.Receive || len(p.Addresses) != 2 ||
		p.Secret != b.PeerSecret || p.Secret == "" {
		t.Errorf("peer mx2: %+v", p)
	}
	if b.Bans.Ignored("192.0.2.10") {
		t.Error("the peer's address is not ignored: peers can be banned")
	}
}

// smtp-sasl-failure captures the login tried, when Postfix logs one, and the
// address whether or not it does.
func TestSmtpSaslFailureUsername(t *testing.T) {
	cfg := loadSample(t)
	e := cfg.Filters.Filters["smtp-sasl-failure"]
	f := matcher.Filter{Name: "smtp-sasl-failure", Pattern: regexp.MustCompile(e.Pattern), Capture: e.CompiledCapture}
	for line, want := range map[string][2]string{
		"Dec  1 09:39:02 mail postfix/smtpd[20188]: warning: unknown[203.0.113.183]: SASL LOGIN authentication failed: (reason unavailable), sasl_username=test002":    {"203.0.113.183", "test002"},
		"Nov  3 08:15:01 mail postfix/smtpd[4242]: warning: mx.example.net[2001:db8::3]: SASL PLAIN authentication failed: , sasl_username=david@example.org":          {"2001:db8::3", "david@example.org"},
		"Nov  3 08:15:01 mail postfix/smtpd[4242]: warning: unknown[192.0.2.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6":                                        {"192.0.2.9", ""},
		"Nov  3 08:15:01 mail postfix/submission/smtpd[4242]: warning: unknown[192.0.2.8]: SASL LOGIN authentication failed: Connection lost to authentication server": {"192.0.2.8", ""},
	} {
		caps, ok := matcher.Test(f, line)
		if !ok || caps["ip"] != want[0] || caps["username"] != want[1] {
			t.Errorf("%s\n  got ip %q username %q, want %q %q", line, caps["ip"], caps["username"], want[0], want[1])
		}
	}
}
