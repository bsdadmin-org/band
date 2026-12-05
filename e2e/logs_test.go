//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const ngxBinary = `%s - - [03/Nov/2026:08:15:01 +0000] "\x16\x03\x01\x02\x00\x01\x00\x01\xFC\x03\x03" 400 150 "-" "-"` + "\n"

// 15. A log with several paths: one rule reads the files of every path
// with one rate count, and a file two paths match is read once.
func TestLogWithSeveralPaths(t *testing.T) {
	// web-binary-requests needs two lines here, to show the count is shared.
	e := setup(t, "enable web-binary-requests;\noverride web-binary-requests {\n    rate 2 in 10m;\n}\n", "", "", "")
	nginx := filepath.Join(e.logs, "nginx")
	isp := filepath.Join(e.logs, "ispconfig", "httpd")
	for _, d := range []string{nginx, filepath.Join(isp, "site1")} {
		must(t, os.MkdirAll(d, 0755))
	}
	a, b := filepath.Join(nginx, "access.log"), filepath.Join(isp, "site1", "access.log")
	write(t, a, "")
	write(t, b, "")
	logs, _ := os.ReadFile(filepath.Join(e.etc, "logs.conf"))
	text := strings.Replace(string(logs), fmt.Sprintf("log nginx-access %s/*access.log;", e.logs),
		fmt.Sprintf("log nginx-access %s/*access.log\n                 %s/*/*access.log\n                 %s;", nginx, isp, a), 1)
	write(t, filepath.Join(e.etc, "logs.conf"), text)
	if out, code := e.client("-t"); code != 0 {
		t.Fatalf("band -t: %s", out)
	}
	e.start()
	defer e.stop(false)

	// One line in each directory reaches the rate of 2.
	appendTo(t, a, fmt.Sprintf(ngxBinary, "198.51.100.30"))
	appendTo(t, b, fmt.Sprintf(ngxBinary, "198.51.100.30"))
	if !waitFor(func() bool { return slices.Contains(e.table("block-web"), "198.51.100.30") }, 10*time.Second) {
		t.Errorf("lines from both paths count together:\n%s", e.log())
	}

	// access.log is matched by two paths, but one line is one match.
	appendTo(t, a, fmt.Sprintf(ngxBinary, "198.51.100.31"))
	waitFor(func() bool { return e.seen("198.51.100.31") }, 10*time.Second)
	time.Sleep(time.Second)
	n := 0
	for _, v := range e.violations() {
		if v["ip"] == "198.51.100.31" {
			n++
		}
	}
	if n != 1 || slices.Contains(e.table("block-web"), "198.51.100.31") {
		t.Errorf("a file two paths match is read once: %d violation(s)", n)
	}
	if strings.Count(e.log(), "logwatcher: watching "+a) != 1 {
		t.Errorf("access.log is watched once:\n%s", e.log())
	}

	_, body := e.api("GET", "/status/logs", "")
	for _, f := range []string{a, b} {
		if !strings.Contains(body, `"name":"nginx-access:`+f+`"`) {
			t.Errorf("GET /status/logs lists %s on its own: %s", f, body)
		}
	}
}

// 16. MySQL: failed logins from an address are banned on port 3306;
// local and host-name lines are passed over without a word.
func TestMySQLAuthFailures(t *testing.T) {
	e := setup(t, "enable mysql-auth-failures;\n", "", "", "")
	must(t, os.MkdirAll(filepath.Join(e.logs, "mysql"), 0755))
	errlog := filepath.Join(e.logs, "mysql", "isp.example.com.err")
	write(t, errlog, "")
	e.start()
	defer e.stop(false)

	const denied = "2026-12-01T09:39:02.123456Z 12 [Note] [MY-010926] [Server] Access denied for user '%s'@'%s' (using password: YES)\n"
	appendTo(t, errlog, fmt.Sprintf(denied, "root", "localhost")+fmt.Sprintf(denied, "root", "scanner.example.net"))
	for i := 0; i < 5; i++ {
		appendTo(t, errlog, fmt.Sprintf(denied, "user"+fmt.Sprint(i), "2001:db8::66"))
	}
	if !waitFor(func() bool { return slices.Contains(e.table("block-mysql"), "2001:db8::66") }, 10*time.Second) {
		t.Fatalf("5 failures ban the address in band/block-mysql:\n%s", e.log())
	}
	if !strings.Contains(e.log(), "pf anchor band/block-mysql: 2 rule(s): block drop in quick proto tcp from <banned> to any port = 3306; "+
		"block drop out quick proto tcp from any port = 3306 to <banned>") {
		t.Error("block-mysql blocks port 3306")
	}
	if strings.Contains(e.log(), "no valid IP captured") {
		t.Errorf("localhost and host-name lines are passed over quietly:\n%s", e.log())
	}
	found := false
	for _, v := range e.violations() {
		if v["ip"] == "2001:db8::66" && v["username"] == "user0" {
			found = true
		}
	}
	if !found {
		t.Error("the user name tried is recorded")
	}
}
