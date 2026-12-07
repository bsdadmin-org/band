//go:build e2e

// Package e2e runs the end-to-end checks of the specification against the
// built band executable, with stand-ins for pfctl, the MTA and an exec
// command (e2e/fakes). Run with: make e2e (about three minutes, most of it
// waiting for the once-a-minute wildcard rescan).
//
// BAND_BIN names the executable to test; the default is ../band.
package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bsdadmin-org/band/database"
)

var (
	bandBin  string
	fakes    string
	nextPort = 18300 + os.Getpid()%500*10
)

func TestMain(m *testing.M) {
	bandBin = os.Getenv("BAND_BIN")
	if bandBin == "" {
		bandBin = "../band"
	}
	bandBin, _ = filepath.Abs(bandBin)
	fakes, _ = filepath.Abs("fakes")
	if _, err := os.Stat(bandBin); err != nil {
		fmt.Fprintln(os.Stderr, "build band first (make): ", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

type env struct {
	t                            *testing.T
	dir, etc, logs, fake, dbPath string
	out                          string
	port                         int
	cmd                          *exec.Cmd
}

// setup writes a configuration from the shipped conf/ with its own
// band.conf, logs.conf and rules.local, and extra actions and rules.
func setup(t *testing.T, rulesLocal, bandExtra, actionsExtra, rulesExtra string) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), port: nextPort}
	nextPort++
	e.etc = filepath.Join(e.dir, "etc")
	e.logs = filepath.Join(e.dir, "log")
	e.fake = filepath.Join(e.dir, "fake")
	e.dbPath = filepath.Join(e.dir, "db", "band.db")
	e.out = filepath.Join(e.dir, "band.log")
	must(t, os.CopyFS(e.etc, os.DirFS("../conf")))
	must(t, os.MkdirAll(e.logs, 0755))
	must(t, os.MkdirAll(e.fake, 0755))
	// peer_secret and peer blocks in bandExtra go to peers.conf.
	peers := strings.Join(peerLines.FindAllString(bandExtra, -1), "")
	bandExtra = peerLines.ReplaceAllString(bandExtra, "")
	write(t, filepath.Join(e.etc, "band.conf"), fmt.Sprintf(
		"listen 127.0.0.1 %d;\ndatabase %s;\nmta %s;\nemail { to admin@example.com; from band@example.com; }\n"+
			"pf { pfctl %s; }\nignore 203.0.113.200;\nuser admin secret s3cret;\n%s",
		e.port, e.dbPath, filepath.Join(fakes, "sendmail"), filepath.Join(fakes, "pfctl"), bandExtra))
	write(t, filepath.Join(e.etc, "peers.conf"), peers)
	L := e.logs
	write(t, filepath.Join(e.etc, "logs.conf"), fmt.Sprintf("log authlog %s/auth.log;\nlog maillog %s/maillog;\n"+
		"log nginx-access %s/*access.log;\nlog nginx-error %s/error.log;\nlog roundcube %s/rc.log;\n"+
		"log ispconfig %s/isp.log;\nlog freeswitch %s/fs.log;\nlog mysql %s/mysql/*.err;\n", L, L, L, L, L, L, L, L))
	if actionsExtra != "" {
		a, _ := os.ReadFile(filepath.Join(e.etc, "actions.conf"))
		write(t, filepath.Join(e.etc, "actions.conf"), string(a)+actionsExtra)
	}
	if rulesExtra != "" {
		write(t, filepath.Join(e.etc, "rules.d", "local.conf"), rulesExtra)
	}
	write(t, filepath.Join(e.etc, "rules.local"), rulesLocal)
	write(t, filepath.Join(L, "auth.log"), "")
	write(t, filepath.Join(L, "maillog"), "")
	return e
}

// peerLines matches the peer_secret lines and peer blocks of a band.conf
// text (peer blocks hold no nested braces).
var peerLines = regexp.MustCompile(`(?m)^peer_secret [^\n]*\n|^peer \S+ \{[^}]*\}\n?`)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	mode := os.FileMode(0644)
	if base := filepath.Base(path); base == "band.conf" || base == "peers.conf" {
		mode = 0600 // as installed: they hold secrets, and band warns or refuses otherwise
	}
	must(t, os.WriteFile(path, []byte(body), mode))
	must(t, os.Chmod(path, mode))
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	must(t, err)
	_, err = f.WriteString(text)
	must(t, err)
	must(t, f.Close())
}

func (e *env) log() string {
	b, _ := os.ReadFile(e.out)
	return string(b)
}

func waitFor(cond func() bool, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

func (e *env) start() {
	e.t.Helper()
	before := len(e.log())
	f, err := os.OpenFile(e.out, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	must(e.t, err)
	e.cmd = exec.Command(bandBin, "-c", e.etc)
	e.cmd.Stdout, e.cmd.Stderr = f, f
	e.cmd.Env = append(os.Environ(), "BAND_FAKE="+e.fake)
	must(e.t, e.cmd.Start())
	f.Close()
	waitFor(func() bool {
		fresh := e.log()[before:]
		return strings.Contains(fresh, " ready: following ") || strings.Contains(fresh, "band stopped")
	}, 15*time.Second)
	// the listener is up once it accepts a connection
	waitFor(func() bool {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", e.port))
		if err == nil {
			c.Close()
		}
		return err == nil
	}, 5*time.Second)
}

func (e *env) stop(twice bool) int {
	e.cmd.Process.Signal(syscall.SIGTERM)
	if twice {
		time.Sleep(5 * time.Millisecond)
		e.cmd.Process.Signal(syscall.SIGTERM)
	}
	err := e.cmd.Wait()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return 0
}

func (e *env) http(method, path, body, auth string) (int, http.Header, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", e.port, path), strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, strings.TrimSpace(string(b))
}

func (e *env) api(method, path, body string) (int, string) {
	st, _, b := e.http(method, path, body, "admin:s3cret")
	return st, b
}

type ban struct {
	IP, Action, Rule    string
	BannedAt, ExpiresAt time.Time
}

func (e *env) bans() []ban {
	_, b := e.api("GET", "/bans", "")
	var raw []struct {
		IP        string `json:"ip"`
		Action    string `json:"action"`
		Rule      string `json:"rule"`
		BannedAt  string `json:"banned_at"`
		ExpiresAt string `json:"expires_at"`
	}
	json.Unmarshal([]byte(b), &raw)
	var out []ban
	for _, r := range raw {
		a, _ := time.Parse(time.RFC3339, r.BannedAt)
		z, _ := time.Parse(time.RFC3339, r.ExpiresAt)
		out = append(out, ban{r.IP, r.Action, r.Rule, a, z})
	}
	return out
}

func (e *env) banOf(ip, action string) *ban {
	for _, b := range e.bans() {
		if b.IP == ip && b.Action == action {
			return &b
		}
	}
	return nil
}

func (e *env) violations() []map[string]any {
	_, b := e.api("GET", "/status/violations?limit=1000", "")
	var v []map[string]any
	json.Unmarshal([]byte(b), &v)
	return v
}

func (e *env) seen(ip string) bool {
	for _, v := range e.violations() {
		if v["ip"] == ip {
			return true
		}
	}
	return false
}

// table returns the addresses in a pf action's table (the stand-in's files).
func (e *env) table(action string) []string {
	b, _ := os.ReadFile(filepath.Join(e.fake, "pf", "band_"+action+".banned"))
	var ips []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" {
			ips = append(ips, l)
		}
	}
	sort.Strings(ips)
	return ips
}

func (e *env) anchorLoaded(action string) bool {
	_, err := os.Stat(filepath.Join(e.fake, "pf", "band_"+action+".rules"))
	return err == nil
}

func (e *env) client(args ...string) (string, int) {
	cmd := exec.Command(bandBin, append([]string{"-c", e.etc}, args...)...)
	cmd.Env = append(os.Environ(), "BAND_FAKE="+e.fake)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	}
	return strings.TrimSpace(string(out)), code
}

func (e *env) seed(f func(db *database.DB)) {
	e.t.Helper()
	must(e.t, os.MkdirAll(filepath.Dir(e.dbPath), 0750))
	db, err := database.Open(e.dbPath)
	must(e.t, err)
	f(db)
	db.Close()
}

const (
	sshBad  = "Nov  3 08:15:01 host sshd-session[812]: Invalid user honeypot-user from %s port 50000\n"
	sshFail = "Nov  3 08:15:01 host sshd-session[812]: Failed password for root from %s port 50001 ssh2\n"
	pfxBad  = "Nov  3 08:15:01 mail postfix/smtpd[4242]: warning: unknown[%s]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=honeypot-user\n"
)

// 1. Startup restores the stored bans before reading any log.
func TestRestoreAtStartup(t *testing.T) {
	e := setup(t, "enable ssh-bad-users;\n", "", "", "")
	e.seed(func(db *database.DB) {
		must(t, db.RecordBan("ssh-bad-users", "203.0.113.9", "block-ssh", "", time.Hour))
		must(t, db.RecordBan("ssh-bad-users", "203.0.113.8", "block-ssh", "", -time.Hour))
		must(t, db.RecordBan("no-such-rule", "203.0.113.7", "block-ssh", "", time.Hour))
	})
	e.start()
	l := e.log()
	if got := e.table("block-ssh"); !slices.Equal(got, []string{"203.0.113.9"}) {
		t.Errorf("only the active ban is in its pf table: %v", got)
	}
	if !strings.Contains(l, `dropping ban of 203.0.113.7 via block-ssh (rule "no-such-rule"): rule no longer configured`) {
		t.Error("a ban whose rule is gone is dropped, with the reason")
	}
	if !strings.Contains(l, "pf anchor band/block-ssh: 2 rule(s): block drop in quick proto tcp from <banned> to any port = 22; "+
		"block drop out quick proto tcp from any port = 22 to <banned>") ||
		!strings.Contains(l, "pf anchor band/block-mail: 16 rule(s)") {
		t.Error("the startup log shows every anchor's rules as pf expanded them")
	}
	if !strings.Contains(l, "restored bans from the database: 1 block(s) applied, 0 failed, 1 dropped") {
		t.Errorf("the restore summary:\n%s", l)
	}
	if strings.Index(l, "restored bans") > strings.Index(l, "logwatcher: watching") {
		t.Error("bans are restored before any log is read")
	}
	listening := strings.Index(l, fmt.Sprintf("server: listening on http://127.0.0.1:%d for loopback", e.port))
	if listening < 0 || listening < strings.Index(l, "pf anchor band/block-web:") ||
		listening < strings.Index(l, "restored bans") || listening > strings.Index(l, `log "authlog"`) {
		t.Errorf("the listeners are logged after the pf rules and the restore, before the logs:\n%s", l)
	}
	if b := e.banOf("203.0.113.8", "block-ssh"); b != nil {
		t.Error("the expired ban is gone")
	}
	if code := e.stop(false); code != 0 {
		t.Errorf("exit status %d", code)
	}
}

// 2. Matching lines: bans, email, a line written in two parts.
func TestMatchingLines(t *testing.T) {
	// mail-bad-users only bans; the override adds an email.
	e := setup(t, "enable ssh-bad-users;\nenable mail-bad-users;\n"+
		"override mail-bad-users { action block-mail bantime 1h; action email-alert; }\n", "", "", "")
	e.start()
	defer e.stop(false)
	auth, mail := filepath.Join(e.logs, "auth.log"), filepath.Join(e.logs, "maillog")

	appendTo(t, auth, fmt.Sprintf(sshBad, "192.0.2.1")+fmt.Sprintf(sshBad, "192.0.2.1"))
	if !waitFor(func() bool { return slices.Contains(e.table("block-ssh"), "192.0.2.1") }, 10*time.Second) {
		t.Fatal("ssh-bad-users bans 192.0.2.1 in band/block-ssh")
	}
	if b := e.banOf("192.0.2.1", "block-ssh"); b == nil || b.ExpiresAt.Sub(b.BannedAt) != time.Hour {
		t.Errorf("the ban lasts 1h: %+v", b)
	}

	appendTo(t, mail, fmt.Sprintf(pfxBad, "192.0.2.2"))
	if !waitFor(func() bool { return slices.Contains(e.table("block-mail"), "192.0.2.2") }, 10*time.Second) {
		t.Error("mail-bad-users bans 192.0.2.2 in band/block-mail")
	}
	msgFile := filepath.Join(e.fake, "mail", "msg0.eml")
	if waitFor(func() bool { _, err := os.Stat(msgFile); return err == nil }, 10*time.Second) {
		b, _ := os.ReadFile(msgFile)
		m := string(b)
		for _, want := range []string{
			"ARGS: -t -i\n", "To: admin@example.com", "From: band@example.com",
			": mail-bad-users triggered by 192.0.2.2", "Content-Type: text/plain; charset=UTF-8",
			"Auto-Submitted: auto-generated", "Source IP: 192.0.2.2", "Username : honeypot-user",
			"sasl_username=honeypot-user",
		} {
			if !strings.Contains(m, want) {
				t.Errorf("the email has %q:\n%s", want, m)
			}
		}
	} else {
		t.Error("an email is sent")
	}

	// a line in two parts counts once
	line := fmt.Sprintf(sshBad, "192.0.2.3")
	appendTo(t, auth, line[:30])
	time.Sleep(700 * time.Millisecond)
	appendTo(t, auth, line[30:])
	time.Sleep(700 * time.Millisecond)
	n := 0
	for _, v := range e.violations() {
		if v["ip"] == "192.0.2.3" {
			n++
			if v["line"] != strings.TrimSuffix(line, "\n") {
				t.Errorf("the two parts are processed as one line: %q", v["line"])
			}
		}
	}
	if n != 1 {
		t.Errorf("a line written in two parts counts once, got %d", n)
	}

	// ?ip= keeps the violations of matching addresses only
	var byIP []map[string]any
	if st, b := e.api("GET", "/status/violations?ip=192.0.2.3", ""); st != 200 || json.Unmarshal([]byte(b), &byIP) != nil {
		t.Fatalf("GET /status/violations?ip=192.0.2.3: %d %s", st, b)
	}
	if len(byIP) != 1 || byIP[0]["ip"] != "192.0.2.3" {
		t.Errorf("GET /status/violations?ip=192.0.2.3: %v", byIP)
	}
	if st, b := e.api("GET", "/status/violations?ip=203.0.113.&limit=5", ""); st != 200 || b != "[]" {
		t.Errorf("GET /status/violations for addresses with none: %d %s", st, b)
	}
}

// 3 and 4. Bans by hand, refusals, repeat offenders.
func TestBansByHand(t *testing.T) {
	e := setup(t, "enable ssh-bad-users;\nenable ssh-auth-failures;\n", "repeat factor 2 lookback 30d max 30d;\n", "", "")
	e.start()
	defer e.stop(false)

	out, code := e.client("ban", "192.0.2.40", "block-ssh", "2h")
	if code != 0 || !strings.HasPrefix(out, "banned 192.0.2.40 via block-ssh until ") {
		t.Errorf("band ban IPv4: %d %s", code, out)
	}
	out, code = e.client("ban", "2001:DB8::0:40", "block-all", "30m")
	if code != 0 || !strings.HasPrefix(out, "banned 2001:db8::40 via block-all until ") {
		t.Errorf("band ban IPv6, shown canonical: %d %s", code, out)
	}
	if !slices.Contains(e.table("block-ssh"), "192.0.2.40") || !slices.Contains(e.table("block-all"), "2001:db8::40") {
		t.Error("both bans are in their tables")
	}
	out, _ = e.client("bans")
	rows := strings.Split(out, "\n")
	if len(rows) != 3 || strings.Join(strings.Fields(rows[0]), " ") != "IP ACTION RULE EXPIRES REMAINING" ||
		strings.Fields(rows[1])[0] != "2001:db8::40" || strings.Fields(rows[2])[0] != "192.0.2.40" ||
		!strings.HasSuffix(rows[1], "30m") || !strings.HasSuffix(rows[2], "2h") {
		t.Errorf("band bans: soonest expiry first, remaining rounded to the minute:\n%s", out)
	}
	if out, _ = e.client("bans", "2001:DB8:"); !strings.Contains(out, "2001:db8::40") || strings.Contains(out, "192.0.2.40") {
		t.Errorf("band bans PATTERN ignores case:\n%s", out)
	}
	if out, _ = e.client("bans", "10.9."); out != `no active bans matching "10.9."` {
		t.Errorf("no match: %s", out)
	}
	if out, code = e.client("unban", "192.0.2.40"); code != 0 || out != "unbanned 192.0.2.40: removed block-ssh ban (rule manual)" {
		t.Errorf("band unban: %d %s", code, out)
	}
	if slices.Contains(e.table("block-ssh"), "192.0.2.40") {
		t.Error("unban lifts the block")
	}
	if out, code = e.client("unban", "2001:db8::40"); code != 0 || out != "unbanned 2001:db8::40: removed block-all ban (rule manual)" {
		t.Errorf("band unban IPv6: %d %s", code, out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"unban", "192.0.2.40"}, "band unban: address is not banned"},
		{[]string{"ban", "203.0.113.200", "block-all", "1h"}, "band ban: address is on the ignore list (ignore in band.conf)"},
		{[]string{"ban", "192.0.2.300", "block-all", "1h"}, "band ban: not a valid IP address"},
		{[]string{"ban", "192.0.2.41", "no-such-action", "1h"}, "band ban: no pf or exec action with that name in actions.conf"},
		{[]string{"ban", "192.0.2.41", "block-all", "1.5h"}, `band ban: bantime: invalid duration "1.5h"`},
		{[]string{"ban", "192.0.2.41", "block-all"}, "band ban: no bantime given and pf { bantime } is not set in band.conf"},
	} {
		if out, code := e.client(c.args...); code != 1 || !strings.HasPrefix(out, c.want) {
			t.Errorf("%v: exit %d, %q; want %q", c.args, code, out, c.want)
		}
	}

	// repeat offenders
	e.client("ban", "192.0.2.50", "block-all", "1m")
	appendTo(t, filepath.Join(e.logs, "auth.log"), fmt.Sprintf(sshBad, "192.0.2.50")+fmt.Sprintf(sshBad, "192.0.2.50"))
	waitFor(func() bool { return e.banOf("192.0.2.50", "block-ssh") != nil }, 10*time.Second)
	if b := e.banOf("192.0.2.50", "block-ssh"); b == nil || b.ExpiresAt.Sub(b.BannedAt) != 2*time.Hour {
		t.Errorf("an address banned by hand earlier gets twice the rule's 1h: %+v", b)
	}
	if !strings.Contains(e.log(), "banned 192.0.2.50 for 2h via block-ssh") {
		t.Errorf("the log gives the longer bantime:\n%s", e.log())
	}
	e.client("ban", "192.0.2.51", "block-all", "1m")
	appendTo(t, filepath.Join(e.logs, "auth.log"), strings.Repeat(fmt.Sprintf(sshFail, "192.0.2.51"), 3))
	waitFor(func() bool { return e.banOf("192.0.2.51", "block-ssh") != nil }, 10*time.Second)
	if b := e.banOf("192.0.2.51", "block-ssh"); b == nil || b.ExpiresAt.Sub(b.BannedAt) != 15*time.Minute {
		t.Errorf("a rule with factor 1 keeps its 15m: %+v", b)
	}
}

// 6. exec actions: one argument per value, flush at start and stop, unban.
func TestExecAction(t *testing.T) {
	rec := filepath.Join(fakes, "recorder")
	e := setup(t, "enable x-exec;\n", "",
		fmt.Sprintf("exec rec cmd \"%s ban {ip} {username}\" unban \"%s unban {ip} {bantime}\" flush \"%s flush\";\n", rec, rec, rec),
		"rule x-exec {\n  log authlog;\n  filter ssh-bad-user bad-users='x;rm -rf /|other';\n  rate 1 in 1m;\n  action rec bantime 1h;\n}\n")
	e.start()
	call := func(n int) string {
		b, _ := os.ReadFile(filepath.Join(e.fake, "exec", fmt.Sprintf("call%d", n)))
		return string(b)
	}
	if !waitFor(func() bool { return call(0) == "flush\n" }, 5*time.Second) {
		t.Errorf("flush runs at start: %q", call(0))
	}
	appendTo(t, filepath.Join(e.logs, "auth.log"),
		"Nov  3 08:15:01 host sshd-session[812]: Invalid user x;rm -rf / from 192.0.2.60 port 50000\n")
	if !waitFor(func() bool { return call(1) != "" }, 10*time.Second) || call(1) != "ban\n192.0.2.60\nx;rm -rf /\n" {
		t.Errorf("the username is one argument: %q", call(1))
	}
	if out, code := e.client("unban", "192.0.2.60"); code != 0 {
		t.Errorf("unban: %s", out)
	}
	if !waitFor(func() bool { return call(2) != "" }, 5*time.Second) || call(2) != "unban\n192.0.2.60\n1h\n" {
		t.Errorf("unban runs when the ban is lifted: %q", call(2))
	}
	e.stop(false)
	if call(3) != "flush\n" {
		t.Errorf("flush runs at stop: %q", call(3))
	}
}

// 7. Every API endpoint's statuses and bodies.
func TestAPI(t *testing.T) {
	e := setup(t, "enable ssh-bad-users;\n", "", "", "")
	e.start()
	defer e.stop(false)

	if st, _, b := e.http("GET", "/health", "", ""); st != 200 || b != `{"status":"ok"}` {
		t.Errorf("GET /health without auth: %d %s", st, b)
	}
	if st, h, b := e.http("GET", "/version", "", ""); st != 401 || h.Get("WWW-Authenticate") != `Basic realm="band"` || b != `{"error":"unauthorized"}` {
		t.Errorf("no auth: %d %v %s", st, h, b)
	}
	if st, _, _ := e.http("GET", "/version", "", "admin:wrong"); st != 401 {
		t.Errorf("wrong secret: %d", st)
	}
	if !waitFor(func() bool { return strings.Contains(e.log(), `failed login for user "admin" from 127.0.0.1`) }, 2*time.Second) {
		t.Error("a failed attempt is logged with user and client")
	}
	if st, b := e.api("GET", "/version", ""); st != 200 || !strings.Contains(b, `"version"`) {
		t.Errorf("GET /version: %d %s", st, b)
	}
	if st, b := e.api("GET", "/status/logs", ""); st != 200 || !strings.Contains(b, `"status":"active"`) {
		t.Errorf("GET /status/logs: %d %s", st, b)
	}
	for _, q := range []string{"0", "1001", "x"} {
		for _, p := range []string{"/status/violations", "/bans", "/status/bans"} {
			if st, b := e.api("GET", p+"?limit="+q, ""); st != 400 || b != `{"error":"limit must be 1-1000"}` {
				t.Errorf("%s?limit=%s: %d %s", p, q, st, b)
			}
		}
	}
	for _, p := range []string{"/bans", "/status/bans"} {
		if st, b := e.api("GET", p, ""); st != 200 || b != "[]" {
			t.Errorf("GET %s with no bans: %d %s", p, st, b)
		}
	}
	for body, want := range map[string]int{
		`{not json`: 400,
		`{"ip":"192.0.2.9","action":"block-all","bantime":"1h","x":1}`:                          400,
		`{"ip":"192.0.2.9","action":"block-all","bantime":"` + strings.Repeat("x", 5000) + `"}`: 400,
		`{"ip":"192.0.2.9","action":"block-all","bantime":"soon"}`:                              400,
		`{"ip":"nope","action":"block-all","bantime":"1h"}`:                                     400,
		`{"ip":"192.0.2.9","action":"email-alert","bantime":"1h"}`:                              400,
		`{"ip":"192.0.2.9","action":"nosuch","bantime":"1h"}`:                                   400,
		`{"ip":"192.0.2.9","action":"block-all"}`:                                               400,
		`{"ip":"203.0.113.200","action":"block-all","bantime":"1h"}`:                            409,
	} {
		if st, b := e.api("POST", "/bans", body); st != want {
			t.Errorf("POST %.60s: %d %s, want %d", body, st, b, want)
		}
	}
	write(t, filepath.Join(e.fake, "fail"), "-T add")
	if st, _ := e.api("POST", "/bans", `{"ip":"192.0.2.10","action":"block-all","bantime":"1h"}`); st != 500 {
		t.Errorf("a failed block: %d", st)
	}
	if e.banOf("192.0.2.10", "block-all") != nil {
		t.Error("a failed block stores no ban")
	}
	os.Remove(filepath.Join(e.fake, "fail"))
	if st, b := e.api("POST", "/bans", `{"ip":"2001:db8::9","action":"block-all","bantime":"1h"}`); st != 201 ||
		!strings.Contains(b, `"ip":"2001:db8::9"`) || !strings.Contains(b, `"rule":"manual"`) {
		t.Errorf("POST /bans: %d %s", st, b)
	}
	for path, want := range map[string]bool{
		"/bans?ip=2001:DB8:":        true, // case ignored
		"/bans?ip=2001%3Adb8%3A%3A": true,
		"/status/bans?ip=db8::9":    true,
		"/bans?ip=":                 true, // empty: every ban
		"/bans?ip=192.0.2.":         false,
		"/status/bans?ip=::10":      false,
	} {
		st, b := e.api("GET", path, "")
		if got := strings.Contains(b, `"ip":"2001:db8::9"`); st != 200 || got != want {
			t.Errorf("GET %s: %d %s, want the ban listed: %v", path, st, b, want)
		}
		if !want && b != "[]" {
			t.Errorf("GET %s: %s, want []", path, b)
		}
	}
	// limit keeps the bans that expire soonest, after the ip filter
	if st, b := e.api("POST", "/bans", `{"ip":"2001:db8::8","action":"block-all","bantime":"2h"}`); st != 201 {
		t.Fatalf("POST /bans: %d %s", st, b)
	}
	for path, want := range map[string][]string{
		"/status/bans?limit=1":           {"2001:db8::9"},
		"/bans?limit=2":                  {"2001:db8::9", "2001:db8::8"},
		"/bans?limit=1000":               {"2001:db8::9", "2001:db8::8"},
		"/status/bans?ip=db8::8&limit=1": {"2001:db8::8"},
	} {
		var got []struct{ IP string }
		st, b := e.api("GET", path, "")
		json.Unmarshal([]byte(b), &got)
		var ips []string
		for _, g := range got {
			ips = append(ips, g.IP)
		}
		if st != 200 || !slices.Equal(ips, want) {
			t.Errorf("GET %s: %d %v, want %v", path, st, ips, want)
		}
	}
	if st, _ := e.api("DELETE", "/bans/2001:db8::8", ""); st != 200 {
		t.Errorf("DELETE /bans/2001:db8::8: %d", st)
	}
	if st, _ := e.api("DELETE", "/bans/not-an-ip", ""); st != 400 {
		t.Errorf("DELETE of an invalid address: %d", st)
	}
	if st, b := e.api("DELETE", "/bans/192.0.2.77", ""); st != 404 || b != `{"error":"address is not banned"}` {
		t.Errorf("DELETE of an address not banned: %d %s", st, b)
	}
	if st, b := e.api("DELETE", "/bans/2001%3Adb8%3A%3A9", ""); st != 200 || !strings.Contains(b, `"removed":[{`) {
		t.Errorf("DELETE with a percent-encoded IPv6 address: %d %s", st, b)
	}
	if !strings.Contains(e.log(), `"GET http://127.0.0.1:`) || !strings.Contains(e.log(), "/bans HTTP/1.1\" from 127.0.0.1") {
		t.Error("requests are logged with method, URL, client and status")
	}
}

// 8. Two SIGTERMs in a row; the next start restores the bans.
func TestTwoSIGTERMs(t *testing.T) {
	e := setup(t, "enable ssh-bad-users;\n", "", "", "")
	e.start()
	e.client("ban", "192.0.2.80", "block-ssh", "1h")
	if !slices.Contains(e.table("block-ssh"), "192.0.2.80") {
		t.Fatal("banned before shutdown")
	}
	if code := e.stop(true); code != 0 {
		t.Errorf("exit status %d after two SIGTERMs", code)
	}
	if !strings.Contains(e.log(), "band stopped") {
		t.Error("band stopped is logged")
	}
	if len(e.table("block-ssh")) != 0 || e.anchorLoaded("block-ssh") {
		t.Error("every block is removed")
	}
	e.start()
	defer e.stop(false)
	if !slices.Contains(e.table("block-ssh"), "192.0.2.80") {
		t.Error("the next start restores the ban")
	}
}

// 9. The API port already in use.
func TestPortInUse(t *testing.T) {
	e := setup(t, "enable ssh-bad-users;\n", "", "", "")
	e.seed(func(db *database.DB) {
		must(t, db.RecordBan("ssh-bad-users", "203.0.113.9", "block-ssh", "", time.Hour))
	})
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", e.port))
	must(t, err)
	defer ln.Close()
	e.start()
	code := e.stop(false)
	if code != 1 {
		t.Errorf("exit status %d, want 1", code)
	}
	if !strings.Contains(e.log(), "address already in use") {
		t.Errorf("the bind error is logged:\n%s", e.log())
	}
	if len(e.table("block-ssh")) != 0 || !strings.Contains(e.log(), "band stopped") {
		t.Error("blocks are removed as on shutdown")
	}
	if strings.Contains(e.log(), "logwatcher: watching") {
		t.Errorf("band stops before it reads any log:\n%s", e.log())
	}
}

// 10. Lines, API bans, expiry and shutdown at the same time leave pf and the
// database in agreement.
func TestConcurrentOperation(t *testing.T) {
	e := setup(t, "enable ssh-bad-users;\nenable ssh-auth-failures;\n", "", "", "")
	e.start()
	var text strings.Builder
	for i := 0; i < 600; i++ {
		f := sshBad
		if i%2 == 1 {
			f = sshFail
		}
		fmt.Fprintf(&text, f, fmt.Sprintf("198.51.100.%d", i%150))
	}
	appendTo(t, filepath.Join(e.logs, "auth.log"), text.String())
	codes := map[int]int{}
	for i := 0; i < 40; i++ {
		st, _ := e.api("POST", "/bans", fmt.Sprintf(`{"ip":"192.0.2.%d","action":"block-all","bantime":"1h"}`, 100+i))
		codes[st]++
		if i%3 == 0 {
			st, _ := e.api("DELETE", fmt.Sprintf("/bans/192.0.2.%d", 100+i), "")
			codes[st]++
		}
	}
	if codes[201] != 40 || codes[200] != 14 {
		t.Errorf("every API ban and unban succeeded while lines were processed: %v", codes)
	}
	// Lines are still being handled for a while after the last API call,
	// and a block is added a moment before its ban is stored, so wait for
	// pf and the database to agree; they must, once band is idle.
	mismatch := ""
	if !waitFor(func() bool {
		want := map[string][]string{}
		for _, b := range e.bans() {
			want[b.Action] = append(want[b.Action], b.IP)
		}
		for action, ips := range want {
			sort.Strings(ips)
			ips = slices.Compact(ips)
			if got := e.table(action); !slices.Equal(got, ips) {
				mismatch = fmt.Sprintf("pf table %s: %d in pf, %d stored", action, len(got), len(ips))
				return false
			}
		}
		return len(want) > 0
	}, 60*time.Second) {
		t.Errorf("pf tables hold exactly the stored active bans once band is idle: %s", mismatch)
	}
	if code := e.stop(false); code != 0 {
		t.Errorf("clean exit under load: %d", code)
	}
}

// 5. Rotation, truncation, recreation and a new wildcard file (about a minute).
func TestFollowingLogs(t *testing.T) {
	e := setup(t, "enable ssh-bad-users;\nenable web-scanners;\noverride ssh-bad-users { rate 100 in 10m; }\noverride web-scanners { rate 100 in 10m; }\n", "", "", "")
	write(t, filepath.Join(e.logs, "a.access.log"), "")
	e.start()
	defer e.stop(false)
	auth := filepath.Join(e.logs, "auth.log")
	seen := func(ip string) bool { return waitFor(func() bool { return e.seen(ip) }, 10*time.Second) }

	appendTo(t, auth, fmt.Sprintf(sshBad, "192.0.2.201"))
	if !seen("192.0.2.201") {
		t.Error("a line before rotation")
	}
	must(t, os.Rename(auth, auth+".0"))
	appendTo(t, auth+".0", fmt.Sprintf(sshBad, "192.0.2.202"))
	time.Sleep(100 * time.Millisecond)
	write(t, auth, fmt.Sprintf(sshBad, "192.0.2.203"))
	if !seen("192.0.2.202") {
		t.Error("a line left in the renamed file is read")
	}
	if !seen("192.0.2.203") {
		t.Error("the recreated file is read from its beginning")
	}
	must(t, os.Truncate(auth, 0))
	time.Sleep(500 * time.Millisecond)
	appendTo(t, auth, fmt.Sprintf(sshBad, "192.0.2.204"))
	if !seen("192.0.2.204") {
		t.Error("after truncation the file is read again from the beginning")
	}
	must(t, os.Remove(auth))
	time.Sleep(300 * time.Millisecond)
	write(t, auth, fmt.Sprintf(sshBad, "192.0.2.205"))
	if !seen("192.0.2.205") {
		t.Error("a file deleted and recreated is followed")
	}
	start := time.Now()
	write(t, filepath.Join(e.logs, "b.access.log"),
		`192.0.2.206 - - [03/Nov/2026:08:15:01 +0000] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"`+"\n")
	if !waitFor(func() bool { return e.seen("192.0.2.206") }, 70*time.Second) {
		t.Error("a new wildcard file is found within a minute and read from its beginning")
	}
	t.Logf("found the new file after %s", time.Since(start).Round(time.Second))
}

// 17. A ban drops the address's connections in both directions, by state id,
// at the ban and when bans are restored at startup. A connection this host
// opened to the address (FreeSWITCH answering INVITEs it had received)
// would otherwise pass the address's packets as replies. band warns if
// pf.conf limits its anchor to incoming packets.
func TestBanDropsConnections(t *testing.T) {
	e := setup(t, "enable sip-scanners;\n", "", "", "")
	t.Setenv("FAKE_PFCTL_ANCHOR_DIR", "in on vtnet0 ")
	fs := filepath.Join(e.logs, "fs.log")
	write(t, fs, "")
	e.seed(func(db *database.DB) {
		must(t, db.RecordBan("sip-scanners", "203.0.113.9", "block-sip", "", time.Hour))
	})
	must(t, os.MkdirAll(filepath.Join(e.fake, "pf"), 0755))
	states := filepath.Join(e.fake, "pf", "states")
	write(t, states, `vtnet0 udp 203.0.113.5:5060 -> 192.0.2.60:65337       MULTIPLE:MULTIPLE
   age 00:10:02, expires in 00:02:00, 2101:2101 pkts, 851313:612000 bytes, rule 31
   id: 0000000000000001 creatorid: ec931450
   origif: vtnet0
vtnet0 udp 203.0.113.5:5060 <- 192.0.2.60:65337       MULTIPLE:MULTIPLE
   age 00:10:05, expires in 00:02:00, 3:3 pkts, 1200:1100 bytes, rule 12
   id: 0000000000000002 creatorid: ec931450
   origif: vtnet0
vtnet0 udp 203.0.113.5:5060 <- 192.0.2.61:5060       MULTIPLE:MULTIPLE
   age 00:10:05, expires in 00:02:00, 3:3 pkts, 1200:1100 bytes, rule 12
   id: 0000000000000003 creatorid: ec931450
   origif: vtnet0
vtnet0 udp 203.0.113.5:5080 -> 203.0.113.9:5060       MULTIPLE:MULTIPLE
   age 00:00:05, expires in 00:02:00, 3:3 pkts, 1200:1100 bytes, rule 31
   id: 0000000000000004 creatorid: ec931450
   origif: vtnet0
`)
	stateFile := func() string { b, _ := os.ReadFile(states); return string(b) }

	e.start()
	defer e.stop(false)
	l := e.log()
	if !strings.Contains(l, "block drop out quick proto udp from any port 5060:5061 to <banned>") {
		t.Errorf("band/block-sip blocks what this host sends banned addresses from its SIP ports:\n%s", l)
	}
	if !strings.Contains(l, "restored bans from the database: 1 block(s) applied, 0 failed, 0 dropped; 1 existing connection(s) dropped") ||
		strings.Contains(stateFile(), "203.0.113.9") {
		t.Errorf("restoring a ban drops the connection this host opened to the address:\n%s", l)
	}
	if !strings.Contains(l, `'anchor "band/*"' in pf.conf is limited to incoming packets`) {
		t.Errorf("band warns about an anchor line limited to incoming packets:\n%s", l)
	}

	appendTo(t, fs, "fb3a6b35-0000 2026-11-03 16:54:21.870655 100.00% [INFO] sofia.c:10472 "+
		"sofia/internal/22710@198.51.100.125:65337 receiving invite from 192.0.2.60:65337 version: 1.11.1 -release 64bit call-id: x\n")
	if !waitFor(func() bool { return slices.Contains(e.table("block-sip"), "192.0.2.60") }, 10*time.Second) {
		t.Fatalf("sip-scanners bans 192.0.2.60:\n%s", e.log())
	}
	waitFor(func() bool { return strings.Contains(e.log(), "dropped 2 connection(s) of 192.0.2.60") }, 5*time.Second)
	if !strings.Contains(e.log(), `action "block-sip": dropped 2 connection(s) of 192.0.2.60`) {
		t.Errorf("the ban drops both of the address's connections:\n%s", e.log())
	}
	if st := stateFile(); strings.Contains(st, "192.0.2.60") || !strings.Contains(st, "192.0.2.61") {
		t.Errorf("only the banned address's connections are gone:\n%s", st)
	}
	calls, _ := os.ReadFile(filepath.Join(e.fake, "pfctl.log"))
	if !strings.Contains(string(calls), "-k id -k 0000000000000001/ec931450") {
		t.Errorf("connections are killed by id:\n%s", calls)
	}
}
