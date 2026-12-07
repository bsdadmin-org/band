//go:build e2e

package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bsdadmin-org/band/internal/testcert"
)

// tlsEnv is a band with a plain listener on e.port and an HTTPS one on
// tlsPort, serving its own self-signed certificate.
type tlsEnv struct {
	*env
	tlsPort    int
	cert, key  string
	httpsCheck *http.Client
}

func newTLSEnv(t *testing.T, rulesLocal, bandExtra string) *tlsEnv {
	t.Helper()
	certDir := t.TempDir()
	cert, key, err := testcert.Write(certDir, "band")
	must(t, err)
	tlsPort := nextPort
	nextPort++
	e := setup(t, rulesLocal, fmt.Sprintf("listen 127.0.0.1 %d tls;\ntls { cert %s; key %s; }\n%s",
		tlsPort, cert, key, bandExtra), "", "")
	pool := x509.NewCertPool()
	pem, _ := os.ReadFile(cert)
	pool.AppendCertsFromPEM(pem)
	return &tlsEnv{env: e, tlsPort: tlsPort, cert: cert, key: key,
		httpsCheck: &http.Client{Timeout: 10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}
}

// https sends a request to the TLS listener. auth is "user:secret" for
// Basic auth, or "Bearer SECRET".
func (e *tlsEnv) https(method, path, body, auth string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, fmt.Sprintf("https://127.0.0.1:%d%s", e.tlsPort, path), strings.NewReader(body))
	switch {
	case strings.HasPrefix(auth, "Bearer "):
		req.Header.Set("Authorization", auth)
	case auth != "":
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	resp, err := e.httpsCheck.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

// peerBan is a ban as GET /bans shows it, with the peer that caused it.
type peerBan struct {
	IP, Action, Rule, Peer string
	Length                 time.Duration
}

func (e *env) peerBans() []peerBan {
	_, b := e.api("GET", "/bans", "")
	var raw []struct {
		IP        string `json:"ip"`
		Action    string `json:"action"`
		Rule      string `json:"rule"`
		BannedAt  string `json:"banned_at"`
		ExpiresAt string `json:"expires_at"`
		Peer      string `json:"peer"`
	}
	json.Unmarshal([]byte(b), &raw)
	var out []peerBan
	for _, r := range raw {
		a, _ := time.Parse(time.RFC3339, r.BannedAt)
		z, _ := time.Parse(time.RFC3339, r.ExpiresAt)
		out = append(out, peerBan{r.IP, r.Action, r.Rule, r.Peer, z.Sub(a)})
	}
	return out
}

func (e *env) peerBanOf(ip string) []peerBan {
	var out []peerBan
	for _, b := range e.peerBans() {
		if b.IP == ip {
			out = append(out, b)
		}
	}
	return out
}

const secretAB = "a-and-b-share-this-long-secret"

// two peers, a and b, each listing the other over HTTPS, with peer_secret;
// peer c has a secret of its own.
func peerPair(t *testing.T, aRules, bRules string) (*tlsEnv, *tlsEnv) {
	t.Helper()
	// Ports and certificates first, as each peers.conf names the other's.
	aPort, bPort := nextPort, nextPort+1
	nextPort += 2
	dir := t.TempDir()
	aCert, aKey, err := testcert.Write(dir, "a")
	must(t, err)
	bCert, bKey, err := testcert.Write(dir, "b")
	must(t, err)

	mk := func(rules string, port int, cert, key, other string, otherPort int, otherCert, manual string) *tlsEnv {
		e := setup(t, rules, fmt.Sprintf(`listen 127.0.0.1 %d tls;
tls { cert %s; key %s; }
peer_secret %s;
peer %s {
    url    https://127.0.0.1:%d;
    ca     %s;
    manual %s;
}
peer c { secret "c-has-its-own-long-secret"; send no; address 192.0.2.99; }
`, port, cert, key, secretAB, other, otherPort, otherCert, manual), "", "")
		pool := x509.NewCertPool()
		pem, _ := os.ReadFile(cert)
		pool.AppendCertsFromPEM(pem)
		return &tlsEnv{env: e, tlsPort: port, cert: cert, key: key,
			httpsCheck: &http.Client{Timeout: 10 * time.Second,
				Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}
	}
	a := mk(aRules, aPort, aCert, aKey, "b", bPort, bCert, "block-all bantime 2h")
	b := mk(bRules, bPort, bCert, bKey, "a", aPort, aCert, "block-ssh bantime 3h")
	return a, b
}

// 12. Peers share bans; each acts on reports with its own configuration.
func TestPeers(t *testing.T) {
	a, b := peerPair(t,
		"enable ssh-bad-users;\nenable ssh-auth-failures;\n",
		// b bans ssh-bad-users for 5h, and does not run ssh-auth-failures
		"enable ssh-bad-users;\noverride ssh-bad-users {\n    action block-ssh bantime 5h;\n}\n")
	a.start()
	b.start()
	defer func() { a.stop(false) }()
	stopB := func() { b.stop(false) }
	defer func() {
		if b.cmd.ProcessState == nil {
			stopB()
		}
	}()
	auth := filepath.Join(a.logs, "auth.log")

	// A rule's ban: b bans with its own bantime, marked as a's.
	appendTo(t, auth, fmt.Sprintf(sshBad, "203.0.113.50")+fmt.Sprintf(sshBad, "203.0.113.50"))
	if !waitFor(func() bool { return len(b.peerBanOf("203.0.113.50")) > 0 }, 15*time.Second) {
		t.Fatalf("b bans what a's rule banned:\na:\n%s\nb:\n%s", a.log(), b.log())
	}
	if got := b.peerBanOf("203.0.113.50"); len(got) != 1 || got[0].Action != "block-ssh" ||
		got[0].Rule != "ssh-bad-users" || got[0].Peer != "a" || got[0].Length != 5*time.Hour {
		t.Errorf("b's ban uses b's rule (5h) and names a: %+v", got)
	}
	if !slices.Contains(b.table("block-ssh"), "203.0.113.50") {
		t.Error("b blocks it in pf")
	}
	if got := a.peerBanOf("203.0.113.50"); len(got) != 1 || got[0].Length != time.Hour || got[0].Peer != "" {
		t.Errorf("a keeps its own 1h ban, and b does not report it back: %+v", got)
	}
	if !waitFor(func() bool {
		return strings.Contains(b.log(), "peer a: ban 203.0.113.50 (rule ssh-bad-users): banned via block-ssh for 5h")
	}, 5*time.Second) {
		t.Error("b logs the report and what it did")
	}

	// A rule b does not run: ignored there.
	appendTo(t, auth, strings.Repeat(fmt.Sprintf(sshFail, "203.0.113.51"), 3))
	if !waitFor(func() bool {
		return strings.Contains(b.log(), "peer a: ban 203.0.113.51 (rule ssh-auth-failures): ignored: rule ssh-auth-failures is not enabled here")
	}, 15*time.Second) {
		t.Errorf("b ignores a rule it does not run:\n%s", b.log())
	}
	if len(b.peerBanOf("203.0.113.51")) != 0 {
		t.Error("and does not ban")
	}

	// Manual bans: each side uses its manual line for the other.
	if out, code := a.client("ban", "203.0.113.52", "block-all", "1h"); code != 0 {
		t.Fatalf("band ban: %s", out)
	}
	if !waitFor(func() bool { return len(b.peerBanOf("203.0.113.52")) > 0 }, 15*time.Second) {
		t.Fatal("b acts on a's manual ban")
	}
	if got := b.peerBanOf("203.0.113.52"); got[0].Action != "block-ssh" || got[0].Rule != "manual" || got[0].Length != 3*time.Hour {
		t.Errorf("b uses its manual line for a (block-ssh 3h): %+v", got)
	}
	if out, code := b.client("ban", "203.0.113.53", "block-ssh", "1h"); code != 0 {
		t.Fatalf("band ban: %s", out)
	}
	if !waitFor(func() bool { return len(a.peerBanOf("203.0.113.53")) > 0 }, 15*time.Second) {
		t.Fatal("a acts on b's manual ban")
	}
	if got := a.peerBanOf("203.0.113.53"); got[0].Action != "block-all" || got[0].Length != 2*time.Hour || got[0].Peer != "b" {
		t.Errorf("a uses its manual line for b (block-all 2h): %+v", got)
	}

	// band bans shows where each ban came from.
	if out, _ := b.client("bans"); !strings.Contains(out, "FROM") || !strings.Contains(out, "peer a") || !strings.Contains(out, "here") {
		t.Errorf("band bans on b:\n%s", out)
	}

	// Unban: b lifts only the bans a's reports made.
	if out, code := b.client("ban", "203.0.113.50", "block-mail", "1h"); code != 0 { // b's own
		t.Fatalf("band ban: %s", out)
	}
	if out, code := a.client("unban", "203.0.113.50"); code != 0 {
		t.Fatalf("band unban: %s", out)
	}
	if !waitFor(func() bool { return !slices.Contains(b.table("block-ssh"), "203.0.113.50") }, 15*time.Second) {
		t.Fatal("b lifts the ban a's report made")
	}
	if got := b.peerBanOf("203.0.113.50"); len(got) != 1 || got[0].Action != "block-mail" || got[0].Peer != "" {
		t.Errorf("b keeps its own ban: %+v", got)
	}
	if !slices.Contains(b.table("block-mail"), "203.0.113.50") {
		t.Error("and its block")
	}
	// ...and a, hearing nothing back, keeps b's ban of .53 unaffected
	if len(a.peerBanOf("203.0.113.53")) != 1 {
		t.Error("an unban is not passed on")
	}

	// A peer that is down gets its reports when it is back.
	stopB()
	if out, code := a.client("ban", "203.0.113.55", "block-all", "1h"); code != 0 {
		t.Fatalf("band ban: %s", out)
	}
	if !waitFor(func() bool {
		out, _ := a.client("peers")
		return strings.Contains(out, "b: last send failed")
	}, 15*time.Second) {
		out, _ := a.client("peers")
		t.Errorf("band peers shows the failure:\n%s", out)
	}
	if out, _ := a.client("peers"); !strings.Contains(out, "QUEUED") {
		t.Errorf("band peers:\n%s", out)
	}
	b.start()
	if !waitFor(func() bool { return len(b.peerBanOf("203.0.113.55")) > 0 }, 40*time.Second) {
		t.Errorf("b gets the report once it is back:\n%s", a.log())
	}
	if !waitFor(func() bool {
		out, _ := a.client("peers")
		return !strings.Contains(out, "last send failed")
	}, 5*time.Second) {
		out, _ := a.client("peers")
		t.Errorf("band peers clears the error once sending works:\n%s", out)
	}
}

// 13. The peer endpoint checks the secret, the peer's address and the body.
func TestPeerEndpoint(t *testing.T) {
	e := newTLSEnv(t, "enable ssh-bad-users;\n", `peer z { secret "z-has-a-long-secret-here"; send no; address 127.0.0.0/8 2001:db8::/32; }
peer far { secret "far-is-somewhere-else-123"; send no; address 192.0.2.0/24 2001:db8:98::/48; }
peer mute { secret "mute-sends-but-is-not-heard"; send no; receive no; }
peer_secret "shared-by-near-and-away-peers";
peer near { send no; address 127.0.0.1; }
peer away { send no; address 198.51.100.0/24; }
peer far2 { secret "far-is-somewhere-else-123"; send no; address 198.51.100.200; }
`)
	e.start()
	defer e.stop(false)

	report := `{"from":"t","reports":[{"type":"ban","ip":"203.0.113.60","rule":"ssh-bad-users","time":"2026-01-01T00:00:00Z"},` +
		`{"type":"ban","ip":"203.0.113.61","rule":"manual"},{"type":"ban","ip":"203.0.113.200","rule":"ssh-bad-users"},` +
		`{"type":"ban","ip":"nonsense","rule":"ssh-bad-users"},{"type":"frob","ip":"203.0.113.62"},` +
		`{"type":"ban","ip":"192.0.2.5","rule":"ssh-bad-users"}]}`
	st, body := e.https("POST", "/peer/reports", report, "Bearer z-has-a-long-secret-here")
	if st != 200 {
		t.Fatalf("POST /peer/reports: %d %s", st, body)
	}
	var reply struct{ Results []string }
	json.Unmarshal([]byte(body), &reply)
	want := []string{"banned via block-ssh for 1h",
		"ignored: manual bans from this peer are not used here (no manual in its peer block)",
		"ignored: the address is on the ignore list here",
		"ignored: not a valid IP address",
		`ignored: unknown report type "frob"`,
		"banned via block-ssh for 1h"} // 192.0.2.5 is in peer far's range: peers can be banned
	if !slices.Equal(reply.Results, want) {
		t.Errorf("results:\n%q\nwant\n%q", reply.Results, want)
	}
	if got := e.peerBanOf("203.0.113.60"); len(got) != 1 || got[0].Peer != "z" {
		t.Errorf("ban: %+v", got)
	}
	// the same report again changes nothing
	st, body = e.https("POST", "/peer/reports", report, "Bearer z-has-a-long-secret-here")
	if !strings.Contains(body, "already banned here under that rule") {
		t.Errorf("a second report: %d %s", st, body)
	}

	for _, c := range []struct {
		auth string
		code int
		msg  string
	}{
		{"Bearer wrong", 401, "unauthorized"},
		{"", 401, "unauthorized"},
		{"admin:s3cret", 401, "unauthorized"}, // a user is not a peer
		{"Bearer far-is-somewhere-else-123", 403, "not one of the peer's addresses"},
		{"Bearer mute-sends-but-is-not-heard", 403, "receive no"},
	} {
		st, body := e.https("POST", "/peer/reports", `{"reports":[]}`, c.auth)
		if st != c.code || !strings.Contains(body, c.msg) {
			t.Errorf("%q: %d %s, want %d %s", c.auth, st, body, c.code, c.msg)
		}
	}
	if st, body := e.https("POST", "/peer/reports", "{", "Bearer z-has-a-long-secret-here"); st != 400 {
		t.Errorf("bad JSON: %d %s", st, body)
	}
	many := `{"reports":[` + strings.TrimSuffix(strings.Repeat(`{"type":"unban","ip":"192.0.2.1"},`, 201), ",") + `]}`
	if st, body := e.https("POST", "/peer/reports", many, "Bearer z-has-a-long-secret-here"); st != 413 {
		t.Errorf("too many reports: %d %s", st, body)
	}
	// a peer's secret is not a user's password
	if st, _ := e.https("GET", "/bans", "", "z:z-has-a-long-secret-here"); st != 401 {
		t.Errorf("GET /bans with a peer secret: %d", st)
	}

	// peers sharing peer_secret are told apart by address: this request
	// comes from 127.0.0.1, so from near
	st, body = e.https("POST", "/peer/reports", `{"reports":[{"type":"ban","ip":"203.0.113.64","rule":"ssh-bad-users"}]}`,
		"Bearer shared-by-near-and-away-peers")
	if got := e.peerBanOf("203.0.113.64"); st != 200 || len(got) != 1 || got[0].Peer != "near" {
		t.Errorf("a report with peer_secret from 127.0.0.1: %d %s, bans %+v", st, body, got)
	}

	// an unban from z lifts z's ban only
	st, body = e.https("POST", "/peer/reports", `{"reports":[{"type":"unban","ip":"203.0.113.60"},{"type":"unban","ip":"203.0.113.63"}]}`,
		"Bearer z-has-a-long-secret-here")
	if !strings.Contains(body, "unbanned (1 ban(s) removed)") || !strings.Contains(body, "nothing to unban") {
		t.Errorf("unban: %d %s", st, body)
	}
	if len(e.peerBanOf("203.0.113.60")) != 0 || slices.Contains(e.table("block-ssh"), "203.0.113.60") {
		t.Error("z's ban is gone")
	}
}

// 14. The TLS listener: the API over HTTPS, allow, the CLI on a TLS-only
// band, and the brake on failed logins.
func TestTLSListener(t *testing.T) {
	e := newTLSEnv(t, "enable ssh-bad-users;\n", "")
	e.start()
	if st, body := e.https("GET", "/bans", "", "admin:s3cret"); st != 200 {
		t.Errorf("GET /bans over https: %d %s", st, body)
	}
	if !strings.Contains(e.log(), fmt.Sprintf("server: listening on https://127.0.0.1:%d", e.tlsPort)) ||
		!strings.Contains(e.log(), fmt.Sprintf("server: listening on http://127.0.0.1:%d", e.port)) {
		t.Errorf("both listeners are logged:\n%s", e.log())
	}
	// ten failed logins, then even the right password is refused
	for i := 0; i < 10; i++ {
		e.https("GET", "/bans", "", "admin:wrong")
	}
	if st, body := e.https("GET", "/bans", "", "admin:s3cret"); st != 429 || !strings.Contains(body, "too many failed logins") {
		t.Errorf("after 10 failures: %d %s", st, body)
	}
	if !strings.Contains(e.log(), "failed to log in 10 times") {
		t.Error("the refusal is logged")
	}
	e.stop(false)

	// TLS only, with allow: the CLI pins the configured certificate; a
	// client outside allow is refused.
	tlsOnly := t.TempDir()
	must(t, os.CopyFS(tlsOnly, os.DirFS(e.etc)))
	must(t, os.Chmod(filepath.Join(tlsOnly, "peers.conf"), 0600)) // CopyFS does not keep the mode
	conf, _ := os.ReadFile(filepath.Join(tlsOnly, "band.conf"))
	text := strings.Replace(string(conf), fmt.Sprintf("listen 127.0.0.1 %d;\n", e.port), "", 1)
	// Two more listeners on this host's own network address, which is not
	// loopback: one admits only loopback and peers, one also the address.
	hostIP := nonLoopbackIP()
	closedPort, openPort := nextPort, nextPort+1
	nextPort += 2
	if hostIP != "" {
		text = strings.Replace(text, fmt.Sprintf("listen 127.0.0.1 %d tls;", e.tlsPort),
			fmt.Sprintf("listen 127.0.0.1 %d tls;\nlisten %s %d tls;\nlisten %s %d tls allow %s 192.0.2.0/24;",
				e.tlsPort, hostIP, closedPort, hostIP, openPort, hostIP), 1)
	}
	write(t, filepath.Join(tlsOnly, "band.conf"), text)
	e.etc = tlsOnly
	e.port = e.tlsPort
	e.start()
	defer e.stop(false)
	if out, code := e.client("ban", "203.0.113.70", "block-all", "1h"); code != 0 || !strings.Contains(out, "banned 203.0.113.70") {
		t.Errorf("band ban over https: %d %s", code, out)
	}
	if out, code := e.client("bans"); code != 0 || !strings.Contains(out, "203.0.113.70") {
		t.Errorf("band bans over https: %d %s", code, out)
	}
	if hostIP == "" {
		t.Log("no network address besides loopback: allow is not checked")
	} else {
		// pf: band-api passes loopback, peers and allow to the public
		// listeners' ports and blocks everyone else from them
		api, _ := os.ReadFile(filepath.Join(e.fake, "pf", "band-api.rules"))
		want := fmt.Sprintf("pass in quick proto tcp from <allow_1> to %s port %d\n"+
			"block drop in quick proto tcp from any to %s port %d\n"+
			"pass in quick proto tcp from <allow_2> to %s port %d\n"+
			"block drop in quick proto tcp from any to %s port %d\n",
			hostIP, closedPort, hostIP, closedPort, hostIP, openPort, hostIP, openPort)
		if string(api) != want {
			t.Errorf("band-api rules:\n%s\nwant\n%s", api, want)
		}
		if !strings.Contains(e.log(), "pf anchor band-api: 4 rule(s)") {
			t.Error("the band-api rules are logged")
		}
		insecure := &http.Client{Timeout: 5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		host := hostIP
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if resp, err := insecure.Get(fmt.Sprintf("https://%s:%d/health", host, closedPort)); err == nil {
			resp.Body.Close()
			t.Errorf("a client that is not loopback, a peer or in allow gets an answer: %d", resp.StatusCode)
		}
		if !waitFor(func() bool {
			return strings.Contains(e.log(), fmt.Sprintf("server: refused %s on ", hostIP))
		}, 5*time.Second) {
			t.Error("the refusal is logged")
		}
		if resp, err := insecure.Get(fmt.Sprintf("https://%s:%d/health", host, openPort)); err != nil {
			t.Errorf("a client in allow: %v", err)
		} else {
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Errorf("a client in allow: %d", resp.StatusCode)
			}
		}
	}

	if hostIP != "" {
		e.stop(false)
		if _, err := os.Stat(filepath.Join(e.fake, "pf", "band-api.rules")); err == nil {
			t.Error("band clears band-api when it stops")
		}
		e.start()
	}

	// a certificate that is not the configured one is refused by the CLI
	// (the running band keeps serving the certificate it loaded)
	other, otherKey, err := testcert.Write(t.TempDir(), "other")
	must(t, err)
	conf, _ = os.ReadFile(filepath.Join(tlsOnly, "band.conf"))
	text = strings.Replace(string(conf), "cert "+e.cert+";", "cert "+other+";", 1)
	write(t, filepath.Join(tlsOnly, "band.conf"), strings.Replace(text, "key "+e.key+";", "key "+otherKey+";", 1))
	if out, code := e.client("bans"); code == 0 || !strings.Contains(out, "the server's certificate is not the one in "+other) {
		t.Errorf("a server presenting another certificate: %d %s", code, out)
	}
}

// nonLoopbackIP returns one of this host's own addresses that is not
// loopback, or "".
func nonLoopbackIP() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return ""
}
