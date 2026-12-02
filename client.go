package main

// The bans, ban, unban and peers commands. They talk to the running daemon
// through its REST API, so the daemon does all the work and the database and
// pf stay consistent. The address and credentials come from band.conf (the
// first user), which only root can read.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/bsdadmin-org/band/config"
	"github.com/bsdadmin-org/band/peer"
	"github.com/bsdadmin-org/band/server"
)

func usage() {
	fmt.Fprintf(flag.CommandLine.Output(), `usage:
  band [-c configdir] [-t] [-v] [-V]          run the daemon
  band [-c configdir] bans [PATTERN]          list active bans
  band [-c configdir] ban IP ACTION [BANTIME] ban an address by hand
  band [-c configdir] unban IP                lift every ban of an address
  band [-c configdir] peers                   show the peers and what they were sent

PATTERN lists only addresses containing it, e.g. 192.0.2. or 2001:db8:
BANTIME is e.g. 90s, 30m, 12h, 7d. Without it, pf { bantime } from band.conf is used.
ACTION is a pf or exec action from actions.conf, e.g. block-all.

options:
`)
	flag.PrintDefaults()
}

func isClientCommand(name string) bool {
	return name == "bans" || name == "ban" || name == "unban" || name == "peers"
}

// runClient runs one command and returns the process exit status.
func runClient(cfg *config.Config, args []string) int {
	c, err := newClient(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "band: %v\n", err)
		return 1
	}

	switch {
	case args[0] == "bans" && len(args) <= 2:
		pattern := ""
		if len(args) == 2 {
			pattern = args[1]
		}
		err = c.listBans(pattern)
	case args[0] == "ban" && (len(args) == 3 || len(args) == 4):
		bantime := ""
		if len(args) == 4 {
			bantime = args[3]
		}
		err = c.ban(args[1], args[2], bantime)
	case args[0] == "unban" && len(args) == 2:
		err = c.unban(args[1])
	case args[0] == "peers" && len(args) == 1:
		err = c.listPeers()
	default:
		usage()
		return 64
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "band %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

type client struct {
	base     string
	user     string
	secret   string
	http     *http.Client
	location *time.Location
}

func newClient(cfg *config.Config) (*client, error) {
	if len(cfg.Band.Users) == 0 {
		return nil, fmt.Errorf("band.conf has no users; the commands need one to reach the API")
	}

	// Prefer a plain listener; the first one with tls otherwise.
	l := cfg.Band.Listen[0]
	for _, cand := range cfg.Band.Listen {
		if !cand.TLS {
			l = cand
			break
		}
	}

	// A daemon listening on all addresses is reached on loopback.
	host := l.IP
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
		if ip.To4() == nil {
			host = "::1"
		}
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	scheme := "http"
	if l.TLS {
		// The certificate names the server's public host name, not the
		// address dialled here, so check instead that the server presents
		// exactly the certificate in the tls block.
		pinned, err := tls.LoadX509KeyPair(cfg.Band.TLS.Cert, cfg.Band.TLS.Key)
		if err != nil {
			return nil, fmt.Errorf("tls: %v", err)
		}
		scheme = "https"
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // replaced by the check below
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, pinned.Certificate[0]) {
					return fmt.Errorf("the server's certificate is not the one in %s", cfg.Band.TLS.Cert)
				}
				return nil
			},
		}
	}

	u := cfg.Band.Users[0]
	return &client{
		base:     scheme + "://" + net.JoinHostPort(host, strconv.Itoa(l.Port)),
		user:     u.Name,
		secret:   u.Secret,
		http:     &http.Client{Timeout: 60 * time.Second, Transport: tr},
		location: time.Local,
	}, nil
}

// do sends a request and decodes a JSON reply into out. A reply that is not
// 2xx is returned as an error carrying the API's message.
func (c *client) do(method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach band at %s (is it running?): %v", c.base, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var apiErr struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &apiErr) == nil && apiErr.Error != "" {
			return fmt.Errorf("%s", apiErr.Error)
		}
		return fmt.Errorf("%s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

type banReply struct {
	IP        string `json:"ip"`
	Action    string `json:"action"`
	Rule      string `json:"rule"`
	BannedAt  string `json:"banned_at"`
	ExpiresAt string `json:"expires_at"`
	Peer      string `json:"peer"`
}

// listBans prints the active bans whose address contains pattern (all of
// them when pattern is empty).
func (c *client) listBans(pattern string) error {
	var bans []banReply
	if err := c.do(http.MethodGet, "/bans", nil, &bans); err != nil {
		return err
	}
	bans = filterBans(bans, pattern)
	if len(bans) == 0 {
		if pattern != "" {
			fmt.Printf("no active bans matching %q\n", pattern)
		} else {
			fmt.Println("no active bans")
		}
		return nil
	}

	// A FROM column, only when a peer's report made one of the bans.
	fromPeers := false
	for _, b := range bans {
		fromPeers = fromPeers || b.Peer != ""
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	header := "IP\tACTION\tRULE\tEXPIRES\tREMAINING"
	if fromPeers {
		header += "\tFROM"
	}
	fmt.Fprintln(w, header)
	for _, b := range bans {
		expires, remaining := b.ExpiresAt, ""
		if t, err := time.Parse(time.RFC3339, b.ExpiresAt); err == nil {
			expires = t.In(c.location).Format("2006-01-02 15:04")
			remaining = formatRemaining(time.Until(t))
		}
		line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s", b.IP, b.Action, b.Rule, expires, remaining)
		if fromPeers {
			from := "here"
			if b.Peer != "" {
				from = "peer " + b.Peer
			}
			line += "\t" + from
		}
		fmt.Fprintln(w, line)
	}
	return w.Flush()
}

// formatRemaining writes the time left on a ban rounded to the minute, as
// band.conf writes durations: 23h59m, 6d23h59m, 45m. Nothing left is 0s.
func formatRemaining(d time.Duration) string {
	mins := int64(d.Round(time.Minute) / time.Minute)
	if mins <= 0 {
		return "0s"
	}
	days, hours, minutes := mins/1440, mins%1440/60, mins%60
	s := ""
	if days > 0 {
		s += fmt.Sprintf("%dd", days)
	}
	if hours > 0 {
		s += fmt.Sprintf("%dh", hours)
	}
	if minutes > 0 || s == "" {
		s += fmt.Sprintf("%dm", minutes)
	}
	return s
}

// filterBans keeps the bans whose address contains pattern anywhere, ignoring
// case (IPv6 addresses are stored in lower case). An empty pattern keeps all.
func filterBans(bans []banReply, pattern string) []banReply {
	if pattern == "" {
		return bans
	}
	pattern = strings.ToLower(pattern)
	var kept []banReply
	for _, b := range bans {
		if strings.Contains(strings.ToLower(b.IP), pattern) {
			kept = append(kept, b)
		}
	}
	return kept
}

func (c *client) ban(ip, action, bantime string) error {
	var reply banReply
	req := server.BanRequest{IP: ip, Action: action, Bantime: bantime}
	if err := c.do(http.MethodPost, "/bans", req, &reply); err != nil {
		return err
	}
	expires := reply.ExpiresAt
	if t, err := time.Parse(time.RFC3339, reply.ExpiresAt); err == nil {
		expires = t.In(c.location).Format("2006-01-02 15:04")
	}
	fmt.Printf("banned %s via %s until %s\n", reply.IP, reply.Action, expires)
	return nil
}

func (c *client) unban(ip string) error {
	var reply struct {
		Removed []banReply `json:"removed"`
	}
	if err := c.do(http.MethodDelete, "/bans/"+url.PathEscape(ip), nil, &reply); err != nil {
		return err
	}
	for _, b := range reply.Removed {
		fmt.Printf("unbanned %s: removed %s ban (rule %s)\n", b.IP, b.Action, b.Rule)
	}
	return nil
}

// listPeers prints each peer, whether reports go each way, and how sending
// to it is going.
func (c *client) listPeers() error {
	var peers []peer.Status
	if err := c.do(http.MethodGet, "/status/peers", nil, &peers); err != nil {
		return err
	}
	if len(peers) == 0 {
		fmt.Println("no peers in band.conf")
		return nil
	}
	when := func(s string) string {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.In(c.location).Format("2006-01-02 15:04:05")
		}
		return "never"
	}
	yesNo := map[bool]string{true: "yes", false: "no"}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PEER\tSEND\tRECEIVE\tQUEUED\tLAST SENT\tLAST RECEIVED\tRECEIVED")
	for _, p := range peers {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%d\n", p.Name, yesNo[p.Send], yesNo[p.Receive],
			p.Queued, when(p.LastSent), when(p.LastReceived), p.Received)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, p := range peers {
		if p.LastError != "" {
			fmt.Printf("%s: last send failed: %s\n", p.Name, p.LastError)
		}
	}
	return nil
}
