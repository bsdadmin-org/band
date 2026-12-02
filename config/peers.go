package config

// peer blocks in band.conf: other band servers that share bans.
//
//	peer mx2 {
//	    url     https://mx2.example.com:18443;
//	    secret  "a long random string, the same in mx2's band.conf";
//	    address 192.0.2.10 2001:db8::10;
//	    ca      /usr/local/etc/band/tls/mx2.pem;
//	    manual  block-all bantime 1d;
//	    send    yes;
//	    receive yes;
//	}
//
// Both servers list each other, with the same secret. A secret is used in
// both directions and names the peer: when a request arrives, the secret it
// carries says which peer sent it. So every peer needs its own secret.

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// PeerConfig is another band server that bans are shared with.
type PeerConfig struct {
	Name   string
	URL    string // base URL of the peer's API, e.g. https://mx2.example.com:18443
	Secret string

	// Addresses are the peer's own addresses and networks, IPv4 or IPv6,
	// e.g. "192.0.2.10", "192.0.2.0/28" or "2001:db8:10::/64". They may
	// always connect to every listener, even while banned (pf passes them
	// first), and the peer's reports are only accepted from them. A url with an IP address adds
	// that address. A peer whose reports are used (receive yes) needs at
	// least one.
	Addresses []string
	nets      []netip.Prefix

	// CA is a PEM file with the certificate (or the CA) the peer's https
	// server must present, for peers with a self-signed certificate.
	// Without it the system's trusted CAs are used.
	CA      string
	CAPool  *x509.CertPool
	Manual  *PeerManual // how to act on the peer's manual bans; nil: not used
	Send    bool        // send this server's bans and unbans to the peer
	Receive bool        // act on the peer's reports
	Line    int
}

// PeerManual is the action and bantime used for a peer's manual bans.
type PeerManual struct {
	Action          string
	Bantime         string // "" means pf { bantime } from band.conf
	BantimeDuration time.Duration
}

var peerTakes = []string{"url", "secret", "address", "ca", "manual", "send", "receive"}

// minPeerSecret is the shortest secret accepted without a warning.
const minPeerSecret = 16

// readPeer reads one peer block.
func (cfg *BandConfig) readPeer(d *Directive) error {
	const example = `peer mx2 { url https://mx2.example.com:18443; secret "..."; }`
	if len(d.Args) >= 1 && net.ParseIP(d.Args[0].Text) != nil && !d.HasBlock {
		return errAt(d.Line, "peer: band 0.9 writes a peer as a block with a name, e.g. %s", example)
	}
	if err := minArgs(d, 1, "", "peer takes a name and a block, e.g. "+example); err != nil {
		return err
	}
	if err := maxArgs(d, 1, "", "peer takes a name and a block, e.g. "+example); err != nil {
		return err
	}
	name, err := word(d, 0, "", "a peer name")
	if err != nil {
		return err
	}
	if err := needBlock(d, fmt.Sprintf("peer %s: ", name), example); err != nil {
		return err
	}
	prefix := fmt.Sprintf("peer %s: ", name)
	for _, p := range cfg.Peers {
		if p.Name == name {
			return errAt(d.Line, "%salready defined at line %d", prefix, p.Line)
		}
	}

	p := PeerConfig{Name: name, Send: true, Receive: true, Line: d.Line}
	seen := map[string]int{}
	for _, c := range d.Children {
		if !slices.Contains(peerTakes, c.Name) {
			return unknownDirective(c, prefix, "a peer block", peerTakes)
		}
		if err := once(seen, c, prefix); err != nil {
			return err
		}
		if err := noBlock(c, prefix); err != nil {
			return err
		}
		if err := minArgs(c, 1, prefix, c.Name+" needs a value"); err != nil {
			return err
		}
		switch c.Name {
		case "url":
			if err := maxArgs(c, 1, prefix, "url takes one URL"); err != nil {
				return err
			}
			v, err := value(c, 0, prefix)
			if err != nil {
				return err
			}
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
				(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
				return argErr(c, 0, "%surl must be like https://mx2.example.com:18443, not %s", prefix, c.Args[0].Raw)
			}
			p.URL = u.Scheme + "://" + u.Host
		case "secret":
			if err := maxArgs(c, 1, prefix, "secret takes one string; put it in quotes"); err != nil {
				return err
			}
			if p.Secret, err = value(c, 0, prefix); err != nil {
				return err
			}
			if p.Secret == "" {
				return errAt(c.Line, "%sthe secret is empty", prefix)
			}
		case "address":
			for i := range c.Args {
				v, err := value(c, i, prefix)
				if err != nil {
					return err
				}
				n, err := parseIPOrNetwork(v)
				if err != nil {
					return argErr(c, i, "%saddress: %v", prefix, err)
				}
				p.addNet(n)
			}
		case "ca":
			if err := maxArgs(c, 1, prefix, "ca takes one path"); err != nil {
				return err
			}
			v, err := value(c, 0, prefix)
			if err != nil {
				return err
			}
			if !filepath.IsAbs(v) {
				return argErr(c, 0, "%sca: %q must be an absolute path", prefix, v)
			}
			pem, err := os.ReadFile(v)
			if err != nil {
				return errAt(c.Line, "%sca: %v", prefix, err)
			}
			p.CAPool = x509.NewCertPool()
			if !p.CAPool.AppendCertsFromPEM(pem) {
				return errAt(c.Line, "%sca: %s holds no PEM certificate", prefix, v)
			}
			p.CA = v
		case "manual":
			a, err := actionArgs(c, prefix+"manual: ")
			if err != nil {
				return err
			}
			p.Manual = &PeerManual{Action: a.Name, Bantime: a.Bantime}
		case "send", "receive":
			if err := maxArgs(c, 1, prefix, c.Name+" takes yes or no"); err != nil {
				return err
			}
			b, err := boolArg(c, 0, prefix, c.Name)
			if err != nil {
				return err
			}
			if c.Name == "send" {
				p.Send = b
			} else {
				p.Receive = b
			}
		}
	}

	if p.Secret == "" {
		return errAt(d.Line, `%sneeds a secret, e.g. secret "a long random string";`, prefix)
	}
	if p.Send && p.URL == "" {
		return errAt(d.Line, "%sneeds a url to send to, e.g. url https://mx2.example.com:18443; (or send no;)", prefix)
	}
	if p.URL != "" {
		u, _ := url.Parse(p.URL)
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && !p.HasAddress(a.String()) {
			a = a.Unmap()
			p.addNet(netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if p.Receive && len(p.Addresses) == 0 {
		return errAt(d.Line, "%sneeds address with the peer's IP addresses, e.g. address 192.0.2.10;, "+
			"since only they may connect and send reports (or receive no;)", prefix)
	}
	for _, other := range cfg.Peers {
		if other.Secret == p.Secret {
			return errAt(d.Line, "%shas the same secret as peer %s (line %d); "+
				"each peer needs its own, since the secret says which peer is calling", prefix, other.Name, other.Line)
		}
	}
	cfg.Peers = append(cfg.Peers, p)
	return nil
}

// checkPeers warns about peer settings that work but are unsafe.
func (cfg *BandConfig) checkPeers() {
	for _, p := range cfg.Peers {
		if strings.EqualFold(p.Secret, "changeme") || len(p.Secret) < minPeerSecret {
			warnf("peer %s: the secret is short or still \"changeme\"; use %d or more random characters, "+
				"e.g. from: openssl rand -base64 32", p.Name, minPeerSecret)
		}
		if p.Send && len(p.URL) > 7 && p.URL[:7] == "http://" {
			warnf("peer %s: url is plain http: the secret and the reports cross the network unencrypted", p.Name)
		}
	}
}

// validatePeers checks each peer's manual action against actions.conf.
func (cfg *Config) validatePeers() error {
	for i, p := range cfg.Band.Peers {
		m := p.Manual
		if m == nil {
			continue
		}
		prefix := fmt.Sprintf("band.conf: peer %s: manual: ", p.Name)
		a, ok := cfg.Actions.Actions[m.Action]
		if !ok || (a.Type != ActionTypePF && a.Type != ActionTypeExec) {
			return fmt.Errorf("%s%q is not a pf or exec action in actions.conf", prefix, m.Action)
		}
		if m.Bantime == "" {
			if cfg.Band.PF.Defaults.Bantime == "" {
				return fmt.Errorf("%sneeds a bantime: write manual %s bantime 1d; or set pf { bantime 1d; }", prefix, m.Action)
			}
			m.BantimeDuration = cfg.Band.PF.Defaults.BantimeDuration
		} else {
			d, err := ParseDuration(m.Bantime)
			if err != nil {
				return fmt.Errorf("%sbantime: %w", prefix, err)
			}
			m.BantimeDuration = d
		}
		cfg.Band.Peers[i].Manual = m
	}
	return nil
}

// addNet adds an address or network to the peer's addresses.
func (p *PeerConfig) addNet(n netip.Prefix) {
	text := n.String()
	if n.IsSingleIP() {
		text = n.Addr().String()
	}
	p.Addresses = append(p.Addresses, text)
	p.nets = append(p.nets, n)
}

// HasAddress reports whether ip is one of the peer's addresses or inside
// one of its networks.
func (p PeerConfig) HasAddress(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, n := range p.nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// Peer returns the peer with the given name.
func (b BandConfig) Peer(name string) (PeerConfig, bool) {
	for _, p := range b.Peers {
		if p.Name == name {
			return p, true
		}
	}
	return PeerConfig{}, false
}
