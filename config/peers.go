package config

// peers.conf: other band servers that share bans, and their secret.
//
//	peer_secret "a long random string, the same on every server";
//
//	peer mx2 {
//	    url     https://mx2.example.com:18443;
//	    address 192.0.2.10 2001:db8::10;
//	    ca      /usr/local/etc/band/tls/mx2.pem;
//	    manual  block-all bantime 1d;
//	    send    yes;
//	    receive yes;
//	}
//
// A peer block without secret uses peer_secret, so a group of servers can
// share one secret and one list of peer blocks. A request from a peer is
// matched by its secret and then by its source address: among the peers
// with that secret, the one whose addresses hold it sent the request. So
// peers that share a secret must not share an address.
//
// A peer with one of this host's own addresses (not loopback) is this
// server: it is set aside in Self, so every server can carry the whole
// list, itself included.

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// PeersFile is the file of the peers, beside band.conf.
const PeersFile = "peers.conf"

// peersTakes are the directives peers.conf accepts.
var peersTakes = []string{"peer_secret", "peer"}

// loadPeersConfig reads peers.conf into b, which holds band.conf, then
// checks the peers. A missing peers.conf means no peers. A peers.conf that
// holds a secret must be readable and writable by its owner alone, and
// owned by the user band runs as (root).
func loadPeersConfig(path string, b *BandConfig) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dirs, err := readDirectives(path)
	if err != nil {
		return err
	}
	seen := map[string]int{}
	for _, d := range dirs {
		if !slices.Contains(peersTakes, d.Name) {
			return unknownDirective(d, "", PeersFile, peersTakes)
		}
		switch d.Name {
		case "peer_secret":
			if err := once(seen, d, ""); err != nil {
				return err
			}
			if err := noBlock(d, ""); err != nil {
				return err
			}
			if err := b.readPeerSecret(d); err != nil {
				return err
			}
		case "peer":
			if err := b.readPeer(d); err != nil {
				return err
			}
		}
	}
	if b.PeerSecret != "" || len(b.Peers) > 0 {
		if err := checkSecretFile(path, info); err != nil {
			return err
		}
	}
	if err := b.finishPeers(); err != nil {
		return err
	}
	for _, u := range b.Users {
		for _, p := range b.Peers {
			if p.Secret == u.Secret {
				warnf("user %q has the same secret as peer %s; give each its own", u.Name, p.Name)
				break
			}
		}
	}
	b.checkPeers()
	b.allowPeers()
	return nil
}

// checkSecretFile refuses a file of secrets that others may read or
// change: its mode must give the group and others nothing, and its owner
// must be the user band runs as.
func checkSecretFile(path string, info os.FileInfo) error {
	if m := info.Mode().Perm(); m&0o077 != 0 {
		return fmt.Errorf("%s is mode %04o and holds the peers' secrets; make it readable by root only: chmod 0600 %s",
			path, m, path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d and holds the peers' secrets; it must be owned by uid %d, "+
			"the user band runs as: chown %d %s", path, st.Uid, os.Geteuid(), os.Geteuid(), path)
	}
	return nil
}

// PeerConfig is another band server that bans are shared with.
type PeerConfig struct {
	Name   string
	URL    string // base URL of the peer's API, e.g. https://mx2.example.com:18443
	Secret string // its secret line, or else peer_secret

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

	// SelfAddr is set on a peer in BandConfig.Self: the address of this
	// host it lists.
	SelfAddr string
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
	const example = `peer mx2 { url https://mx2.example.com:18443; address 192.0.2.10; }`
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
	cfg.Peers = append(cfg.Peers, p)
	return nil
}

// readPeerSecret reads peer_secret: the secret of every peer block without
// its own.
func (cfg *BandConfig) readPeerSecret(d *Directive) error {
	const usage = `peer_secret takes one string, e.g. peer_secret "a long random string";`
	if err := minArgs(d, 1, "", usage); err != nil {
		return err
	}
	if err := maxArgs(d, 1, "", usage); err != nil {
		return err
	}
	v, err := value(d, 0, "")
	if err != nil {
		return err
	}
	if v == "" {
		return errAt(d.Line, "peer_secret: the secret is empty")
	}
	cfg.PeerSecret = v
	return nil
}

// finishPeers gives the peers without a secret peer_secret, checks that
// peers sharing a secret can be told apart by address, and sets aside the
// peers that are this server.
func (cfg *BandConfig) finishPeers() error {
	for i, p := range cfg.Peers {
		if p.Secret != "" {
			continue
		}
		if cfg.PeerSecret == "" {
			return errAt(p.Line, `peer %s: needs a secret: peer_secret "..."; for every peer, `+
				`or secret "..."; in its block`, p.Name)
		}
		cfg.Peers[i].Secret = cfg.PeerSecret
	}
	for i, p := range cfg.Peers {
		for _, other := range cfg.Peers[:i] {
			if other.Secret != p.Secret {
				continue
			}
			if n, ok := overlap(other.nets, p.nets); ok {
				return errAt(p.Line, "peer %s: has the same secret as peer %s (line %d) and also the address %s; "+
					"peers with one secret are told apart by their addresses", p.Name, other.Name, other.Line, n)
			}
		}
	}

	local := localAddrs()
	var peers []PeerConfig
	for _, p := range cfg.Peers {
		if a, ok := p.isLocal(local); ok {
			p.SelfAddr = a.String()
			cfg.Self = append(cfg.Self, p)
			continue
		}
		peers = append(peers, p)
	}
	cfg.Peers = peers
	return nil
}

// overlap returns the first network of a that overlaps one of b.
func overlap(a, b []netip.Prefix) (string, bool) {
	for _, x := range a {
		for _, y := range b {
			if x.Overlaps(y) {
				if y.Bits() > x.Bits() {
					x = y // the narrower one lies inside the other
				}
				if x.IsSingleIP() {
					return x.Addr().String(), true
				}
				return x.String(), true
			}
		}
	}
	return "", false
}

// isLocal returns the peer's single address that is one of local, the
// host's own addresses. Networks do not count: a peer's network may hold
// this host as well as the peer.
func (p PeerConfig) isLocal(local []netip.Addr) (netip.Addr, bool) {
	for _, n := range p.nets {
		if n.IsSingleIP() && slices.Contains(local, n.Addr()) {
			return n.Addr(), true
		}
	}
	return netip.Addr{}, false
}

// localAddrs returns this host's own addresses, without loopback. A
// variable, so tests can stand in for the host.
var localAddrs = func() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		warnf("could not list this host's addresses, so no peer is taken for this server: %v", err)
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if ok && !ip.Unmap().IsLoopback() {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

// checkPeers warns about peer settings that work but are unsafe.
func (cfg *BandConfig) checkPeers() {
	warned := false
	for _, p := range cfg.Peers {
		if strings.EqualFold(p.Secret, "changeme") || len(p.Secret) < minPeerSecret {
			what := "peer " + p.Name + ": the secret"
			if p.Secret == cfg.PeerSecret {
				if warned {
					continue
				}
				what, warned = "peer_secret", true
			}
			warnf("%s is short or still \"changeme\"; use %d or more random characters, "+
				"e.g. from: openssl rand -base64 32", what, minPeerSecret)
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
		prefix := fmt.Sprintf("%s: peer %s: manual: ", PeersFile, p.Name)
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
