package config

// listen and tls in band.conf: where the REST API listens.
//
//	listen 127.0.0.1 18080;                        # plain HTTP, for this host
//	listen 203.0.113.5 18443 tls allow 198.51.100.0/24 192.0.2.10;
//
// A listener takes connections only from loopback, the peers' addresses
// and its allow list. Every other connection is closed as soon as it is
// accepted, before TLS or HTTP, so nothing else can even try a password.
//	tls {
//	    cert /usr/local/etc/ssl/acme/DOMAIN/fullchain.pem;
//	    key  /usr/local/etc/ssl/acme/private/DOMAIN/key.pem;
//	}

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ListenConfig is one address the API listens on.
type ListenConfig struct {
	IP   string
	Port int
	TLS  bool // serve HTTPS with the certificate from the tls block

	// Allow lists the addresses and networks, besides loopback and the
	// peers' addresses, that may connect, e.g. an admin network.
	Allow     []string
	allowNets []netip.Prefix // Allow, plus loopback and the peers' addresses

	Line int
}

// Addr returns the listen address in host:port form (IPv6 safe).
func (l ListenConfig) Addr() string {
	return net.JoinHostPort(l.IP, strconv.Itoa(l.Port))
}

// Allowed reports whether a client address may connect to this listener:
// loopback, a peer's address, or one in allow.
func (l ListenConfig) Allowed(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, n := range l.allowNets {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

// IsLocal reports whether the listener is on loopback, so plain HTTP never
// leaves the host.
func (l ListenConfig) IsLocal() bool {
	ip := net.ParseIP(l.IP)
	return ip != nil && ip.IsLoopback()
}

// TLSConfig holds the certificate the tls listeners serve.
type TLSConfig struct {
	Cert string // PEM certificate, with any intermediates after it
	Key  string // PEM private key
	Line int    // line of the tls block, 0 when there is none
}

// readListen reads "listen ADDRESS PORT [tls] [allow ADDRESS ...];".
func (cfg *BandConfig) readListen(d *Directive) error {
	const usage = "listen takes an address and a port, e.g. listen 127.0.0.1 18080; " +
		"then optionally tls and allow ADDRESS ..."
	if err := minArgs(d, 2, "", usage); err != nil {
		return err
	}
	ip, err := value(d, 0, "")
	if err != nil {
		return err
	}
	if net.ParseIP(ip) == nil {
		return argErr(d, 0, "listen: %q is not an IP address", ip)
	}
	port, err := value(d, 1, "")
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(port)
	if err != nil || !isDigits(port) || n < 1 || n > 65535 {
		return argErr(d, 1, "listen: the port must be from 1 to 65535, not %s", d.Args[1].Raw)
	}
	l := ListenConfig{IP: net.ParseIP(ip).String(), Port: n, Line: d.Line,
		allowNets: loopbackNets()}
	prefix := "listen " + l.Addr() + ": "

	seen := map[string]bool{}
	for i := 2; i < len(d.Args); {
		a := d.Args[i]
		if a.Kind != ArgWord || (a.Text != "tls" && a.Text != "allow") {
			if i == 2 && isDigits(a.Text) {
				return argErr(d, i, "%stoo many arguments; %s", prefix, usage)
			}
			return argErr(d, i, "%sunknown keyword %q; listen takes tls and allow", prefix, a.Raw)
		}
		if seen[a.Text] {
			return argErr(d, i, "%skeyword %q is given twice", prefix, a.Text)
		}
		seen[a.Text] = true
		i++
		if a.Text == "tls" {
			l.TLS = true
			continue
		}
		start := i
		for i < len(d.Args) && !(d.Args[i].Kind == ArgWord && (d.Args[i].Text == "tls" || d.Args[i].Text == "allow")) {
			v, err := value(d, i, prefix)
			if err != nil {
				return err
			}
			p, err := parseIPOrNetwork(v)
			if err != nil {
				return argErr(d, i, "%sallow: %v", prefix, err)
			}
			l.Allow = append(l.Allow, v)
			l.allowNets = append(l.allowNets, p)
			i++
		}
		if i == start {
			return errAt(a.Line, "%sallow needs one or more addresses or networks, e.g. allow 198.51.100.0/24;", prefix)
		}
	}

	for _, other := range cfg.Listen {
		if other.Addr() == l.Addr() {
			return errAt(d.Line, "%salready given at line %d", prefix, other.Line)
		}
	}
	cfg.Listen = append(cfg.Listen, l)
	return nil
}

// readTLS reads the tls { cert ...; key ...; } block.
func (cfg *BandConfig) readTLS(d *Directive) error {
	if err := needBlock(d, "", "tls { cert /path/fullchain.pem; key /path/privkey.pem; }"); err != nil {
		return err
	}
	if err := maxArgs(d, 0, "", "write tls { ... }"); err != nil {
		return err
	}
	takes := []string{"cert", "key"}
	seen := map[string]int{}
	const prefix = "tls: "
	for _, c := range d.Children {
		if !slices.Contains(takes, c.Name) {
			return unknownDirective(c, prefix, "tls", takes)
		}
		if err := once(seen, c, prefix); err != nil {
			return err
		}
		if err := noBlock(c, prefix); err != nil {
			return err
		}
		if err := minArgs(c, 1, prefix, c.Name+" takes a path"); err != nil {
			return err
		}
		if err := maxArgs(c, 1, prefix, c.Name+" takes one path"); err != nil {
			return err
		}
		p, err := value(c, 0, prefix)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(p) {
			return argErr(c, 0, "%s%s: %q must be an absolute path", prefix, c.Name, p)
		}
		if c.Name == "cert" {
			cfg.TLS.Cert = p
		} else {
			cfg.TLS.Key = p
		}
	}
	for _, name := range takes {
		if _, ok := seen[name]; !ok {
			return errAt(d.Line, "%sneeds %s, e.g. tls { cert /path/fullchain.pem; key /path/privkey.pem; }", prefix, name)
		}
	}
	cfg.TLS.Line = d.Line
	return nil
}

// checkListeners checks the listeners against the tls block, once band.conf
// has been read. The certificate is loaded here too, so a wrong path or a
// key that does not fit is found by "band -t", not at the first request.
func (cfg *BandConfig) checkListeners() error {
	if len(cfg.Listen) == 0 {
		return fmt.Errorf("listen is required, e.g. listen 127.0.0.1 18080;")
	}
	anyTLS := false
	for _, l := range cfg.Listen {
		anyTLS = anyTLS || l.TLS
	}
	switch {
	case anyTLS && cfg.TLS.Line == 0:
		return fmt.Errorf("listen with tls needs a tls { cert ...; key ...; } block")
	case anyTLS:
		if _, err := tls.LoadX509KeyPair(cfg.TLS.Cert, cfg.TLS.Key); err != nil {
			return fmt.Errorf("line %d: tls: %v", cfg.TLS.Line, err)
		}
	case cfg.TLS.Line != 0:
		warnf("band.conf: the tls block is not used: no listen line has tls")
	}
	for _, l := range cfg.Listen {
		if !l.TLS && !l.IsLocal() {
			warnf("band.conf: listen %s is plain HTTP off this host: passwords cross the network unencrypted; "+
				"add tls, or listen on 127.0.0.1", l.Addr())
		}
	}
	return nil
}

func loopbackNets() []netip.Prefix {
	var out []netip.Prefix
	for _, n := range loopback {
		out = append(out, netip.MustParsePrefix(n))
	}
	return out
}

// allowPeers lets every peer's addresses connect to every listener. It runs
// once band.conf and peers.conf have been read, when the peers are known.
func (cfg *BandConfig) allowPeers() {
	for i := range cfg.Listen {
		for _, p := range cfg.Peers {
			cfg.Listen[i].allowNets = append(cfg.Listen[i].allowNets, p.nets...)
		}
	}
}

// AllowNets returns every network that may connect to the listener:
// loopback, the peers' addresses and its allow list.
func (l ListenConfig) AllowNets() []netip.Prefix {
	return append([]netip.Prefix(nil), l.allowNets...)
}

// Admits describes who may connect to a listener, for the startup log.
func (l ListenConfig) Admits() string {
	s := "loopback, peers"
	if len(l.Allow) > 0 {
		s += " and " + strings.Join(l.Allow, " ")
	}
	return s
}
