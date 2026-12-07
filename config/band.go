package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// BandConfig holds the contents of band.conf.
type BandConfig struct {
	Listen   []ListenConfig
	TLS      TLSConfig
	Database DatabaseConfig
	MTA      MTAConfig
	Email    EmailConfig
	PF       PFConfig
	Bans     BansConfig
	Peers    []PeerConfig // from peers.conf
	// Self holds the peer blocks that are this server (see finishPeers);
	// they are not in Peers.
	Self []PeerConfig
	// PeerSecret is peer_secret: the secret of peers without their own.
	PeerSecret string
	Users      []UserConfig
}

// DatabaseConfig holds the SQLite database settings.
type DatabaseConfig struct {
	Path string

	// Retention is how long violation history is kept, e.g. "30d".
	Retention         string
	RetentionDuration time.Duration
}

// MTAConfig holds the path to the local mail transfer agent.
type MTAConfig struct {
	Path string
}

// EmailConfig holds email action settings.
type EmailConfig struct {
	Defaults EmailDefaults
}

// EmailDefaults are used by email actions that do not set a value
// themselves. A value set on the action always wins. Subject and Body are
// templates, like the action fields they stand in for.
type EmailDefaults struct {
	To      string
	From    string
	Subject string
	Body    string
}

// Built-in email subject and body, used when neither the action nor
// email.defaults sets one.
const (
	builtinEmailSubject = "band on {hostname}: {rule} triggered by {ip}"
	builtinEmailBody    = `Rule     : {rule}
Filter   : {filter}
Source IP: {ip}
Username : {username}
Count    : {count}
Log file : {file}

{line}`
)

// PFConfig holds pf settings.
type PFConfig struct {
	Pfctl    string // path to pfctl(8)
	Defaults PFDefaults
}

// PFDefaults are used by pf actions, and rules using them, that do not set
// a value themselves. A value set on the action or rule always wins.
type PFDefaults struct {
	// Proto is used by actions that list ports but no proto: tcp, udp, or
	// tcp/udp. Default tcp. Actions without ports block all protocols
	// unless they set proto themselves.
	Proto string

	// KillStates, when set, is used by every action without kill_states.
	// When unset, actions drop existing connections only if they block
	// all traffic (no ports).
	KillStates *bool

	// Bantime is used by rules that list a pf action without a bantime.
	// When unset, such rules are a configuration error.
	Bantime         string
	BantimeDuration time.Duration
}

// UserConfig describes a REST API user.
type UserConfig struct {
	Name   string
	Secret string
}

// Defaults applied when a value is not set in band.conf.
const (
	defaultDatabasePath = "/var/db/band/band.db"
	defaultRetention    = "30d"
	defaultMTAPath      = "/usr/sbin/sendmail"
	defaultPfctlPath    = "/sbin/pfctl"
)

// bandTakes are the directives band.conf accepts.
var bandTakes = []string{"listen", "tls", "database", "retention", "mta", "email", "pf", "ignore", "repeat", "user"}

func loadBandConfig(path string) (BandConfig, error) {
	var cfg BandConfig
	dirs, err := readDirectives(path)
	if err != nil {
		return cfg, err
	}
	if err := cfg.read(dirs); err != nil {
		return cfg, err
	}
	// The file holds the API's secrets.
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 && len(cfg.Users) > 0 {
		warnf("%s is mode %04o and holds secrets; make it readable by root only: chmod 0600 %s",
			path, info.Mode().Perm(), path)
	}
	return cfg, cfg.finish()
}

// read fills cfg from band.conf's directives, checking each one.
func (cfg *BandConfig) read(dirs []*Directive) error {
	seen := map[string]int{}
	users := map[string]int{}
	for _, d := range dirs {
		if slices.Contains(peersTakes, d.Name) {
			return errAt(d.Line, "%s belongs in %s, beside band.conf", d.Name, PeersFile)
		}
		if !slices.Contains(bandTakes, d.Name) {
			return unknownDirective(d, "", "band.conf", bandTakes)
		}
		switch d.Name {
		case "tls", "database", "retention", "mta", "email", "pf", "repeat":
			if err := once(seen, d, ""); err != nil {
				return err
			}
		}
		switch d.Name {
		case "email", "pf", "tls":
		default:
			if err := noBlock(d, ""); err != nil {
				return err
			}
		}

		switch d.Name {
		case "listen":
			if err := cfg.readListen(d); err != nil {
				return err
			}

		case "tls":
			if err := cfg.readTLS(d); err != nil {
				return err
			}

		case "database", "mta":
			if err := minArgs(d, 1, "", d.Name+" takes a path"); err != nil {
				return err
			}
			if err := maxArgs(d, 1, "", d.Name+" takes one path"); err != nil {
				return err
			}
			p, err := value(d, 0, "")
			if err != nil {
				return err
			}
			if !filepath.IsAbs(p) {
				return argErr(d, 0, "%s: %q must be an absolute path", d.Name, p)
			}
			if d.Name == "database" {
				cfg.Database.Path = p
			} else {
				cfg.MTA.Path = p
			}

		case "retention":
			if err := minArgs(d, 1, "", "retention takes a duration, e.g. retention 30d;"); err != nil {
				return err
			}
			if err := maxArgs(d, 1, "", "retention takes one duration"); err != nil {
				return err
			}
			r, _, err := durationArg(d, 0, "", "retention")
			if err != nil {
				return err
			}
			cfg.Database.Retention = r

		case "email":
			if err := cfg.readEmail(d); err != nil {
				return err
			}

		case "pf":
			if err := cfg.readPF(d); err != nil {
				return err
			}

		case "ignore":
			if err := minArgs(d, 1, "", "ignore takes one or more addresses or networks, e.g. ignore 203.0.113.10 198.51.100.0/24;"); err != nil {
				return err
			}
			for i := range d.Args {
				v, err := value(d, i, "")
				if err != nil {
					return err
				}
				if _, err := parseIPOrNetwork(v); err != nil {
					return argErr(d, i, "ignore: %v", err)
				}
				cfg.Bans.Ignore = append(cfg.Bans.Ignore, v)
			}

		case "repeat":
			r, err := repeatArgs(d, 0, "")
			if err != nil {
				return err
			}
			cfg.Bans.Repeat = RepeatConfig{Factor: r.Factor, Lookback: r.Lookback, Max: r.Max}

		case "user":
			if err := minArgs(d, 1, "", `user takes a name and a secret, e.g. user admin secret "...";`); err != nil {
				return err
			}
			name, err := word(d, 0, "", "a user name")
			if err != nil {
				return err
			}
			prefix := fmt.Sprintf("user %q: ", name)
			if first, dup := users[name]; dup {
				return errAt(d.Line, "%salready defined at line %d", prefix, first)
			}
			users[name] = d.Line
			kw, err := keywords(d, 1, prefix, "user", keywordSpec{name: "secret"})
			if err != nil {
				return err
			}
			if _, ok := kw["secret"]; !ok {
				return errAt(d.Line, `%sneeds a secret, e.g. user %s secret "...";`, prefix, name)
			}
			secret, err := value(d, kw["secret"][0], prefix)
			if err != nil {
				return err
			}
			if secret == "" {
				return errAt(d.Line, "%sthe secret is empty", prefix)
			}
			cfg.Users = append(cfg.Users, UserConfig{Name: name, Secret: secret})
		}
	}
	return cfg.checkListeners()
}

// readEmail reads the email { ... } block: defaults for email actions.
func (cfg *BandConfig) readEmail(d *Directive) error {
	if err := needBlock(d, "", "email { to admin@example.com; }"); err != nil {
		return err
	}
	if err := maxArgs(d, 0, "", "write email { ... }"); err != nil {
		return err
	}
	takes := []string{"to", "from", "subject", "body"}
	seen := map[string]int{}
	defs := &cfg.Email.Defaults
	for _, c := range d.Children {
		const prefix = "email: "
		if !slices.Contains(takes, c.Name) {
			return unknownDirective(c, prefix, "email", takes)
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
		case "to":
			list, err := addressArgs(c, allArgs(c), prefix, "to")
			if err != nil {
				return err
			}
			defs.To = list
		case "from":
			if err := maxArgs(c, 1, prefix, "from takes one address"); err != nil {
				return err
			}
			from, err := oneAddress(c, 0, prefix)
			if err != nil {
				return err
			}
			defs.From = from
		case "subject", "body":
			if err := maxArgs(c, 1, prefix, c.Name+" takes one string; put it in quotes"); err != nil {
				return err
			}
			v, err := value(c, 0, prefix)
			if err != nil {
				return err
			}
			if c.Name == "subject" {
				defs.Subject = v
			} else {
				defs.Body = v
			}
		}
	}
	return nil
}

// readPF reads the pf { ... } block: pfctl and defaults for pf actions.
func (cfg *BandConfig) readPF(d *Directive) error {
	if err := needBlock(d, "", "pf { bantime 1h; }"); err != nil {
		return err
	}
	if err := maxArgs(d, 0, "", "write pf { ... }"); err != nil {
		return err
	}
	takes := []string{"pfctl", "proto", "kill_states", "bantime"}
	seen := map[string]int{}
	defs := &cfg.PF.Defaults
	for _, c := range d.Children {
		const prefix = "pf: "
		if !slices.Contains(takes, c.Name) {
			return unknownDirective(c, prefix, "pf", takes)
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
		if err := maxArgs(c, 1, prefix, c.Name+" takes one value"); err != nil {
			return err
		}
		var err error
		switch c.Name {
		case "pfctl":
			var p string
			if p, err = value(c, 0, prefix); err == nil && !filepath.IsAbs(p) {
				err = argErr(c, 0, "%spfctl must be an absolute path", prefix)
			}
			cfg.PF.Pfctl = p
		case "proto":
			defs.Proto, err = protoArg(c, 0, prefix)
		case "kill_states":
			var b bool
			if b, err = boolArg(c, 0, prefix, "kill_states"); err == nil {
				defs.KillStates = &b
			}
		case "bantime":
			defs.Bantime, defs.BantimeDuration, err = durationArg(c, 0, prefix, "bantime")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// finish fills in defaults once every directive has been read.
func (cfg *BandConfig) finish() error {
	if cfg.Database.Path == "" {
		cfg.Database.Path = defaultDatabasePath
	}
	if cfg.Database.Retention == "" {
		cfg.Database.Retention = defaultRetention
	}
	d, err := ParseDuration(cfg.Database.Retention)
	if err != nil {
		return fmt.Errorf("retention: %w", err)
	}
	cfg.Database.RetentionDuration = d

	if cfg.MTA.Path == "" {
		cfg.MTA.Path = defaultMTAPath
	}
	if cfg.PF.Pfctl == "" {
		cfg.PF.Pfctl = defaultPfctlPath
	}

	mailDefs := &cfg.Email.Defaults
	if mailDefs.Subject == "" {
		mailDefs.Subject = builtinEmailSubject
	}
	if mailDefs.Body == "" {
		mailDefs.Body = builtinEmailBody
	}
	if cfg.PF.Defaults.Proto == "" {
		cfg.PF.Defaults.Proto = ProtoTCP
	}

	if err := cfg.Bans.setup(); err != nil {
		return err
	}
	for _, u := range cfg.Users {
		if strings.EqualFold(u.Secret, "changeme") {
			warnf("user %q still has the placeholder secret %q; change it in band.conf", u.Name, u.Secret)
		}
	}
	if len(cfg.Users) == 0 {
		warnf("band.conf has no users, so the API refuses every request and the bans, ban and unban commands cannot work")
	}
	return nil
}

// warnf logs a configuration warning.
func warnf(format string, a ...any) {
	log.Printf("config: warning: "+format, a...)
}
