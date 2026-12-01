package config

import (
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Action types.
const (
	ActionTypeLog   = "log"
	ActionTypeEmail = "email"
	ActionTypePF    = "pf"
	ActionTypeExec  = "exec"
)

// BuiltinLogAction is the log action every configuration has, whether or
// not actions.conf defines it.
const BuiltinLogAction = "log"

// pf protocol choices.
const (
	ProtoTCP    = "tcp"
	ProtoUDP    = "udp"
	ProtoTCPUDP = "tcp/udp"
)

// ActionsConfig holds the contents of actions.conf.
type ActionsConfig struct {
	Actions map[string]ActionEntry
}

// ActionEntry defines a named action that a rule can trigger.
//
//	log:   writes the violation to band's log. No other fields.
//
//	email: sends a message through the MTA. Subject and Body are templates.
//	       Any field left out comes from email.defaults in band.conf;
//	       Subject and Body also have built-in defaults.
//
//	pf:    blocks the source IP with pf. Each pf action has its own anchor
//	       (band/<action name>) holding a table of banned addresses and one
//	       block rule built from Ports and Proto:
//	         Ports       optional; omit to block all traffic from the IP
//	         Proto       tcp (default when ports are set), udp, or tcp/udp
//	         KillStates  drop the IP's existing connections when it is
//	                     banned, and again when band restores the ban at
//	                     startup; default true (see ShouldKillStates)
//	       Rules must give a pf action a bantime.
//
//	exec:  runs Cmd when triggered and Unban when the ban expires.
//	       Both are templates. Each whitespace-separated word of the
//	       template becomes one argument, and values substituted into a word
//	       never split it, so log data cannot inject extra arguments.
//	       Flush (optional) removes every ban the action has applied.
//
// The database is the source of truth for bans. When band stops, it removes
// every block it applied. When band starts, it rebuilds them from the
// database, so blocks always match the database.
type ActionEntry struct {
	Type string

	// email
	To      string // recipient address
	From    string // optional sender address
	Subject string // subject template
	Body    string // body template

	// pf
	Ports      []PortRange
	Proto      string
	KillStates *bool

	// exec
	Cmd   string // command template run on violation
	Unban string // command template run when a ban expires
	Flush string // command run at start and stop to remove all bans
}

// ShouldKillStates reports whether a pf action drops a banned IP's existing
// connections. It is true unless kill_states is set to false, on the action
// or in pf.defaults.
//
// pf passes packets that belong to an existing connection (a state) before
// it checks any rule, so without this a banned IP keeps whatever
// connections it already has: a UDP state lasts as long as packets keep
// arriving, and one TCP connection can carry many login attempts (sshd,
// SMTP AUTH, IMAP). pf can only drop all of an IP's connections, not those
// on particular ports, so a ban also cuts the IP's other connections; for an
// address that is being banned, that is rarely a loss.
func (a ActionEntry) ShouldKillStates() bool {
	if a.KillStates != nil {
		return *a.KillStates
	}
	return true
}

// PortRange is one entry in a pf action's ports list: a single port (25) or
// an inclusive range written "low-high" ("8000-8100").
type PortRange struct {
	Low, High int
}

// ParsePortRange parses "25" or "8000-8100".
func ParsePortRange(s string) (PortRange, error) {
	lowStr, highStr, isRange := strings.Cut(strings.TrimSpace(s), "-")
	low, err := parsePort(lowStr)
	if err != nil && !isRange {
		return PortRange{}, fmt.Errorf("%q is not a port from 1 to 65535", s)
	}
	high := low
	if isRange {
		if high, err = parsePort(highStr); err != nil || low == 0 {
			return PortRange{}, fmt.Errorf("%q is not a port range like 5060-5061 with ports from 1 to 65535", s)
		}
		if high < low {
			return PortRange{}, fmt.Errorf("port range %q runs backwards; write %d-%d", s, high, low)
		}
	}
	return PortRange{Low: low, High: high}, nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil || !isDigits(s) || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port out of range")
	}
	return n, nil
}

// String returns the port in pf syntax: "25" or "8000:8100" (inclusive).
func (p PortRange) String() string {
	if p.Low == p.High {
		return strconv.Itoa(p.Low)
	}
	return fmt.Sprintf("%d:%d", p.Low, p.High)
}

// pf anchor names come from action names, so keep them to safe characters.
var pfActionName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// actionTypes are the directives actions.conf accepts, one per action type.
var actionTypes = []string{ActionTypePF, ActionTypeEmail, ActionTypeExec, ActionTypeLog}

func loadActionsConfig(path string) (ActionsConfig, error) {
	cfg := ActionsConfig{Actions: map[string]ActionEntry{}}
	dirs, err := readDirectives(path)
	if err != nil {
		return cfg, err
	}
	lines := map[string]int{}
	for _, d := range dirs {
		if !slices.Contains(actionTypes, d.Name) {
			return cfg, unknownDirective(d, "", "actions.conf", actionTypes)
		}
		if err := noBlock(d, ""); err != nil {
			return cfg, err
		}
		if err := minArgs(d, 1, "", fmt.Sprintf("%s needs an action name, e.g. %s my-action;", d.Name, d.Name)); err != nil {
			return cfg, err
		}
		name, err := word(d, 0, "", "an action name")
		if err != nil {
			return cfg, err
		}
		if first, dup := lines[name]; dup {
			return cfg, errAt(d.Line, "action %q already defined at line %d", name, first)
		}
		lines[name] = d.Line
		a, err := readAction(d, name)
		if err != nil {
			return cfg, err
		}
		cfg.Actions[name] = a
	}

	if len(cfg.Actions) == 0 {
		return cfg, fmt.Errorf("defines no actions; add at least one, e.g. pf block-all;")
	}
	// "log" always exists; a definition here wins.
	if _, ok := cfg.Actions[BuiltinLogAction]; !ok {
		cfg.Actions[BuiltinLogAction] = ActionEntry{Type: ActionTypeLog}
	}
	return cfg, nil
}

// readAction reads one action line: TYPE NAME keyword settings.
func readAction(d *Directive, name string) (ActionEntry, error) {
	a := ActionEntry{Type: d.Name}
	prefix := fmt.Sprintf("%s %q: ", d.Name, name)
	switch d.Name {
	case ActionTypeLog:
		return a, maxArgs(d, 1, prefix, "a log action takes no settings")

	case ActionTypePF:
		if !pfActionName.MatchString(name) {
			return a, argErr(d, 0, "pf action %q: the name may use only letters, digits, - and _", name)
		}
		kw, err := keywords(d, 1, prefix, "pf",
			keywordSpec{name: "ports", multi: true}, keywordSpec{name: "proto"}, keywordSpec{name: "kill_states"})
		if err != nil {
			return a, err
		}
		for _, i := range kw["ports"] {
			v, err := value(d, i, prefix)
			if err != nil {
				return a, err
			}
			p, err := ParsePortRange(v)
			if err != nil {
				return a, argErr(d, i, "%s%v", prefix, err)
			}
			a.Ports = append(a.Ports, p)
		}
		if idx, ok := kw["proto"]; ok {
			if a.Proto, err = protoArg(d, idx[0], prefix); err != nil {
				return a, err
			}
		}
		if idx, ok := kw["kill_states"]; ok {
			b, err := boolArg(d, idx[0], prefix, "kill_states")
			if err != nil {
				return a, err
			}
			a.KillStates = &b
		}

	case ActionTypeEmail:
		kw, err := keywords(d, 1, prefix, "email",
			keywordSpec{name: "to", multi: true}, keywordSpec{name: "from"},
			keywordSpec{name: "subject"}, keywordSpec{name: "body"})
		if err != nil {
			return a, err
		}
		if idx, ok := kw["to"]; ok {
			if a.To, err = addressArgs(d, idx, prefix, "to"); err != nil {
				return a, err
			}
		}
		if idx, ok := kw["from"]; ok {
			if a.From, err = oneAddress(d, idx[0], prefix); err != nil {
				return a, err
			}
		}
		if idx, ok := kw["subject"]; ok {
			if a.Subject, err = value(d, idx[0], prefix); err != nil {
				return a, err
			}
		}
		if idx, ok := kw["body"]; ok {
			if a.Body, err = value(d, idx[0], prefix); err != nil {
				return a, err
			}
		}

	case ActionTypeExec:
		kw, err := keywords(d, 1, prefix, "exec",
			keywordSpec{name: "cmd"}, keywordSpec{name: "unban"}, keywordSpec{name: "flush"})
		if err != nil {
			return a, err
		}
		if _, ok := kw["cmd"]; !ok {
			return a, errAt(d.Line, `%sneeds cmd, e.g. exec %s cmd "/usr/local/bin/notify {ip}";`, prefix, name)
		}
		for _, f := range []struct {
			kw  string
			dst *string
		}{{"cmd", &a.Cmd}, {"unban", &a.Unban}, {"flush", &a.Flush}} {
			idx, ok := kw[f.kw]
			if !ok {
				continue
			}
			v, err := value(d, idx[0], prefix)
			if err != nil {
				return a, err
			}
			words := strings.Fields(v)
			if len(words) == 0 {
				return a, argErr(d, idx[0], "%s%s is empty", prefix, f.kw)
			}
			if !strings.HasPrefix(words[0], "/") {
				return a, argErr(d, idx[0], "%s%s must start with an absolute path, e.g. /usr/local/bin/notify", prefix, f.kw)
			}
			*f.dst = v
		}
	}
	return a, nil
}

// allArgs returns the indexes of every argument.
func allArgs(d *Directive) []int {
	idx := make([]int, len(d.Args))
	for i := range idx {
		idx[i] = i
	}
	return idx
}

// addressArgs reads one or more addresses, separated by spaces or commas,
// into one comma-separated list.
func addressArgs(d *Directive, idx []int, prefix, what string) (string, error) {
	var list []string
	for _, i := range idx {
		v, err := value(d, i, prefix)
		if err != nil {
			return "", err
		}
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if _, err := mail.ParseAddress(part); err != nil {
				return "", argErr(d, i, "%s%s: %q is not a valid email address", prefix, what, part)
			}
			list = append(list, part)
		}
	}
	if len(list) == 0 {
		return "", errAt(d.Line, "%s%s needs an address", prefix, what)
	}
	return strings.Join(list, ", "), nil
}

// oneAddress reads a single address.
func oneAddress(d *Directive, i int, prefix string) (string, error) {
	v, err := value(d, i, prefix)
	if err != nil {
		return "", err
	}
	if strings.Contains(v, ",") {
		return "", argErr(d, i, "%sfrom takes one address", prefix)
	}
	if _, err := mail.ParseAddress(v); err != nil {
		return "", argErr(d, i, "%sfrom: %q is not a valid email address", prefix, v)
	}
	return v, nil
}
