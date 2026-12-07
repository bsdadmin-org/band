package config

import (
	"fmt"
	"sort"
	"strings"
)

// OverrideTemplate returns an override block for a rule that sets every part
// an override can change to the value the rule has now, for the commented
// examples in rules.local:
//
//	override ssh-bad-users {
//	    log    authlog;
//	    var    bad-users 'honeypot-user';
//	    rate   2 in 10m;
//	    action block-ssh bantime 1h;
//	    action log;
//	}
//
// A repeat line is only given when the rule sets its own repeat; other
// rules use band.conf's. A bantime taken from pf { bantime } in band.conf is
// left out, so the block does not pin it.
func (cfg *Config) OverrideTemplate(name string) []string {
	rule, ok := cfg.Rules.Rules[name]
	if !ok {
		return nil
	}
	out := []string{"override " + name + " {", "    log    " + rule.Log + ";"}

	// One var line per variable. A variable used by several filters with
	// different values (not the case in the shipped rules) is set to one
	// value by an override, so say so.
	values := map[string][]string{}
	var names []string
	for _, ref := range rule.Filters {
		for v, val := range ref.Vars {
			if _, seen := values[v]; !seen {
				names = append(names, v)
			}
			if !containsString(values[v], val) {
				values[v] = append(values[v], val)
			}
		}
	}
	sort.Strings(names)
	for _, v := range names {
		line := "    var    " + v + " " + quoteValue(values[v][0]) + ";"
		if len(values[v]) > 1 {
			line += "   # the rule's filters use different values; an override sets them all to one"
		}
		out = append(out, line)
	}

	out = append(out, fmt.Sprintf("    rate   %d in %s;", rule.Rate.Limit, rule.Rate.Window))
	for _, a := range rule.Actions {
		line := "    action " + a.Name
		if a.Bantime != "" && !a.BantimeFromDefault {
			line += " bantime " + a.Bantime
		}
		out = append(out, line+";")
	}
	if r := rule.Repeat; r.IsSet() {
		line := "    repeat"
		if r.Factor != 0 {
			line += fmt.Sprintf(" factor %d", r.Factor)
		}
		if r.Lookback != "" {
			line += " lookback " + r.Lookback
		}
		if r.Max != "" {
			line += " max " + r.Max
		}
		out = append(out, line+";")
	}
	return append(out, "}")
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// CommentOut puts "#" in front of each line, as in the sample rules.local.
func CommentOut(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = "#" + strings.TrimRight(l, " ")
	}
	return out
}
