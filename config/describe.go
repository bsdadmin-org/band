package config

import (
	"fmt"
	"sort"
	"strings"
)

// DescribeRule returns the settings a rule runs with, after any overrides
// from rules.local, for "band -t". The rule is printed in the rules syntax,
// so it could be pasted into a rules file, with a comment on each line
// saying where its values came from when that is not the rule itself:
//
//	rule ssh-bad-users {                                   # rules.d/sshd.conf
//	    log     authlog;                                   # /var/log/auth.log
//	    filter  ssh-bad-user bad-users='admin\d*|test\d*'; # rules.local
//	    rate    2 in 10m;
//	    repeat  factor 2 lookback 30d max 30d;             # band.conf
//	    action  block-ssh bantime 24h;
//	    action  log;
//	}
func (cfg *Config) DescribeRule(name string) []string {
	rule, ok := cfg.Rules.Rules[name]
	if !ok {
		return []string{name + ": no such rule"}
	}

	type line struct{ code, comment string }
	var lines []line
	add := func(code string, comments ...string) {
		var cs []string
		for _, c := range comments {
			if c != "" {
				cs = append(cs, c)
			}
		}
		lines = append(lines, line{code, strings.Join(cs, ", ")})
	}
	local := func(part string) string {
		if rule.IsOverridden(part) {
			return RulesLocalFile
		}
		return ""
	}

	add("rule "+name+" {", rule.Source)
	add("    log     "+rule.Log+";", cfg.Logs.Logs[rule.Log].Describe(), local("log"))

	for _, ref := range rule.Filters {
		code := "    filter  " + ref.Name
		vars := make([]string, 0, len(ref.Vars))
		for v := range ref.Vars {
			vars = append(vars, v)
		}
		sort.Strings(vars)
		fromLocal := ""
		for _, v := range vars {
			code += " " + v + "=" + quoteValue(ref.Vars[v])
			if rule.IsOverridden("var " + v) {
				fromLocal = RulesLocalFile
			}
		}
		add(code+";", fromLocal)
	}

	add(fmt.Sprintf("    rate    %d in %s;", rule.Rate.Limit, rule.Rate.Window), local("rate"))

	r := rule.RepeatEffective
	fromBand := ""
	if rule.Repeat.Factor == 0 || rule.Repeat.Lookback == "" || rule.Repeat.Max == "" {
		fromBand = "band.conf"
	}
	off := ""
	if r.Factor <= 1 {
		off = "off"
	}
	add(fmt.Sprintf("    repeat  factor %d lookback %s max %s;", r.Factor, r.Lookback, r.Max),
		fromBand, local("repeat"), off)

	for _, a := range rule.Actions {
		code := "    action  " + a.Name
		if a.Bantime != "" {
			code += " bantime " + a.Bantime
		}
		fromBand := ""
		if a.BantimeFromDefault {
			fromBand = "band.conf"
		}
		add(code+";", local("action"), fromBand)
	}
	add("}")

	width := 0
	for _, l := range lines {
		if l.comment != "" && len(l.code) > width {
			width = len(l.code)
		}
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		if l.comment == "" {
			out[i] = l.code
		} else {
			out[i] = l.code + strings.Repeat(" ", width-len(l.code)+3) + "# " + l.comment
		}
	}
	return out
}

// quoteValue writes a value back in configuration syntax: 'literal' unless it
// contains a single quote, then "quoted".
func quoteValue(s string) string {
	if !strings.Contains(s, "'") {
		return "'" + s + "'"
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
