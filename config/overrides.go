package config

import (
	"fmt"
	"slices"
	"sort"
)

// RuleOverride is one override block in rules.local. It changes a rule
// defined in rules.d/ without editing that file, so the shipped rule files
// can be replaced on upgrade while these settings stay.
//
//	override mail-bad-users {
//	    var    bad-users 'root|admin\d*';
//	    rate   3 in 10m;
//	    action block-mail bantime 48h;
//	    action email-alert;
//	    log    maillog;
//	}
//
// Only the parts given are changed:
//
//	var     sets the variable on every filter in the rule that takes it
//	rate    replaces the rule's limit and window
//	action  the action lines together replace the rule's whole list
//	log     reads a different entry from logs.conf
//	repeat  factor, lookback and/or max for repeat offenders; one left out
//	        keeps the rule's value (or band.conf's)
type RuleOverride struct {
	Log     string
	Vars    map[string]string
	Rate    *RateConfig     // nil: unchanged
	Actions []RuleActionRef // nil: unchanged
	Repeat  RuleRepeat
}

// overrideTakes are the directives an override block accepts.
var overrideTakes = []string{"log", "var", "rate", "action", "repeat"}

func readOverride(d *Directive, prefix string) (RuleOverride, error) {
	var o RuleOverride
	seen := map[string]int{}
	varLines := map[string]int{}
	for _, c := range d.Children {
		if !slices.Contains(overrideTakes, c.Name) {
			return o, errAt(c.Line, "%sunknown directive %q; %s", prefix, c.Name, overrideHint(c))
		}
		if err := noBlock(c, prefix); err != nil {
			return o, err
		}
		switch c.Name {
		case "log", "rate", "repeat":
			if err := once(seen, c, prefix); err != nil {
				return o, err
			}
		}
		var err error
		switch c.Name {
		case "log":
			o.Log, err = logArg(c, prefix)
		case "var":
			const usage = "var takes a name and a value, e.g. var bad-users 'root|admin';"
			if err := minArgs(c, 2, prefix, usage); err != nil {
				return o, err
			}
			if err := maxArgs(c, 2, prefix, usage); err != nil {
				return o, err
			}
			name, err := word(c, 0, prefix, "a variable name")
			if err != nil {
				return o, err
			}
			if first, dup := varLines[name]; dup {
				return o, errAt(c.Line, "%svariable %s is already set at line %d", prefix, name, first)
			}
			varLines[name] = c.Line
			v, err := value(c, 1, prefix)
			if err != nil {
				return o, err
			}
			if o.Vars == nil {
				o.Vars = map[string]string{}
			}
			o.Vars[name] = v
		case "rate":
			var r RateConfig
			if r, err = rateArgs(c, prefix); err == nil {
				o.Rate = &r
			}
		case "action":
			var a RuleActionRef
			if a, err = actionArgs(c, prefix); err == nil {
				o.Actions = append(o.Actions, a)
			}
		case "repeat":
			o.Repeat, err = repeatArgs(c, 0, prefix)
		}
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

// overrideHint explains an unknown directive in an override, in the terms of
// the usual mistakes.
func overrideHint(c *Directive) string {
	v := ""
	if len(c.Args) > 0 {
		v = c.Args[0].Raw
	}
	or := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	switch c.Name {
	case "filter", "filters":
		return "an override does not name filters: write var bad-users '...'; " +
			"and the variable is set on every filter in the rule that takes it"
	case "limit":
		return "write rate " + or(v, "N") + " in DURATION;"
	case "window":
		return "write rate N in " + or(v, "DURATION") + ";"
	case "factor", "lookback", "max":
		return "write repeat " + c.Name + " " + or(v, "VALUE") + ";"
	case "bantime":
		return "a bantime belongs to an action: action NAME bantime " + or(v, "1h") + ";"
	}
	return "an override takes " + andList(overrideTakes)
}

// applyOverrides applies rules.local's overrides to the rules. It runs before
// the rules are validated, so the result is checked like any other rule.
func (cfg *Config) applyOverrides(local *rulesLocal) error {
	if local == nil {
		return nil
	}

	names := make([]string, 0, len(local.Override))
	for name := range local.Override {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		rule, ok := cfg.Rules.Rules[name]
		if !ok {
			return fmt.Errorf("override %q: rule %q is not defined in %s/*.conf", name, name, RulesDir)
		}
		if err := cfg.applyOverride(&rule, local.Override[name]); err != nil {
			return fmt.Errorf("override %q: %w", name, err)
		}
		cfg.Rules.Rules[name] = rule
	}
	return nil
}

func (cfg *Config) applyOverride(rule *RuleEntry, o RuleOverride) error {
	if o.Log != "" {
		rule.Log = o.Log
		rule.Overridden = append(rule.Overridden, "log")
	}

	// Each variable goes to every filter in the rule that declares it. The
	// filters' Vars maps are copied first, so no other rule can see the change.
	varNames := make([]string, 0, len(o.Vars))
	for v := range o.Vars {
		varNames = append(varNames, v)
	}
	sort.Strings(varNames)

	filters := make([]RuleFilterRef, len(rule.Filters))
	for i, ref := range rule.Filters {
		vars := make(map[string]string, len(ref.Vars))
		for k, v := range ref.Vars {
			vars[k] = v
		}
		filters[i] = RuleFilterRef{Name: ref.Name, Vars: vars}
	}
	for _, v := range varNames {
		used := false
		for i, ref := range filters {
			if declares(cfg.Filters.Filters[ref.Name], v) {
				filters[i].Vars[v] = o.Vars[v]
				used = true
			}
		}
		if !used {
			return fmt.Errorf("var %s: no filter in the rule takes this variable", v)
		}
		rule.Overridden = append(rule.Overridden, "var "+v)
	}
	rule.Filters = filters

	if o.Rate != nil {
		rule.Rate = *o.Rate
		rule.Overridden = append(rule.Overridden, "rate")
	}

	if o.Actions != nil {
		// A fresh slice: validation fills in each action's parsed bantime.
		rule.Actions = append([]RuleActionRef(nil), o.Actions...)
		rule.Overridden = append(rule.Overridden, "action")
	}

	if o.Repeat.IsSet() {
		if o.Repeat.Factor != 0 {
			rule.Repeat.Factor = o.Repeat.Factor
		}
		if o.Repeat.Lookback != "" {
			rule.Repeat.Lookback = o.Repeat.Lookback
		}
		if o.Repeat.Max != "" {
			rule.Repeat.Max = o.Repeat.Max
		}
		rule.Overridden = append(rule.Overridden, "repeat")
	}
	return nil
}

// declares reports whether a filter takes the named variable.
func declares(f FilterEntry, v string) bool {
	for _, d := range f.Vars {
		if d == v {
			return true
		}
	}
	return false
}

// IsOverridden reports whether a part of the rule ("log", "rate", "action",
// "repeat" or "var NAME") was set in rules.local.
func (r RuleEntry) IsOverridden(part string) bool {
	for _, p := range r.Overridden {
		if p == part {
			return true
		}
	}
	return false
}
