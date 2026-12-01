package config

import (
	"fmt"
	"slices"
	"sort"
	"time"
)

// RulesConfig holds every rule defined in rules.d/*.conf,
// and which of them rules.local enables.
type RulesConfig struct {
	Rules map[string]RuleEntry

	Enabled  map[string]bool // rules that run
	HasLocal bool            // rules.local exists
}

// Names returns the rule names in sorted order, so startup logging and
// rule evaluation order are the same on every run.
func (r RulesConfig) Names() []string {
	names := make([]string, 0, len(r.Rules))
	for name := range r.Rules {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RuleEntry links a log file to one or more filters and one or more actions,
// rate limited per source IP.
type RuleEntry struct {
	Log     string
	Filters []RuleFilterRef
	Rate    RateConfig
	Actions []RuleActionRef

	// Repeat changes bans.repeat from band.conf for this rule's bans; parts
	// left out keep band.conf's values. RepeatEffective is the result,
	// filled in during validation.
	Repeat          RuleRepeat
	RepeatEffective RepeatConfig

	Source     string   // file the rule is defined in, relative to the config dir
	Line       int      // line the rule starts on
	Overridden []string // parts changed by rules.local, e.g. "rate" or "var bad-users"
}

// RuleFilterRef references a named filter and supplies values for its
// {placeholder} variables. Values are raw regex fragments.
type RuleFilterRef struct {
	Name string
	Vars map[string]string
}

// RuleActionRef references a named action. Bantime (exec actions only) is how
// long the source IP stays banned before the action's unban command runs.
type RuleActionRef struct {
	Name            string
	Bantime         string
	BantimeDuration time.Duration // parsed during validation

	// BantimeFromDefault is true when Bantime came from pf { bantime } in
	// band.conf rather than from the rule.
	BantimeFromDefault bool
}

// RuleRepeat is a rule's own repeat-offender setting. Zero values keep
// repeat from band.conf. factor 1 turns longer bans off for the rule.
type RuleRepeat struct {
	Factor   int
	Lookback string
	Max      string
}

// IsSet reports whether the rule sets any part of repeat.
func (r RuleRepeat) IsSet() bool {
	return r.Factor != 0 || r.Lookback != "" || r.Max != ""
}

// apply returns base with the parts r sets replaced.
func (r RuleRepeat) apply(base RepeatConfig) (RepeatConfig, error) {
	if r.Factor != 0 {
		if r.Factor < 1 || r.Factor > 100 {
			return base, fmt.Errorf("repeat factor must be a whole number from 1 to 100")
		}
		base.Factor = r.Factor
	}
	if r.Lookback != "" {
		d, err := ParseDuration(r.Lookback)
		if err != nil {
			return base, fmt.Errorf("repeat lookback: %w", err)
		}
		base.Lookback, base.LookbackDuration = r.Lookback, d
	}
	if r.Max != "" {
		d, err := ParseDuration(r.Max)
		if err != nil {
			return base, fmt.Errorf("repeat max: %w", err)
		}
		base.Max, base.MaxDuration = r.Max, d
	}
	return base, nil
}

// RateConfig defines the rate limit for a rule: the actions trigger when one
// source IP produces Limit matches within Window.
type RateConfig struct {
	Limit          int
	Window         string        // e.g. "60", "60s", "5m", "1h", "2d"
	WindowDuration time.Duration // parsed at load time
}

// ruleTakes are the directives a rule block accepts.
var ruleTakes = []string{"log", "filter", "rate", "action", "repeat"}

// loadRulesConfig reads one rules.d file:
//
//	rule NAME {
//	    log     LOG;
//	    filter  FILTER [VAR='VALUE' ...];
//	    rate    N in DURATION;
//	    action  ACTION [bantime DURATION];
//	    repeat  [factor N] [lookback D] [max D];
//	}
func loadRulesConfig(path string) (RulesConfig, error) {
	cfg := RulesConfig{Rules: map[string]RuleEntry{}}
	dirs, err := readDirectives(path)
	if err != nil {
		return cfg, err
	}
	for _, d := range dirs {
		if d.Name != "rule" {
			return cfg, errAt(d.Line, "unknown directive %q; a rules file takes rule, e.g. rule name { ... }", d.Name)
		}
		if err := minArgs(d, 1, "", "rule needs a name, e.g. rule ssh-bad-users { ... }"); err != nil {
			return cfg, err
		}
		name, err := word(d, 0, "", "a rule name")
		if err != nil {
			return cfg, err
		}
		prefix := fmt.Sprintf("rule %q: ", name)
		if err := maxArgs(d, 1, prefix, "write rule "+name+" { ... }"); err != nil {
			return cfg, err
		}
		if name == ManualRule {
			return cfg, errAt(d.Line, "rule name %q is reserved for bans made by hand; choose another name", ManualRule)
		}
		if err := needBlock(d, prefix, "rule "+name+" { ... }"); err != nil {
			return cfg, err
		}
		if prev, dup := cfg.Rules[name]; dup {
			return cfg, errAt(d.Line, "rule %q already defined at line %d", name, prev.Line)
		}
		rule, err := readRule(d, prefix)
		if err != nil {
			return cfg, err
		}
		rule.Line = d.Line
		cfg.Rules[name] = rule
	}
	return cfg, nil
}

func readRule(d *Directive, prefix string) (RuleEntry, error) {
	var r RuleEntry
	seen := map[string]int{}
	for _, c := range d.Children {
		if !slices.Contains(ruleTakes, c.Name) {
			return r, unknownDirective(c, prefix, "a rule", ruleTakes)
		}
		if err := noBlock(c, prefix); err != nil {
			return r, err
		}
		switch c.Name {
		case "log", "rate", "repeat":
			if err := once(seen, c, prefix); err != nil {
				return r, err
			}
		}
		var err error
		switch c.Name {
		case "log":
			r.Log, err = logArg(c, prefix)
		case "filter":
			var f RuleFilterRef
			if f, err = filterArgs(c, prefix); err == nil {
				r.Filters = append(r.Filters, f)
			}
		case "rate":
			r.Rate, err = rateArgs(c, prefix)
		case "action":
			var a RuleActionRef
			if a, err = actionArgs(c, prefix); err == nil {
				r.Actions = append(r.Actions, a)
			}
		case "repeat":
			r.Repeat, err = repeatArgs(c, 0, prefix)
		}
		if err != nil {
			return r, err
		}
	}
	switch {
	case r.Log == "":
		return r, errAt(d.Line, "%shas no log; add log NAME;", prefix)
	case len(r.Filters) == 0:
		return r, errAt(d.Line, "%shas no filter; add filter NAME;", prefix)
	case r.Rate.Limit == 0:
		return r, errAt(d.Line, "%shas no rate; add rate N in DURATION;", prefix)
	case len(r.Actions) == 0:
		return r, errAt(d.Line, "%shas no action; add action NAME;", prefix)
	}
	return r, nil
}

// logArg reads "log NAME".
func logArg(d *Directive, prefix string) (string, error) {
	if err := minArgs(d, 1, prefix, "log needs a log name from logs.conf"); err != nil {
		return "", err
	}
	if err := maxArgs(d, 1, prefix, "log takes one log name"); err != nil {
		return "", err
	}
	return word(d, 0, prefix, "a log name")
}

// filterArgs reads "filter NAME [VAR='VALUE' ...]".
func filterArgs(d *Directive, prefix string) (RuleFilterRef, error) {
	var f RuleFilterRef
	if err := minArgs(d, 1, prefix, "filter needs a filter name, e.g. filter ssh-bad-user bad-users='root';"); err != nil {
		return f, err
	}
	name, err := word(d, 0, prefix, "a filter name")
	if err != nil {
		return f, err
	}
	f.Name = name
	for i := 1; i < len(d.Args); i++ {
		a := d.Args[i]
		if a.Kind != ArgAssign {
			return f, argErr(d, i, "%sfilter %q: expected name=value, found %s", prefix, name, a.Raw)
		}
		if _, dup := f.Vars[a.Text]; dup {
			return f, argErr(d, i, "%sfilter %q: variable %s is given twice", prefix, name, a.Text)
		}
		if f.Vars == nil {
			f.Vars = map[string]string{}
		}
		f.Vars[a.Text] = a.Value
	}
	return f, nil
}
