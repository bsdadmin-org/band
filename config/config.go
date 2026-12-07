// Package config loads and validates all band configuration files.
//
// These files are read from the config directory (by default
// /usr/local/etc/band), all in the directive syntax of directive.go:
//
//	band.conf      global settings: listen, database, MTA, email, pf,
//	               ignore list, repeat offenders, peers, users
//	logs.conf      named log files to watch (paths may contain wildcards)
//	actions.conf   library of named actions (log, email, pf, exec)
//	filters.d/     library of named regex filters, one file per program
//	rules.d/       rules linking a log to filters, a rate limit and actions,
//	               one file per program
//	rules.local    the rules band runs, and changes to shipped rules
//
// filters.d and rules.d hold *.conf files, read in alphabetical order;
// anything else in them (README, *.sample, editor backups) is ignored. A
// filter or rule name may be defined only once across all of these files.
//
// Only rules enabled in rules.local run. Without a rules.local, every rule
// runs. rules.local can also override a shipped rule's variables, rate,
// actions, log and repeat settings (see overrides.go), so the shipped files
// never need editing and can be replaced on upgrade.
//
// Every file is checked strictly: an unknown directive or keyword (for
// example a misspelled "bantme") is a load error naming the file, the line
// and what is allowed there. After each file is read, cross-references
// between files are validated so that a broken configuration is caught at
// startup instead of at runtime. Rules that are not enabled are validated
// too.
package config

import (
	"fmt"
	"log"
	"path/filepath"
)

// DefaultDir is the standard location for third-party config on FreeBSD.
const DefaultDir = "/usr/local/etc/band"

// Config holds the fully loaded and validated configuration for band.
type Config struct {
	Dir     string
	Band    BandConfig
	Logs    LogsConfig
	Filters FiltersConfig
	Actions ActionsConfig
	Rules   RulesConfig
}

// Load reads the config files from dir and validates them.
// Pass an empty string to use DefaultDir.
func Load(dir string) (*Config, error) {
	if dir == "" {
		dir = DefaultDir
	}

	cfg := &Config{Dir: dir}

	steps := []struct {
		file string
		load func(string) error
	}{
		{"band.conf", func(p string) (err error) { cfg.Band, err = loadBandConfig(p); return }},
		{PeersFile, func(p string) error { return loadPeersConfig(p, &cfg.Band) }},
		{"logs.conf", func(p string) (err error) { cfg.Logs, err = loadLogsConfig(p); return }},
		{"actions.conf", func(p string) (err error) { cfg.Actions, err = loadActionsConfig(p); return }},
	}
	for _, step := range steps {
		if err := step.load(filepath.Join(dir, step.file)); err != nil {
			return nil, fmt.Errorf("%s: %w", step.file, err)
		}
	}

	var err error
	if cfg.Filters, err = loadAllFilters(dir); err != nil {
		return nil, err
	}
	if cfg.Rules, err = loadAllRules(dir); err != nil {
		return nil, err
	}

	// rules.local: apply its overrides before validation, so the rules are
	// checked as they will actually run.
	local, err := readRulesLocal(filepath.Join(dir, RulesLocalFile), cfg.Rules.Rules)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", RulesLocalFile, err)
	}
	if err := cfg.applyOverrides(local); err != nil {
		return nil, fmt.Errorf("%s: %w", RulesLocalFile, err)
	}

	// Fill in values that actions leave to band.conf's defaults, then check
	// every rule's references.
	cfg.applyPFDefaults()
	if err := cfg.applyEmailDefaults(); err != nil {
		return nil, err
	}
	// Which rules run is known before validation: a rule that is not
	// enabled may read a log that logs.conf does not have yet.
	if err := cfg.Rules.setEnabled(local); err != nil {
		return nil, fmt.Errorf("%s: %w", RulesLocalFile, err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := cfg.validatePeers(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// applyPFDefaults fills in proto and kill_states on pf actions that do not
// set them, from the pf block in band.conf.
func (cfg *Config) applyPFDefaults() {
	defs := cfg.Band.PF.Defaults
	for name, a := range cfg.Actions.Actions {
		if a.Type != ActionTypePF {
			continue
		}
		if a.Proto == "" && len(a.Ports) > 0 {
			a.Proto = defs.Proto
		}
		if a.KillStates == nil && defs.KillStates != nil {
			v := *defs.KillStates
			a.KillStates = &v
		}
		cfg.Actions.Actions[name] = a
	}
}

// applyEmailDefaults fills in to, from, subject and body on email actions
// that do not set them, from the email block in band.conf.
func (cfg *Config) applyEmailDefaults() error {
	defs := cfg.Band.Email.Defaults
	for name, a := range cfg.Actions.Actions {
		if a.Type != ActionTypeEmail {
			continue
		}
		if a.To == "" {
			a.To = defs.To
		}
		if a.From == "" {
			a.From = defs.From
		}
		if a.Subject == "" {
			a.Subject = defs.Subject
		}
		if a.Body == "" {
			a.Body = defs.Body
		}
		if a.To == "" {
			return fmt.Errorf("actions.conf: email %q: has no recipient: set to on the action "+
				"or email { to } in band.conf", name)
		}
		cfg.Actions.Actions[name] = a
	}
	return nil
}

// validate checks every rule's references against the other files and
// compiles each rule's filter patterns with the variables the rule supplies.
// Errors name the file the rule is defined in.
func (cfg *Config) validate() error {
	for _, ruleName := range cfg.Rules.Names() {
		rule := cfg.Rules.Rules[ruleName]
		err := cfg.validateRule(ruleName, &rule)
		cfg.Rules.Rules[ruleName] = rule
		if err != nil {
			where := rule.Source
			if len(rule.Overridden) > 0 {
				where += " with overrides from " + RulesLocalFile
			}
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	return nil
}

// validateRule checks one rule, filling in each action's parsed bantime and
// the rule's repeat settings.
func (cfg *Config) validateRule(ruleName string, rule *RuleEntry) error {
	if _, ok := cfg.Logs.Logs[rule.Log]; !ok {
		// A rule an upgrade added may read a log that the logs.conf you
		// kept does not have; that only matters once the rule is enabled.
		if !cfg.Rules.IsEnabled(ruleName) && !rule.IsOverridden("log") {
			log.Printf("config: note: rule %q (not enabled) reads log %q, which logs.conf does not define; "+
				"add it from logs.conf.sample before enabling the rule", ruleName, rule.Log)
		} else {
			return fmt.Errorf("rule %q references unknown log %q; logs.conf defines %s",
				ruleName, rule.Log, andList(sortedKeys(cfg.Logs.Logs)))
		}
	}

	repeat, err := rule.Repeat.apply(cfg.Band.Bans.Repeat)
	if err != nil {
		return fmt.Errorf("rule %q: %w", ruleName, err)
	}
	rule.RepeatEffective = repeat

	for _, ref := range rule.Filters {
		filter, ok := cfg.Filters.Filters[ref.Name]
		if !ok {
			return fmt.Errorf("rule %q references unknown filter %q", ruleName, ref.Name)
		}
		if err := checkVars(filter, ref); err != nil {
			return fmt.Errorf("rule %q filter %q: %w", ruleName, ref.Name, err)
		}

		pattern, err := CompilePattern(filter.Pattern, ref.Vars)
		if err != nil {
			return fmt.Errorf("rule %q filter %q: invalid pattern after variable substitution: %w",
				ruleName, ref.Name, err)
		}

		// The evaluator rate-limits per source IP, so every filter must
		// be able to extract one.
		if !hasGroup(pattern, "ip") && !hasGroup(filter.CompiledCapture, "ip") {
			return fmt.Errorf("rule %q filter %q captures no address; its pattern or capture needs a (?P<ip>...) group",
				ruleName, ref.Name)
		}
	}

	for i, ref := range rule.Actions {
		action, ok := cfg.Actions.Actions[ref.Name]
		if !ok && !cfg.Rules.IsEnabled(ruleName) && !rule.IsOverridden("action") {
			// As with logs: a rule an upgrade added may use an action
			// the actions.conf you kept does not have yet.
			log.Printf("config: note: rule %q (not enabled) uses action %q, which actions.conf does not define; "+
				"add it from actions.conf.sample before enabling the rule", ruleName, ref.Name)
			continue
		}
		if !ok {
			return fmt.Errorf("rule %q references unknown action %q", ruleName, ref.Name)
		}
		if ref.Bantime == "" {
			if action.Type != ActionTypePF {
				continue
			}
			// A pf block with no expiry would never be removed and would not
			// be restored after a restart, so pf actions always need one.
			if cfg.Band.PF.Defaults.Bantime == "" {
				return fmt.Errorf("rule %q action %q needs a bantime: write action %s bantime 1h; "+
					"or set pf { bantime 1h; } in band.conf", ruleName, ref.Name, ref.Name)
			}
			rule.Actions[i].Bantime = cfg.Band.PF.Defaults.Bantime
			rule.Actions[i].BantimeDuration = cfg.Band.PF.Defaults.BantimeDuration
			rule.Actions[i].BantimeFromDefault = true
			continue
		}
		if action.Type != ActionTypePF && action.Type != ActionTypeExec {
			return fmt.Errorf("rule %q action %q takes no bantime; only pf and exec actions do",
				ruleName, ref.Name)
		}
		d, err := ParseDuration(ref.Bantime)
		if err != nil {
			return fmt.Errorf("rule %q action %q: bantime: %w", ruleName, ref.Name, err)
		}
		rule.Actions[i].BantimeDuration = d

		if action.Type == ActionTypeExec && action.Unban == "" {
			log.Printf("config: warning: rule %q action %q has a bantime but the action has no unban command",
				ruleName, ref.Name)
		}
	}
	return nil
}

// checkVars ensures the rule supplies exactly the variables the filter declares.
func checkVars(filter FilterEntry, ref RuleFilterRef) error {
	declared := make(map[string]bool, len(filter.Vars))
	for _, v := range filter.Vars {
		declared[v] = true
		if _, ok := ref.Vars[v]; !ok {
			return fmt.Errorf("needs %s, e.g. filter %s %s='...';", v, ref.Name, v)
		}
	}
	for v := range ref.Vars {
		if !declared[v] {
			return fmt.Errorf("does not take %s", v)
		}
	}
	return nil
}
