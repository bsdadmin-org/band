package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

// Locations of filters and rules inside the config directory.
const (
	FiltersDir = "filters.d" // one *.conf per program
	RulesDir   = "rules.d"   // one *.conf per program

	// RulesLocalFile lists the rules band runs.
	RulesLocalFile = "rules.local"
)

// configFiles returns every *.conf in subdir, sorted by name, as paths
// relative to dir. Anything else there (README, *.sample, x.conf~) is
// ignored. It is an error if there are none.
func configFiles(dir, subdir, kind string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, subdir, "*.conf"))
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	var files []string
	for _, m := range matches {
		if info, err := os.Stat(m); err == nil && info.Mode().IsRegular() {
			rel, _ := filepath.Rel(dir, m)
			files = append(files, rel)
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no %s files: %s holds no *.conf file", kind, filepath.Join(dir, subdir))
	}
	return files, nil
}

// loadAllFilters reads filters.d/*.conf into one library.
func loadAllFilters(dir string) (FiltersConfig, error) {
	all := FiltersConfig{Filters: make(map[string]FilterEntry)}

	files, err := configFiles(dir, FiltersDir, "filter")
	if err != nil {
		return all, err
	}
	for _, file := range files {
		cfg, err := loadFiltersConfig(filepath.Join(dir, file))
		if err != nil {
			return all, fmt.Errorf("%s: %w", file, err)
		}
		for _, name := range sortedKeys(cfg.Filters) {
			entry := cfg.Filters[name]
			if prev, dup := all.Filters[name]; dup {
				return all, fmt.Errorf("%s: filter %q is defined in both %s and %s", file, name, prev.Source, file)
			}
			entry.Source = file
			all.Filters[name] = entry
		}
	}
	return all, nil
}

// loadAllRules reads rules.d/*.conf into one set of rules.
func loadAllRules(dir string) (RulesConfig, error) {
	all := RulesConfig{Rules: make(map[string]RuleEntry)}

	files, err := configFiles(dir, RulesDir, "rule")
	if err != nil {
		return all, err
	}
	for _, file := range files {
		cfg, err := loadRulesConfig(filepath.Join(dir, file))
		if err != nil {
			return all, fmt.Errorf("%s: %w", file, err)
		}
		for _, name := range sortedKeys(cfg.Rules) {
			entry := cfg.Rules[name]
			if prev, dup := all.Rules[name]; dup {
				return all, fmt.Errorf("%s: rule %q is defined in both %s and %s", file, name, prev.Source, file)
			}
			entry.Source = file
			all.Rules[name] = entry
		}
	}
	return all, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// rulesLocal is the contents of rules.local.
type rulesLocal struct {
	Enabled  []string
	Override map[string]RuleOverride
}

// readRulesLocal reads rules.local, or returns nil if there is none. rules
// are the defined rules, so a name that is not defined is reported on its
// own line.
//
//	enable RULE;
//	override RULE { log ...; var ...; rate ...; action ...; repeat ...; }
func readRulesLocal(path string, rules map[string]RuleEntry) (*rulesLocal, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	dirs, err := readDirectives(path)
	if err != nil {
		return nil, err
	}
	local := &rulesLocal{Override: map[string]RuleOverride{}}
	overrideLines := map[string]int{}
	for _, d := range dirs {
		switch d.Name {
		case "enable":
			if err := noBlock(d, ""); err != nil {
				return nil, err
			}
			if err := minArgs(d, 1, "", "enable takes a rule name, e.g. enable ssh-bad-users;"); err != nil {
				return nil, err
			}
			if err := maxArgs(d, 1, "", "enable takes one rule name; write one enable line per rule"); err != nil {
				return nil, err
			}
			name, err := word(d, 0, "", "a rule name")
			if err != nil {
				return nil, err
			}
			if _, ok := rules[name]; !ok {
				return nil, argErr(d, 0, "rule %q is not defined in %s/*.conf", name, RulesDir)
			}
			if !slices.Contains(local.Enabled, name) {
				local.Enabled = append(local.Enabled, name)
			}

		case "override":
			if err := minArgs(d, 1, "", "override needs a rule name, e.g. override ssh-bad-users { ... }"); err != nil {
				return nil, err
			}
			name, err := word(d, 0, "", "a rule name")
			if err != nil {
				return nil, err
			}
			prefix := fmt.Sprintf("override %q: ", name)
			if err := maxArgs(d, 1, prefix, "write override "+name+" { ... }"); err != nil {
				return nil, err
			}
			if err := needBlock(d, prefix, "override "+name+" { rate 1 in 10m; }"); err != nil {
				return nil, err
			}
			if _, ok := rules[name]; !ok {
				return nil, errAt(d.Line, "%srule %q is not defined in %s/*.conf", prefix, name, RulesDir)
			}
			if first, dup := overrideLines[name]; dup {
				return nil, errAt(d.Line, "%salready given at line %d", prefix, first)
			}
			overrideLines[name] = d.Line
			o, err := readOverride(d, prefix)
			if err != nil {
				return nil, err
			}
			local.Override[name] = o

		default:
			return nil, unknownDirective(d, "", RulesLocalFile, []string{"enable", "override"})
		}
	}
	return local, nil
}

// setEnabled marks the rules rules.local lists as enabled. Without a
// rules.local (local is nil), every rule is enabled. A listed rule that is
// not defined is an error, so a typo cannot quietly switch a rule off.
func (r *RulesConfig) setEnabled(local *rulesLocal) error {
	r.Enabled = make(map[string]bool)

	if local == nil {
		for name := range r.Rules {
			r.Enabled[name] = true
		}
		return nil
	}
	r.HasLocal = true

	for _, name := range local.Enabled {
		r.Enabled[name] = true
	}
	return nil
}

// IsEnabled reports whether the named rule runs.
func (r RulesConfig) IsEnabled(name string) bool {
	return r.Enabled[name]
}

// EnabledNames returns the rules that run, sorted.
func (r RulesConfig) EnabledNames() []string {
	var names []string
	for _, name := range r.Names() {
		if r.Enabled[name] {
			names = append(names, name)
		}
	}
	return names
}

// DisabledNames returns the rules that are defined but not listed in
// rules.local, sorted.
func (r RulesConfig) DisabledNames() []string {
	var names []string
	for _, name := range r.Names() {
		if !r.Enabled[name] {
			names = append(names, name)
		}
	}
	return names
}
