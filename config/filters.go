package config

import (
	"fmt"
	"regexp"
	"slices"
)

// FiltersConfig holds the filters from filters.d/*.conf.
type FiltersConfig struct {
	Filters map[string]FilterEntry
}

// FilterEntry defines a named two-phase filter.
//
// Pattern is the fast first-pass check applied to every log line. It may
// contain {varname} placeholders that are replaced with regex fragments
// supplied by each rule. Named groups in Pattern (e.g. (?P<username>...))
// are also captured.
//
// Capture is the second-phase regex, run only when Pattern matches. Its named
// groups (e.g. (?P<ip>...)) are extracted from the line and made available to
// actions as {name} template variables. Capture groups take precedence over
// Pattern groups with the same name.
//
// Vars declares the variable names this filter accepts. A rule that uses the
// filter must supply a value for every declared variable.
type FilterEntry struct {
	Pattern string
	Capture string
	Vars    []string

	CompiledCapture *regexp.Regexp // compiled at load time
	Source          string         // file the filter is defined in
	Line            int            // line the filter starts on
}

// loadFiltersConfig reads one filters.d file:
//
//	filter NAME {
//	    pattern 'REGEX';
//	    capture 'REGEX';      # optional
//	    vars    NAME ...;     # the pattern's {NAME} placeholders
//	}
func loadFiltersConfig(path string) (FiltersConfig, error) {
	cfg := FiltersConfig{Filters: map[string]FilterEntry{}}
	dirs, err := readDirectives(path)
	if err != nil {
		return cfg, err
	}
	for _, d := range dirs {
		if d.Name != "filter" {
			return cfg, errAt(d.Line, "unknown directive %q; a filters file takes filter, e.g. filter name { pattern '...'; }", d.Name)
		}
		if err := minArgs(d, 1, "", "filter needs a name, e.g. filter ssh-bad-user { ... }"); err != nil {
			return cfg, err
		}
		name, err := word(d, 0, "", "a filter name")
		if err != nil {
			return cfg, err
		}
		prefix := fmt.Sprintf("filter %q: ", name)
		if err := maxArgs(d, 1, prefix, "write filter "+name+" { ... }"); err != nil {
			return cfg, err
		}
		if err := needBlock(d, prefix, "filter "+name+" { pattern '...'; }"); err != nil {
			return cfg, err
		}
		if prev, dup := cfg.Filters[name]; dup {
			return cfg, errAt(d.Line, "filter %q already defined at line %d", name, prev.Line)
		}
		entry, err := readFilter(d, prefix)
		if err != nil {
			return cfg, err
		}
		entry.Line = d.Line
		cfg.Filters[name] = entry
	}
	return cfg, nil
}

func readFilter(d *Directive, prefix string) (FilterEntry, error) {
	var f FilterEntry
	takes := []string{"pattern", "capture", "vars"}
	seen := map[string]int{}
	for _, c := range d.Children {
		if !slices.Contains(takes, c.Name) {
			return f, unknownDirective(c, prefix, "a filter", takes)
		}
		if err := once(seen, c, prefix); err != nil {
			return f, err
		}
		if err := noBlock(c, prefix); err != nil {
			return f, err
		}
		if err := minArgs(c, 1, prefix, c.Name+" needs a value"); err != nil {
			return f, err
		}
		var err error
		switch c.Name {
		case "pattern", "capture":
			if err := maxArgs(c, 1, prefix, c.Name+" takes one regular expression; put it in single quotes"); err != nil {
				return f, err
			}
			if c.Name == "pattern" {
				f.Pattern, err = value(c, 0, prefix)
			} else {
				f.Capture, err = value(c, 0, prefix)
			}
		case "vars":
			for i := range c.Args {
				v, err := word(c, i, prefix, "a variable name")
				if err != nil {
					return f, err
				}
				if slices.Contains(f.Vars, v) {
					return f, argErr(c, i, "%svariable %q is listed twice", prefix, v)
				}
				f.Vars = append(f.Vars, v)
			}
		}
		if err != nil {
			return f, err
		}
	}
	if _, ok := seen["pattern"]; !ok || f.Pattern == "" {
		return f, errAt(d.Line, "%shas no pattern", prefix)
	}
	placeholders := Placeholders(f.Pattern)
	for _, p := range placeholders {
		if !slices.Contains(f.Vars, p) {
			return f, errAt(d.Line, "%sthe pattern uses {%s} but vars does not declare %s", prefix, p, p)
		}
	}
	for _, v := range f.Vars {
		if !slices.Contains(placeholders, v) {
			return f, errAt(d.Line, "%svars declares %s but the pattern has no {%s}", prefix, v, v)
		}
	}
	// Patterns without variables can be checked now; patterns with
	// variables are checked per rule, once the values are known.
	if len(f.Vars) == 0 {
		if _, err := regexp.Compile(f.Pattern); err != nil {
			return f, errAt(d.Line, "%sinvalid pattern: %v", prefix, err)
		}
	}
	if f.Capture != "" {
		compiled, err := regexp.Compile(f.Capture)
		if err != nil {
			return f, errAt(d.Line, "%sinvalid capture: %v", prefix, err)
		}
		f.CompiledCapture = compiled
	}
	return f, nil
}

// placeholder matches {name} in a pattern. Regex counts such as {2,3} start
// with a digit, so they are never placeholders; escapes (\{, \p{L}) are
// matched first so they are skipped whole.
var placeholder = regexp.MustCompile(`\\[pP]\{[^}]*\}|\\.|\{[A-Za-z_][A-Za-z0-9_-]*\}`)

// Placeholders returns the {name} placeholders in pattern, in order, once
// each. An escaped brace (\{) is not a placeholder.
func Placeholders(pattern string) []string {
	var names []string
	for _, m := range placeholder.FindAllString(pattern, -1) {
		if m[0] == '\\' {
			continue
		}
		if n := m[1 : len(m)-1]; !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// CompilePattern replaces each {name} placeholder in pattern with the
// matching value from vars, then compiles the result.
//
// Each value is wrapped in a non-capturing group, so an alternation such as
// "root|admin\d*" stays self-contained and cannot change the meaning of the
// surrounding pattern.
//
// Substitution is a single pass: text put in from one value is never
// scanned for placeholders again.
func CompilePattern(pattern string, vars map[string]string) (*regexp.Regexp, error) {
	result := placeholder.ReplaceAllStringFunc(pattern, func(m string) string {
		if m[0] == '\\' {
			return m
		}
		if v, ok := vars[m[1:len(m)-1]]; ok {
			return "(?:" + v + ")"
		}
		return m
	})
	return regexp.Compile(result)
}

// hasGroup reports whether re contains a named capture group called name.
func hasGroup(re *regexp.Regexp, name string) bool {
	return re != nil && re.SubexpIndex(name) >= 0
}
