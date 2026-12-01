package config

// Helpers that check directives and report mistakes in the configuration's
// own terms, with the line they are on. Every message names what is allowed
// where the mistake is.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// lineError is a mistake on a line of a file. Load prefixes the file name.
type lineError struct {
	line int
	msg  string
}

func (e *lineError) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

func errAt(line int, format string, a ...any) error {
	return &lineError{line: line, msg: fmt.Sprintf(format, a...)}
}

// readDirectives reads and parses a file.
func readDirectives(path string) ([]*Directive, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("could not read file: %w", err)
	}
	if line := yamlLine(string(data)); line > 0 {
		return nil, errAt(line, "this file is in the YAML format of band 0.7, which band 0.8 no longer reads; "+
			"rewrite it in the new syntax (make install leaves the shipped version beside it as %s.sample; "+
			"see \"Moving from YAML\" in README.md)", filepath.Base(path))
	}
	return ParseDirectives(string(data))
}

// yamlLine returns the line of the first directive when it is a YAML key
// ("server:", "rules:"), or 0. No directive name in the new syntax ends in
// ":", so this never mistakes a valid file for YAML.
func yamlLine(text string) int {
	for i, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		word, _, _ := strings.Cut(t, " ")
		if strings.HasSuffix(word, ":") && len(word) > 1 {
			return i + 1
		}
		return 0
	}
	return 0
}

// prevLine is the line the text before argument i ends on.
func prevLine(d *Directive, i int) int {
	if i == 0 {
		return d.Line
	}
	return d.Args[i-1].EndLine
}

// argErr reports a wrong argument. When the argument starts a new line, the
// real mistake is almost always a missing ";" at the end of the line before.
func argErr(d *Directive, i int, format string, a ...any) error {
	if i < len(d.Args) && d.Args[i].Line > prevLine(d, i) {
		return errAt(prevLine(d, i), `missing ";" after "%s"`, d.Render(i))
	}
	line := d.Line
	if i < len(d.Args) {
		line = d.Args[i].Line
	}
	return errAt(line, format, a...)
}

func noBlock(d *Directive, prefix string) error {
	if d.HasBlock {
		return errAt(d.BlockLine, `%s"%s" takes no block; end it with ";"`, prefix, d.Name)
	}
	return nil
}

func needBlock(d *Directive, prefix, example string) error {
	if !d.HasBlock {
		return errAt(d.Line, `%s"%s" needs a block, e.g. %s`, prefix, d.Name, example)
	}
	return nil
}

func minArgs(d *Directive, n int, prefix, usage string) error {
	if len(d.Args) < n {
		return errAt(d.Line, "%s%s", prefix, usage)
	}
	return nil
}

func maxArgs(d *Directive, n int, prefix, usage string) error {
	if len(d.Args) > n {
		return argErr(d, n, "%stoo many arguments; %s", prefix, usage)
	}
	return nil
}

// word returns argument i, which must be a bare word.
func word(d *Directive, i int, prefix, what string) (string, error) {
	a := d.Args[i]
	if a.Kind != ArgWord {
		return "", argErr(d, i, "%s%s must be a bare word, not %s", prefix, what, a.Raw)
	}
	return a.Text, nil
}

// value returns argument i, written any way but name=value.
func value(d *Directive, i int, prefix string) (string, error) {
	a := d.Args[i]
	if a.Kind == ArgAssign {
		return "", argErr(d, i, "%sunexpected %s", prefix, a.Raw)
	}
	return a.Text, nil
}

// keywordSpec is one keyword a directive takes after its fixed arguments.
type keywordSpec struct {
	name  string
	multi bool // takes every following argument up to the next keyword
}

// keywords parses keyword arguments from index start, e.g.
// "ports 22 80 proto tcp", into keyword -> argument indexes.
func keywords(d *Directive, start int, prefix, owner string, specs ...keywordSpec) (map[string][]int, error) {
	names := make([]string, len(specs))
	multi := map[string]bool{}
	for i, s := range specs {
		names[i] = s.name
		multi[s.name] = s.multi
	}
	isKeyword := func(i int) bool {
		return d.Args[i].Kind == ArgWord && slices.Contains(names, d.Args[i].Text)
	}
	out := map[string][]int{}
	for i := start; i < len(d.Args); {
		a := d.Args[i]
		if !isKeyword(i) {
			return nil, argErr(d, i, "%sunknown keyword %q; %s takes %s", prefix, a.Raw, owner, andList(names))
		}
		kw := a.Text
		if _, dup := out[kw]; dup {
			return nil, argErr(d, i, "%skeyword %q is given twice", prefix, kw)
		}
		i++
		var idx []int
		if multi[kw] {
			for i < len(d.Args) && !isKeyword(i) {
				idx = append(idx, i)
				i++
			}
		} else if i < len(d.Args) {
			idx = append(idx, i)
			i++
		}
		if len(idx) == 0 {
			if i < len(d.Args) {
				return nil, argErr(d, i, "%s%s needs a value", prefix, kw)
			}
			return nil, errAt(a.Line, "%s%s needs a value", prefix, kw)
		}
		out[kw] = idx
	}
	return out, nil
}

// durationArg parses argument i as a duration.
func durationArg(d *Directive, i int, prefix, what string) (string, time.Duration, error) {
	s, err := value(d, i, prefix)
	if err != nil {
		return "", 0, err
	}
	dur, err := ParseDuration(s)
	if err != nil {
		return "", 0, argErr(d, i, "%s%s: %v", prefix, what, err)
	}
	return strings.TrimSpace(s), dur, nil
}

// once checks that a directive appears at most once in its block.
func once(seen map[string]int, d *Directive, prefix string) error {
	if first, ok := seen[d.Name]; ok {
		return errAt(d.Line, `%s"%s" is already given at line %d`, prefix, d.Name, first)
	}
	seen[d.Name] = d.Line
	return nil
}

// unknownDirective reports a directive the block does not take.
func unknownDirective(d *Directive, prefix, owner string, takes []string) error {
	return errAt(d.Line, "%sunknown directive %q; %s takes %s", prefix, d.Name, owner, andList(takes))
}

// boolArg parses yes or no.
func boolArg(d *Directive, i int, prefix, what string) (bool, error) {
	s, err := value(d, i, prefix)
	if err != nil {
		return false, err
	}
	switch s {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	return false, argErr(d, i, "%s%s must be yes or no, not %s", prefix, what, d.Args[i].Raw)
}

// protoArg parses tcp, udp or tcp/udp.
func protoArg(d *Directive, i int, prefix string) (string, error) {
	s, err := value(d, i, prefix)
	if err != nil {
		return "", err
	}
	switch s {
	case ProtoTCP, ProtoUDP, ProtoTCPUDP:
		return s, nil
	}
	return "", argErr(d, i, "%sproto must be tcp, udp or tcp/udp, not %s", prefix, d.Args[i].Raw)
}

// factorArg parses a repeat factor, 1 to 100.
func factorArg(d *Directive, i int, prefix string) (int, error) {
	s, err := value(d, i, prefix)
	if err != nil {
		return 0, err
	}
	if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= 100 && isDigits(s) {
		return n, nil
	}
	return 0, argErr(d, i, "%srepeat factor must be a whole number from 1 to 100, not %s", prefix, d.Args[i].Raw)
}

// repeatArgs parses "factor N lookback D max D" from index start.
func repeatArgs(d *Directive, start int, prefix string) (RuleRepeat, error) {
	var r RuleRepeat
	if len(d.Args) == start {
		return r, errAt(d.Line, "%srepeat needs factor, lookback or max, e.g. repeat factor 2 lookback 30d max 30d;", prefix)
	}
	kw, err := keywords(d, start, prefix, "repeat",
		keywordSpec{name: "factor"}, keywordSpec{name: "lookback"}, keywordSpec{name: "max"})
	if err != nil {
		return r, err
	}
	if idx, ok := kw["factor"]; ok {
		if r.Factor, err = factorArg(d, idx[0], prefix); err != nil {
			return r, err
		}
	}
	if idx, ok := kw["lookback"]; ok {
		if r.Lookback, _, err = durationArg(d, idx[0], prefix, "repeat lookback"); err != nil {
			return r, err
		}
	}
	if idx, ok := kw["max"]; ok {
		if r.Max, _, err = durationArg(d, idx[0], prefix, "repeat max"); err != nil {
			return r, err
		}
	}
	return r, nil
}

// rateArgs parses "N in DURATION".
func rateArgs(d *Directive, prefix string) (RateConfig, error) {
	const usage = "rate takes N in DURATION, e.g. rate 3 in 10m;"
	var r RateConfig
	if err := minArgs(d, 3, prefix, usage); err != nil {
		return r, err
	}
	if err := maxArgs(d, 3, prefix, usage); err != nil {
		return r, err
	}
	n, err := value(d, 0, prefix)
	if err != nil {
		return r, err
	}
	if strings.HasPrefix(n, "-") {
		return r, argErr(d, 0, "%sthe rate limit must be greater than 0, not %s", prefix, n)
	}
	limit, err := strconv.Atoi(n)
	if err != nil || !isDigits(n) {
		return r, argErr(d, 0, "%sthe rate limit must be a whole number, not %s; %s", prefix, d.Args[0].Raw, usage)
	}
	if limit <= 0 {
		return r, argErr(d, 0, "%sthe rate limit must be greater than 0", prefix)
	}
	if d.Args[1].Kind != ArgWord || d.Args[1].Text != "in" {
		return r, argErr(d, 1, "%s%s", prefix, usage)
	}
	window, dur, err := durationArg(d, 2, prefix, "rate window")
	if err != nil {
		return r, err
	}
	return RateConfig{Limit: limit, Window: window, WindowDuration: dur}, nil
}

// actionArgs parses "NAME [bantime DURATION]".
func actionArgs(d *Directive, prefix string) (RuleActionRef, error) {
	var a RuleActionRef
	if err := minArgs(d, 1, prefix, "action needs an action name, e.g. action block-ssh bantime 1h;"); err != nil {
		return a, err
	}
	name, err := word(d, 0, prefix, "an action name")
	if err != nil {
		return a, err
	}
	a.Name = name
	kw, err := keywords(d, 1, fmt.Sprintf(`%saction "%s": `, prefix, name), "an action line", keywordSpec{name: "bantime"})
	if err != nil {
		return a, err
	}
	if idx, ok := kw["bantime"]; ok {
		if a.Bantime, _, err = durationArg(d, idx[0], prefix, "bantime"); err != nil {
			return a, err
		}
	}
	return a, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// andList formats names as "a", "a and b" or "a, b and c".
func andList(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
