// Package matcher tests log lines against rules and reports which rules match.
//
// Each rule has one or more filters. A filter has a fast first-pass Pattern
// and an optional Capture pattern that is only run once Pattern has matched.
// Named groups from both are returned as Captures.
//
// The matcher knows nothing about rate limits or actions. It only answers
// "which rules does this line match, and what did we extract from it?".
// One Matcher serves all rules that read the same logs.conf entry, so each
// log file is read only once no matter how many rules use it.
package matcher

import (
	"regexp"
	"time"

	"github.com/bsdadmin-org/band/logwatcher"
)

// Filter is a compiled filter ready for matching.
type Filter struct {
	Name    string         // filter name from filters.d
	Pattern *regexp.Regexp // first-pass pattern, variables already substituted
	Capture *regexp.Regexp // second-pass pattern for named groups; may be nil
}

// Rule is a named set of filters. A line matches the rule if any filter matches.
type Rule struct {
	Name    string
	Filters []Filter
}

// Match reports that a line matched a rule.
type Match struct {
	RuleName   string
	FilterName string
	Captures   map[string]string // named groups, e.g. "ip", "username"
	Line       string
	FilePath   string
	Time       time.Time // when the line was read
}

// Matcher reads lines from a logwatcher.Manager and emits a Match for every
// rule a line matches. Matches is closed when the Matcher exits.
type Matcher struct {
	Matches chan Match

	rules []Rule
	lines <-chan logwatcher.LineEvent
	stop  chan struct{}
	done  chan struct{}
}

// New creates a Matcher for the rules that use one log.
func New(lines <-chan logwatcher.LineEvent, rules []Rule) *Matcher {
	return &Matcher{
		Matches: make(chan Match, 256),
		rules:   rules,
		lines:   lines,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
}

// Start begins matching in a background goroutine.
func (m *Matcher) Start() {
	go m.run()
}

// Stop signals the matcher to stop and waits for it to exit.
func (m *Matcher) Stop() {
	close(m.stop)
	<-m.done
}

func (m *Matcher) run() {
	defer close(m.done)
	defer close(m.Matches)

	for {
		select {
		case <-m.stop:
			return
		case ev, ok := <-m.lines:
			if !ok {
				return
			}
			if !m.apply(ev) {
				return
			}
		}
	}
}

// apply tests the line against every rule. Within one rule, the first
// matching filter wins, so one line triggers each rule at most once.
// It returns false if the matcher is stopping.
func (m *Matcher) apply(ev logwatcher.LineEvent) bool {
	for _, rule := range m.rules {
		for _, f := range rule.Filters {
			captures, ok := Test(f, ev.Line)
			if !ok {
				continue
			}

			select {
			case m.Matches <- Match{
				RuleName:   rule.Name,
				FilterName: f.Name,
				Captures:   captures,
				Line:       ev.Line,
				FilePath:   ev.FilePath,
				Time:       ev.Time,
			}:
			case <-m.stop:
				return false
			}
			break
		}
	}
	return true
}

// Test runs one filter against a line. If the first-pass pattern matches, it
// returns the named groups from the pattern and the capture pattern, with
// capture groups taking precedence.
func Test(f Filter, line string) (map[string]string, bool) {
	captures := make(map[string]string)

	// A plain MatchString is much cheaper than extracting submatches, and
	// most lines do not match, so only extract when the pattern has groups.
	if f.Pattern.NumSubexp() == 0 {
		if !f.Pattern.MatchString(line) {
			return nil, false
		}
	} else {
		sub := f.Pattern.FindStringSubmatch(line)
		if sub == nil {
			return nil, false
		}
		addGroups(captures, f.Pattern, sub)
	}

	if f.Capture != nil {
		if sub := f.Capture.FindStringSubmatch(line); sub != nil {
			addGroups(captures, f.Capture, sub)
		}
	}

	return captures, true
}

func addGroups(into map[string]string, re *regexp.Regexp, sub []string) {
	for i, name := range re.SubexpNames() {
		if i > 0 && name != "" && sub[i] != "" {
			into[name] = sub[i]
		}
	}
}
