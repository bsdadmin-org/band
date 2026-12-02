// Package evaluator applies each rule's rate limit to the matcher's output.
//
// For every match it:
//  1. validates the captured source IP,
//  2. skips IPs on the ignore list (ignore in band.conf) without
//     recording anything, and IPs already banned under the rule (noting it
//     in band's log),
//  3. records the violation in the database,
//  4. counts that IP's violations inside the rule's window, and
//  5. when the count reaches the limit, records a trigger and passes a
//     Violation to the executor.
//
// Recording the trigger restarts the count, so a rule whose actions do not
// ban the IP fires once per Limit matches instead of on every later match.
package evaluator

import (
	"log"
	"net"

	"github.com/bsdadmin-org/band/config"
	"github.com/bsdadmin-org/band/database"
	"github.com/bsdadmin-org/band/matcher"
)

// Violation is a rule whose rate limit was reached by one source IP.
type Violation struct {
	Match matcher.Match
	IP    string // validated, canonical form
	Rule  config.RuleEntry
	Count int
}

// Evaluator turns Matches into Violations. Violations is closed when the
// Evaluator exits.
type Evaluator struct {
	Violations chan Violation

	rules   map[string]config.RuleEntry
	bans    config.BansConfig
	db      *database.DB
	matches <-chan matcher.Match
	verbose bool
	stop    chan struct{}
	done    chan struct{}
}

// New creates an Evaluator. When verbose is set every match is logged with
// its running count; otherwise only threshold crossings are logged.
func New(matches <-chan matcher.Match, cfg *config.Config, db *database.DB, verbose bool) *Evaluator {
	return &Evaluator{
		Violations: make(chan Violation, 256),
		rules:      cfg.Rules.Rules,
		bans:       cfg.Band.Bans,
		db:         db,
		matches:    matches,
		verbose:    verbose,
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
	}
}

// Start begins evaluating in a background goroutine.
func (e *Evaluator) Start() {
	go e.run()
}

// Stop signals the evaluator to stop and waits for it to exit.
func (e *Evaluator) Stop() {
	close(e.stop)
	<-e.done
}

func (e *Evaluator) run() {
	defer close(e.done)
	defer close(e.Violations)

	for {
		select {
		case <-e.stop:
			return
		case m, ok := <-e.matches:
			if !ok {
				return
			}
			e.evaluate(m)
		}
	}
}

func (e *Evaluator) evaluate(m matcher.Match) {
	rule, ok := e.rules[m.RuleName]
	if !ok {
		log.Printf("evaluator: match for unknown rule %q", m.RuleName)
		return
	}

	// The IP is passed to ban scripts, so only accept a real address.
	parsed := net.ParseIP(m.Captures["ip"])
	if parsed == nil {
		log.Printf("evaluator: rule %q filter %q: no valid IP captured (got %q) from: %s",
			m.RuleName, m.FilterName, m.Captures["ip"], m.Line)
		return
	}
	ip := parsed.String()

	if e.bans.Ignored(ip) {
		if e.verbose {
			log.Printf("evaluator: rule %q matched ignored address %s; not counted", m.RuleName, ip)
		}
		return
	}

	banned, err := e.db.IsBanned(m.RuleName, ip)
	if err != nil {
		log.Printf("evaluator: database error checking ban for %s: %v", ip, err)
		return
	}
	if banned {
		log.Printf("evaluator: banned IP %s matched rule %q again (filter %s, file %s): %s",
			ip, m.RuleName, m.FilterName, m.FilePath, m.Line)
		return
	}

	if err := e.db.RecordViolation(m.RuleName, ip, m.FilterName,
		m.Captures["username"], m.Captures["email"], m.Line, m.Time); err != nil {
		log.Printf("evaluator: database error recording violation for %s: %v", ip, err)
		return
	}

	count, err := e.db.CountViolations(m.RuleName, ip, rule.Rate.WindowDuration, m.Time)
	if err != nil {
		log.Printf("evaluator: database error counting violations for %s: %v", ip, err)
		return
	}

	if e.verbose {
		log.Printf("evaluator: rule %q ip %s count %d/%d in %s",
			m.RuleName, ip, count, rule.Rate.Limit, rule.Rate.Window)
	}

	if count < rule.Rate.Limit {
		return
	}

	log.Printf("evaluator: rule %q limit reached by %s (%d in %s)",
		m.RuleName, ip, count, rule.Rate.Window)

	if err := e.db.RecordTrigger(m.RuleName, ip, m.Time); err != nil {
		log.Printf("evaluator: database error recording trigger for %s: %v", ip, err)
	}

	select {
	case e.Violations <- Violation{Match: m, IP: ip, Rule: rule, Count: count}:
	case <-e.stop:
	}
}
