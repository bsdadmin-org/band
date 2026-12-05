// Package executor carries out the actions for each Violation from the
// evaluator, handles bans made by hand, and keeps the firewall in step with
// the bans in the database.
//
// Action types:
//
//	log    write the violation to band's log
//	email  send a message through the MTA (sendmail -t -i)
//	pf     add the IP to the action's pf table for the bantime
//	exec   run a command; with a bantime, run the action's unban command
//	       when the ban expires
//
// Each ban is stored per rule, IP and action, so every action keeps its own
// expiry. Repeat offenders get longer bans (repeat in band.conf, or a
// rule's own repeat).
//
// The database is the source of truth for bans:
//
//	start  every pf anchor is reloaded empty, exec actions are flushed,
//	       bans that expired while band was stopped are removed, and every
//	       active ban is applied again, before any log is read
//	minute expired bans are removed
//	stop   every pf anchor is cleared and exec actions are flushed; the
//	       bans stay in the database for the next start
//
// An IP can be banned through the same action by several rules. Its block is
// only removed when no other active ban still needs it.
//
// Commands are run directly, never through a shell. Each whitespace-separated
// word of a cmd/unban template becomes exactly one argument, and template
// values are substituted inside that word, so a value taken from a log line
// can never become an extra argument.
package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsdadmin-org/band/config"
	"github.com/bsdadmin-org/band/database"
	"github.com/bsdadmin-org/band/evaluator"
	"github.com/bsdadmin-org/band/peer"
	"github.com/bsdadmin-org/band/pf"
)

const (
	// commandTimeout bounds every external command (scripts and the MTA) so
	// a hung command cannot stall band.
	commandTimeout = 30 * time.Second

	// unbanInterval is how often expired bans are processed.
	unbanInterval = time.Minute
)

// Errors returned by Ban and Unban for the API to report.
var (
	ErrInvalidIP     = errors.New("not a valid IP address")
	ErrIgnored       = errors.New("address is on the ignore list (ignore in band.conf)")
	ErrUnknownAction = errors.New("no pf or exec action with that name in actions.conf")
	ErrNoBantime     = errors.New("no bantime given and pf { bantime } is not set in band.conf")
)

// Executor runs actions for Violations.
type Executor struct {
	cfg        *config.Config
	db         *database.DB
	fw         *pf.Firewall
	violations <-chan evaluator.Violation
	hostname   string
	stop       chan struct{}
	wg         sync.WaitGroup

	// mu serialises every change to bans and blocks: new bans, expiry, and
	// bans made by hand through the API.
	mu sync.Mutex

	peers Notifier // nil: no peers
}

// Notifier passes this server's bans and unbans on to its peers.
type Notifier interface {
	Notify(peer.Report)
}

// SetPeers sets where bans are reported. Call it before Start.
func (e *Executor) SetPeers(n Notifier) { e.peers = n }

func (e *Executor) notify(r peer.Report) {
	if e.peers != nil {
		e.peers.Notify(r)
	}
}

// New creates an Executor.
func New(violations <-chan evaluator.Violation, cfg *config.Config, db *database.DB) *Executor {
	host, _ := os.Hostname()
	return &Executor{
		cfg:        cfg,
		db:         db,
		fw:         pf.New(cfg.Band.PF.Pfctl),
		violations: violations,
		hostname:   host,
		stop:       make(chan struct{}),
	}
}

// Start rebuilds the firewall from the database, then begins handling
// violations and expired bans in the background. The rebuild finishes before
// Start returns, so every active ban is in force before any log is read.
func (e *Executor) Start() {
	e.restoreBans()

	e.wg.Add(2)
	go e.run()
	go e.unbanLoop()
}

// Stop waits for in-progress actions to finish, then removes every block band
// applied. The bans stay in the database and are restored on the next Start.
func (e *Executor) Stop() {
	close(e.stop)
	e.wg.Wait()
	e.clearBans()
}

func (e *Executor) run() {
	defer e.wg.Done()
	for {
		select {
		case <-e.stop:
			return
		case v, ok := <-e.violations:
			if !ok {
				return
			}
			e.execute(v)
		}
	}
}

// ── acting on a violation ────────────────────────────────────────────────────

// execute runs every action listed in the violation's rule, in order.
func (e *Executor) execute(v evaluator.Violation) {
	rule := v.Match.RuleName
	repeat := v.Rule.RepeatEffective // repeat from band.conf, with the rule's own repeat applied
	earlier := e.earlierBans(v.IP, repeat)
	banned := false
	var report peer.Report

	for _, ref := range v.Rule.Actions {
		action, ok := e.cfg.Actions.Actions[ref.Name]
		if !ok {
			log.Printf("executor: rule %q: unknown action %q", rule, ref.Name)
			continue
		}

		bantime := repeat.Escalate(ref.BantimeDuration, earlier)
		vars := e.vars(v, bantime)

		switch action.Type {
		case config.ActionTypeLog:
			log.Printf("executor: violation [rule=%s filter=%s ip=%s count=%d file=%s] %s",
				rule, v.Match.FilterName, v.IP, v.Count, v.Match.FilePath, v.Match.Line)

		case config.ActionTypeEmail:
			if err := e.sendEmail(action, vars); err != nil {
				log.Printf("executor: action %q: email failed: %v", ref.Name, err)
			} else {
				log.Printf("executor: action %q: email sent to %s", ref.Name, action.To)
			}

		case config.ActionTypePF, config.ActionTypeExec:
			if bantime == 0 {
				// exec action without a bantime: run the command, record no ban.
				if err := runCommand(action.Cmd, vars); err != nil {
					log.Printf("executor: action %q: %v", ref.Name, err)
				}
				continue
			}
			if err := e.applyBan(rule, v.IP, ref.Name, "", bantime, vars); err != nil {
				log.Printf("executor: action %q: %v", ref.Name, err)
				continue
			}
			if !banned {
				report = peer.Report{Type: peer.TypeBan, IP: v.IP, Rule: rule,
					Action: ref.Name, Bantime: formatDuration(bantime)}
			}
			banned = true
			if bantime != ref.BantimeDuration {
				log.Printf("executor: banned %s for %s via %s (rule %q; %d earlier ban(s) within %s, so %s x %d^%d)",
					v.IP, formatDuration(bantime), ref.Name, rule, earlier, repeat.Lookback,
					ref.Bantime, repeat.Factor, earlier)
			} else {
				log.Printf("executor: banned %s for %s via %s (rule %q)", v.IP, formatDuration(bantime), ref.Name, rule)
			}
		}
	}

	if banned {
		if err := e.db.RecordBanHistory(v.IP, rule, time.Now()); err != nil {
			log.Printf("executor: database error recording ban history for %s: %v", v.IP, err)
		}
		e.notify(report)
	}
}

// earlierBans counts the IP's bans within the repeat lookback, or returns 0
// when escalation is off.
func (e *Executor) earlierBans(ip string, repeat config.RepeatConfig) int {
	if repeat.Factor <= 1 {
		return 0
	}
	n, err := e.db.CountBanHistory(ip, time.Now().Add(-repeat.LookbackDuration))
	if err != nil {
		log.Printf("executor: database error reading ban history of %s: %v", ip, err)
		return 0
	}
	return n
}

// applyBan blocks ip with the named action and records the ban. origin is
// the peer whose report caused it, or "" for this server's own.
func (e *Executor) applyBan(rule, ip, actionName, origin string, d time.Duration, vars map[string]string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.block(ip, actionName, vars, true); err != nil {
		return err // no ban is recorded if the block failed
	}
	if err := e.db.RecordBan(rule, ip, actionName, origin, d); err != nil {
		return fmt.Errorf("database error recording ban for %s: %w", ip, err)
	}
	return nil
}

// block applies one action's block to ip. killStates allows a pf action to
// drop the IP's existing connections (not wanted when restoring at startup).
func (e *Executor) block(ip, actionName string, vars map[string]string, killStates bool) error {
	action := e.cfg.Actions.Actions[actionName]
	switch action.Type {
	case config.ActionTypePF:
		if err := e.fw.Add(actionName, ip); err != nil {
			return err
		}
		if killStates && action.ShouldKillStates() {
			n, err := e.fw.KillStates(ip)
			if err != nil {
				log.Printf("executor: action %q: dropping connections of %s: %v", actionName, ip, err)
			}
			if n > 0 {
				log.Printf("executor: action %q: dropped %d connection(s) of %s", actionName, n, ip)
			}
		}
		return nil
	case config.ActionTypeExec:
		return runCommand(action.Cmd, vars)
	}
	return fmt.Errorf("action %q cannot block", actionName)
}

// removeBlock undoes one ban's block.
func (e *Executor) removeBlock(ban database.Ban) error {
	action := e.cfg.Actions.Actions[ban.Action]
	switch action.Type {
	case config.ActionTypePF:
		return e.fw.Delete(ban.Action, ban.IP)
	case config.ActionTypeExec:
		if action.Unban == "" {
			return nil
		}
		return runCommand(action.Unban, e.banVars(ban))
	}
	return nil
}

// ── bans made by hand ────────────────────────────────────────────────────────

// Ban blocks ip by hand with the named pf or exec action for d, or for
// pf { bantime } from band.conf when d is zero. It returns the address in canonical
// form and the bantime used. Manual bans are recorded under the rule name
// "manual" and count as earlier bans for repeat offenders.
func (e *Executor) Ban(ip, actionName string, d time.Duration) (string, time.Duration, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", 0, ErrInvalidIP
	}
	ip = parsed.String()

	if e.cfg.Band.Bans.Ignored(ip) {
		return ip, 0, ErrIgnored
	}
	action, ok := e.cfg.Actions.Actions[actionName]
	if !ok || (action.Type != config.ActionTypePF && action.Type != config.ActionTypeExec) {
		return ip, 0, ErrUnknownAction
	}
	if d == 0 {
		d = e.cfg.Band.PF.Defaults.BantimeDuration
	}
	if d <= 0 {
		return ip, 0, ErrNoBantime
	}

	now := time.Now()
	vars := e.banVars(database.Ban{Rule: config.ManualRule, IP: ip, Action: actionName,
		BannedAt: now, ExpiresAt: now.Add(d)})
	if err := e.applyBan(config.ManualRule, ip, actionName, "", d, vars); err != nil {
		return ip, 0, err
	}
	if err := e.db.RecordBanHistory(ip, config.ManualRule, now); err != nil {
		log.Printf("executor: database error recording ban history for %s: %v", ip, err)
	}
	log.Printf("executor: banned %s for %s via %s (by hand)", ip, formatDuration(d), actionName)
	e.notify(peer.Report{Type: peer.TypeBan, IP: ip, Rule: config.ManualRule,
		Action: actionName, Bantime: formatDuration(d)})
	return ip, d, nil
}

// Unban lifts every ban of ip at once, whatever rule or peer made it, and
// forgets the IP's ban history so a later ban starts again at the normal
// bantime. It returns the bans that were removed (none if the IP was not
// banned). The peers are told either way, so they lift the bans they made
// from this server's reports, even ones that outlast this server's own.
func (e *Executor) Unban(ip string) ([]database.Ban, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return nil, ErrInvalidIP
	}
	ip = parsed.String()

	bans, err := e.unbanWhere(ip, func(database.Ban) bool { return true })
	if err != nil {
		return nil, err
	}
	if err := e.db.ClearBanHistory(ip); err != nil {
		log.Printf("executor: database error clearing ban history of %s: %v", ip, err)
	}
	if len(bans) > 0 {
		log.Printf("executor: unbanned %s by hand (%d ban(s) removed)", ip, len(bans))
	}
	e.notify(peer.Report{Type: peer.TypeUnban, IP: ip})
	return bans, nil
}

// unbanWhere removes the active bans of ip that keep() selects. A block is
// only taken away when no ban that stays still needs it.
func (e *Executor) unbanWhere(ip string, keep func(database.Ban) bool) ([]database.Ban, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	all, err := e.db.ActiveBansForIP(ip)
	if err != nil {
		return nil, err
	}
	var remove []database.Ban
	stays := make(map[string]bool) // actions still used by a ban that stays
	for _, ban := range all {
		if keep(ban) {
			remove = append(remove, ban)
		} else {
			stays[ban.Action] = true
		}
	}

	unblocked := make(map[string]bool)
	for _, ban := range remove {
		if !unblocked[ban.Action] && !stays[ban.Action] {
			if err := e.removeBlock(ban); err != nil {
				return nil, fmt.Errorf("removing %s block on %s: %w", ban.Action, ip, err)
			}
			unblocked[ban.Action] = true
		}
		if err := e.db.DeleteBan(ban); err != nil {
			return nil, err
		}
	}
	return remove, nil
}

// ── reports from peers ───────────────────────────────────────────────────────

// ApplyPeerReport acts on one report from a peer, with this server's own
// configuration, and says what it did for the peer's log and this one's:
//
//	ban, a rule   if the rule is enabled here, ban with its pf and exec
//	              actions, bantimes and repeat settings
//	ban, manual   ban with the peer's manual action from band.conf, if set
//	unban         lift the bans made from this peer's reports; this
//	              server's own bans stay
//
// Nothing is reported on to other peers.
func (e *Executor) ApplyPeerReport(from config.PeerConfig, r peer.Report) string {
	parsed := net.ParseIP(strings.TrimSpace(r.IP))
	if parsed == nil {
		return "ignored: " + ErrInvalidIP.Error()
	}
	ip := parsed.String()

	switch r.Type {
	case peer.TypeUnban:
		removed, err := e.unbanWhere(ip, func(b database.Ban) bool { return b.Origin == from.Name })
		if err != nil {
			log.Printf("executor: peer %s: unban of %s failed: %v", from.Name, ip, err)
			return "failed: " + err.Error()
		}
		if len(removed) == 0 {
			return "nothing to unban"
		}
		log.Printf("executor: unbanned %s as reported by peer %s (%d ban(s) removed)", ip, from.Name, len(removed))
		return fmt.Sprintf("unbanned (%d ban(s) removed)", len(removed))
	case peer.TypeBan:
	default:
		return fmt.Sprintf("ignored: unknown report type %q", r.Type)
	}

	if e.cfg.Band.Bans.Ignored(ip) {
		return "ignored: the address is on the ignore list here"
	}
	if r.Rule == config.ManualRule {
		return e.peerManualBan(from, ip, r)
	}

	rule, ok := e.cfg.Rules.Rules[r.Rule]
	if !ok || !e.cfg.Rules.IsEnabled(r.Rule) {
		return fmt.Sprintf("ignored: rule %s is not enabled here", r.Rule)
	}
	if banned, err := e.db.IsBanned(r.Rule, ip); err != nil {
		return "failed: database error: " + err.Error()
	} else if banned {
		return "ignored: already banned here under that rule"
	}

	repeat := rule.RepeatEffective
	earlier := e.earlierBans(ip, repeat)
	var done []string
	for _, ref := range rule.Actions {
		action := e.cfg.Actions.Actions[ref.Name]
		if ref.BantimeDuration == 0 || (action.Type != config.ActionTypePF && action.Type != config.ActionTypeExec) {
			continue // log, email and exec without a bantime act on log lines, not reports
		}
		bantime := repeat.Escalate(ref.BantimeDuration, earlier)
		now := time.Now()
		vars := e.banVars(database.Ban{Rule: r.Rule, IP: ip, Action: ref.Name, BannedAt: now, ExpiresAt: now.Add(bantime)})
		if err := e.applyBan(r.Rule, ip, ref.Name, from.Name, bantime, vars); err != nil {
			log.Printf("executor: peer %s: action %q on %s: %v", from.Name, ref.Name, ip, err)
			continue
		}
		done = append(done, fmt.Sprintf("%s for %s", ref.Name, formatDuration(bantime)))
	}
	if len(done) == 0 {
		return fmt.Sprintf("not banned: rule %s bans with nothing here, or every action failed", r.Rule)
	}
	if err := e.db.RecordBanHistory(ip, r.Rule, time.Now()); err != nil {
		log.Printf("executor: database error recording ban history for %s: %v", ip, err)
	}
	msg := "banned via " + strings.Join(done, ", ")
	log.Printf("executor: %s %s (rule %q, reported by peer %s)", msg, ip, r.Rule, from.Name)
	return msg
}

// peerManualBan bans an address a peer banned by hand, with the action and
// bantime the peer's manual setting in band.conf gives.
func (e *Executor) peerManualBan(from config.PeerConfig, ip string, r peer.Report) string {
	m := from.Manual
	if m == nil {
		return "ignored: manual bans from this peer are not used here (no manual in its peer block)"
	}
	if banned, err := e.db.IsBanned(config.ManualRule, ip); err != nil {
		return "failed: database error: " + err.Error()
	} else if banned {
		return "ignored: already banned here by hand"
	}
	now := time.Now()
	vars := e.banVars(database.Ban{Rule: config.ManualRule, IP: ip, Action: m.Action,
		BannedAt: now, ExpiresAt: now.Add(m.BantimeDuration)})
	if err := e.applyBan(config.ManualRule, ip, m.Action, from.Name, m.BantimeDuration, vars); err != nil {
		log.Printf("executor: peer %s: manual ban of %s via %s failed: %v", from.Name, ip, m.Action, err)
		return "failed: " + err.Error()
	}
	if err := e.db.RecordBanHistory(ip, config.ManualRule, now); err != nil {
		log.Printf("executor: database error recording ban history for %s: %v", ip, err)
	}
	msg := fmt.Sprintf("banned via %s for %s", m.Action, formatDuration(m.BantimeDuration))
	log.Printf("executor: %s %s (banned by hand on peer %s)", msg, ip, from.Name)
	return msg
}

// ── expiry ───────────────────────────────────────────────────────────────────

// unbanLoop processes expired bans every minute. Bans that expired while band
// was stopped are handled by restoreBans at startup.
func (e *Executor) unbanLoop() {
	defer e.wg.Done()

	ticker := time.NewTicker(unbanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-e.stop:
			return
		case <-ticker.C:
			e.processExpiredBans()
		}
	}
}

func (e *Executor) processExpiredBans() {
	bans, err := e.db.ExpiredBans()
	if err != nil {
		log.Printf("executor: database error fetching expired bans: %v", err)
		return
	}
	for _, ban := range bans {
		e.expire(ban)
	}
}

// expire removes an expired ban's block, unless another rule's active ban
// still needs the same block, then deletes the ban record.
func (e *Executor) expire(ban database.Ban) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if other := e.otherBanUsing(ban); other != "" {
		log.Printf("executor: ban of %s via %s (rule %q) expired; still blocked for rule %q",
			ban.IP, ban.Action, ban.Rule, other)
	} else if err := e.removeBlock(ban); err != nil {
		// Keep the record so the unban is retried next minute.
		log.Printf("executor: unban of %s via %s failed, will retry: %v", ban.IP, ban.Action, err)
		return
	}

	if err := e.db.DeleteBan(ban); err != nil {
		log.Printf("executor: database error removing ban for %s: %v", ban.IP, err)
		return
	}
	log.Printf("executor: ban of %s via %s (rule %q) expired", ban.IP, ban.Action, ban.Rule)
}

// otherBanUsing returns the rule of another active ban on the same IP through
// the same action, or "" if there is none.
func (e *Executor) otherBanUsing(ban database.Ban) string {
	others, err := e.db.ActiveBansForIP(ban.IP)
	if err != nil {
		log.Printf("executor: database error checking other bans of %s: %v", ban.IP, err)
		return ""
	}
	for _, other := range others {
		if other.Action == ban.Action && other.Rule != ban.Rule {
			return other.Rule
		}
	}
	return ""
}

// ── keeping the firewall in step with the database ───────────────────────────

// restoreBans makes the firewall match the database at startup. It runs in
// Start, before the executor's goroutines and the API, so nothing else is
// changing bans while it works.
func (e *Executor) restoreBans() {
	e.checkPF()
	e.loadAPIAnchor()

	// 1. Fresh, empty pf anchors. Anchors for actions no longer in
	//    actions.conf are cleared so they stop blocking.
	pfActions := e.actionsOfType(config.ActionTypePF)
	if existing, err := e.fw.Anchors(); err != nil {
		log.Printf("executor: listing pf anchors: %v", err)
	} else {
		for _, name := range existing {
			if !slices.Contains(pfActions, name) {
				log.Printf("executor: clearing pf anchor %s (action no longer configured)", pf.Anchor(name))
				if err := e.fw.Clear(name); err != nil {
					log.Printf("executor: %v", err)
				}
			}
		}
	}
	for _, name := range pfActions {
		rules, err := e.fw.Load(name, e.cfg.Actions.Actions[name])
		if err != nil {
			log.Printf("executor: ERROR: pf anchor %s was not loaded, so bans through action %q will not block anything: %v",
				pf.Anchor(name), name, err)
			continue
		}
		log.Printf("executor: pf anchor %s: %d rule(s): %s", pf.Anchor(name), len(rules), strings.Join(rules, "; "))
	}

	// 2. Remove anything left in exec action blocks (e.g. after a crash).
	e.flushExec("start")

	// 3. Bans saved by band before 0.4.0 have no action; give them the
	//    actions their rule bans with.
	e.expandLegacyBans()

	// 4. Bans that expired while band was stopped.
	e.processExpiredBans()

	// 5. Re-apply every active ban.
	bans, err := e.db.ActiveBans()
	if err != nil {
		log.Printf("executor: database error reading active bans; none restored: %v", err)
		return
	}

	pfAdds := make(map[string][]string) // action -> IPs, added in batches
	done := make(map[string]bool)       // "action ip" already applied
	applied, failed, dropped := 0, 0, 0

	for _, ban := range bans {
		if reason := e.staleReason(ban); reason != "" {
			log.Printf("executor: dropping ban of %s via %s (rule %q): %s", ban.IP, ban.Action, ban.Rule, reason)
			if err := e.db.DeleteBan(ban); err != nil {
				log.Printf("executor: database error removing ban for %s: %v", ban.IP, err)
			}
			dropped++
			continue
		}

		key := ban.Action + " " + ban.IP
		if done[key] {
			continue
		}
		done[key] = true

		if e.cfg.Actions.Actions[ban.Action].Type == config.ActionTypePF {
			pfAdds[ban.Action] = append(pfAdds[ban.Action], ban.IP)
			continue
		}
		if err := e.block(ban.IP, ban.Action, e.banVars(ban), false); err != nil {
			log.Printf("executor: restoring ban of %s via %s: %v", ban.IP, ban.Action, err)
			failed++
		} else {
			applied++
		}
	}

	var kill []string
	seen := make(map[string]bool)
	for name, ips := range pfAdds {
		if err := e.fw.Add(name, ips...); err != nil {
			log.Printf("executor: restoring %d address(es) to %s: %v", len(ips), pf.Anchor(name), err)
			failed += len(ips)
			continue
		}
		applied += len(ips)

		// pf's state table outlives band. A connection the IP opened while
		// band was stopped, or kept alive across a restart, would still be
		// passed by its state, so drop those as on a new ban.
		if !e.cfg.Actions.Actions[name].ShouldKillStates() {
			continue
		}
		for _, ip := range ips {
			if !seen[ip] {
				seen[ip] = true
				kill = append(kill, ip)
			}
		}
	}
	killed, err := e.fw.KillStates(kill...)
	if err != nil {
		log.Printf("executor: dropping connections of banned addresses: %v", err)
	}

	log.Printf("executor: restored bans from the database: %d block(s) applied, %d failed, %d dropped; "+
		"%d existing connection(s) dropped", applied, failed, dropped, killed)
}

// staleReason explains why a stored ban no longer applies after a
// configuration change, or returns "" if it is still valid.
func (e *Executor) staleReason(ban database.Ban) string {
	if e.cfg.Band.Bans.Ignored(ban.IP) {
		return "address is now on the ignore list"
	}
	action, ok := e.cfg.Actions.Actions[ban.Action]
	if !ok || (action.Type != config.ActionTypePF && action.Type != config.ActionTypeExec) {
		return "action no longer configured"
	}
	if ban.Origin != "" {
		p, ok := e.cfg.Band.Peer(ban.Origin)
		switch {
		case !ok:
			return "peer " + ban.Origin + " is no longer in band.conf"
		case !p.Receive:
			return "reports from peer " + ban.Origin + " are no longer used (receive no)"
		case ban.Rule == config.ManualRule && (p.Manual == nil || p.Manual.Action != ban.Action):
			return "peer " + ban.Origin + "'s manual setting no longer uses this action"
		}
	}
	if ban.Rule == config.ManualRule {
		return ""
	}
	rule, ok := e.cfg.Rules.Rules[ban.Rule]
	if !ok {
		return "rule no longer configured"
	}
	if !e.cfg.Rules.IsEnabled(ban.Rule) {
		return "rule is not enabled in " + config.RulesLocalFile
	}
	for _, ref := range rule.Actions {
		if ref.Name == ban.Action && ref.BantimeDuration > 0 {
			return ""
		}
	}
	return "rule no longer bans with this action"
}

// expandLegacyBans gives bans saved before 0.4.0 (one record per rule and IP)
// one record per banning action of their rule.
func (e *Executor) expandLegacyBans() {
	bans, err := e.db.LegacyBans()
	if err != nil {
		log.Printf("executor: database error reading bans from before 0.4.0: %v", err)
		return
	}
	for _, ban := range bans {
		var actions []string
		for _, ref := range e.cfg.Rules.Rules[ban.Rule].Actions {
			if ref.BantimeDuration > 0 {
				actions = append(actions, ref.Name)
			}
		}
		if err := e.db.ExpandLegacyBan(ban, actions); err != nil {
			log.Printf("executor: database error upgrading ban of %s: %v", ban.IP, err)
		}
	}
	if len(bans) > 0 {
		log.Printf("executor: upgraded %d ban(s) saved by an earlier version", len(bans))
	}
}

// clearBans removes every block band applied, at shutdown. The database is not
// changed, so the bans are restored on the next start.
func (e *Executor) clearBans() {
	e.mu.Lock()
	defer e.mu.Unlock()

	cleared := 0
	for _, name := range e.actionsOfType(config.ActionTypePF) {
		if err := e.fw.Clear(name); err != nil {
			log.Printf("executor: clearing %s at shutdown: %v", pf.Anchor(name), err)
			continue
		}
		cleared++
	}

	if pf.APIRuleset(e.cfg.Band.Listen) != "" {
		if err := e.fw.ClearAPI(); err != nil {
			log.Printf("executor: clearing %s at shutdown: %v", pf.APIAnchor, err)
		}
	}

	// exec actions: flush where possible, otherwise unban IP by IP.
	flushed := e.flushExec("stop")

	bans, err := e.db.ActiveBans()
	if err != nil {
		log.Printf("executor: database error reading active bans: %v", err)
		return
	}

	done := make(map[string]bool)
	for _, ban := range bans {
		action := e.cfg.Actions.Actions[ban.Action]
		key := ban.Action + " " + ban.IP
		if action.Type != config.ActionTypeExec || flushed[ban.Action] || done[key] {
			continue
		}
		done[key] = true
		if err := e.removeBlock(ban); err != nil {
			log.Printf("executor: removing block on %s at shutdown: %v", ban.IP, err)
		}
	}

	log.Printf("executor: cleared blocks at shutdown (%d pf anchor(s) cleared); %d ban(s) kept in the database",
		cleared, len(bans))
}

// checkPF warns at startup if pf would not act on band's anchors.
func (e *Executor) checkPF() {
	api := pf.APIRuleset(e.cfg.Band.Listen) != ""
	if len(e.actionsOfType(config.ActionTypePF)) == 0 && !api {
		return
	}
	for _, warning := range e.fw.Check(api) {
		log.Printf("executor: warning: %s", warning)
	}
}

// loadAPIAnchor lets loopback, the peers and each listener's allow list
// reach the API, and blocks everyone else from its ports (see
// pf.APIRuleset). With every listener on loopback the anchor is cleared.
func (e *Executor) loadAPIAnchor() {
	rules, err := e.fw.LoadAPI(pf.APIRuleset(e.cfg.Band.Listen))
	switch {
	case err != nil:
		log.Printf("executor: ERROR: pf anchor %s was not loaded, so pf does not limit who reaches the API: %v",
			pf.APIAnchor, err)
	case len(rules) > 0:
		log.Printf("executor: pf anchor %s: %d rule(s): %s", pf.APIAnchor, len(rules), strings.Join(rules, "; "))
	}
}

// actionsOfType returns the names of all actions of one type, sorted.
func (e *Executor) actionsOfType(actionType string) []string {
	var names []string
	for name, a := range e.cfg.Actions.Actions {
		if a.Type == actionType {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// flushExec runs the flush command of every exec action that has one, and
// returns those that flushed successfully.
func (e *Executor) flushExec(when string) map[string]bool {
	ok := make(map[string]bool)
	for _, name := range e.actionsOfType(config.ActionTypeExec) {
		action := e.cfg.Actions.Actions[name]
		if action.Flush == "" {
			continue
		}
		if err := runCommand(action.Flush, map[string]string{"hostname": e.hostname}); err != nil {
			log.Printf("executor: %s: flush for action %q failed: %v", when, name, err)
			continue
		}
		ok[name] = true
	}
	return ok
}

// ── templates and commands ───────────────────────────────────────────────────

// vars builds the template variables for one action of a violation.
// bantime is the bantime actually used, after any repeat-offender increase.
func (e *Executor) vars(v evaluator.Violation, bantime time.Duration) map[string]string {
	vars := map[string]string{
		"username": "",
		"email":    "",
		"time":     v.Match.Time.Format(time.RFC3339),
	}
	for k, val := range v.Match.Captures {
		vars[k] = val
	}
	vars["ip"] = v.IP // the validated form, never the raw capture
	vars["rule"] = v.Match.RuleName
	vars["filter"] = v.Match.FilterName
	vars["file"] = v.Match.FilePath
	vars["line"] = v.Match.Line
	vars["count"] = strconv.Itoa(v.Count)
	vars["bantime"] = ""
	vars["bantime_seconds"] = ""
	if bantime > 0 {
		vars["bantime"] = formatDuration(bantime)
		vars["bantime_seconds"] = strconv.Itoa(int(bantime.Seconds()))
	}
	vars["hostname"] = e.hostname
	return vars
}

// banVars builds template variables for applying or removing a stored ban.
// The log line that caused the ban is not stored with it, so match-specific
// variables are empty. {bantime} is the ban's full length and
// {bantime_seconds} the time remaining.
func (e *Executor) banVars(ban database.Ban) map[string]string {
	remaining := max(int(time.Until(ban.ExpiresAt).Seconds()), 0)
	return map[string]string{
		"ip":              ban.IP,
		"rule":            ban.Rule,
		"bantime":         formatDuration(ban.ExpiresAt.Sub(ban.BannedAt)),
		"bantime_seconds": strconv.Itoa(remaining),
		"hostname":        e.hostname,
		"username":        "",
		"email":           "",
		"time":            "",
		"filter":          "",
		"file":            "",
		"line":            "",
		"count":           "",
	}
}

// formatDuration writes a duration the way band.conf does: 90s, 5m, 12h, 3d.
func formatDuration(d time.Duration) string {
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d >= time.Minute && d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	default:
		return fmt.Sprintf("%ds", int(d.Round(time.Second).Seconds()))
	}
}

// sendEmail pipes a message to the MTA.
func (e *Executor) sendEmail(action config.ActionEntry, vars map[string]string) error {
	var msg bytes.Buffer
	if action.From != "" {
		fmt.Fprintf(&msg, "From: %s\n", headerSafe(action.From))
	}
	fmt.Fprintf(&msg, "To: %s\n", headerSafe(action.To))
	fmt.Fprintf(&msg, "Subject: %s\n", headerSafe(expand(action.Subject, vars)))
	fmt.Fprintf(&msg, "Date: %s\n", time.Now().Format(time.RFC1123Z))
	msg.WriteString("Content-Type: text/plain; charset=UTF-8\n")
	msg.WriteString("Auto-Submitted: auto-generated\n\n")
	msg.WriteString(expand(action.Body, vars))
	msg.WriteString("\n")

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	// -t: take recipients from the headers; -i: a lone "." is not end of input.
	cmd := exec.CommandContext(ctx, e.cfg.Band.MTA.Path, "-t", "-i")
	cmd.Stdin = &msg
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", e.cfg.Band.MTA.Path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runCommand expands a command template and runs it without a shell.
func runCommand(template string, vars map[string]string) error {
	args := buildArgs(template, vars)
	if len(args) == 0 {
		return fmt.Errorf("command is empty")
	}

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("command %q failed: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// buildArgs splits the template into words first, then expands variables in
// each word, so a substituted value always stays inside one argument.
func buildArgs(template string, vars map[string]string) []string {
	words := strings.Fields(template)
	args := make([]string, len(words))
	for i, w := range words {
		args[i] = expand(w, vars)
	}
	return args
}

// expand replaces {name} placeholders with values from vars in a single pass,
// so text inserted from one value is never re-scanned for placeholders.
// Unknown placeholders are left as they are.
func expand(s string, vars map[string]string) string {
	var b strings.Builder
	for {
		open := strings.IndexByte(s, '{')
		if open < 0 {
			break
		}
		end := strings.IndexByte(s[open:], '}')
		if end < 0 {
			break
		}
		end += open
		name := s[open+1 : end]
		if val, ok := vars[name]; ok {
			b.WriteString(s[:open])
			b.WriteString(val)
		} else {
			b.WriteString(s[:end+1])
		}
		s = s[end+1:]
	}
	b.WriteString(s)
	return b.String()
}

// headerSafe removes line breaks so log data cannot inject mail headers.
func headerSafe(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(s)), " ")
}
