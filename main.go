// band watches log files for abusive behaviour, rate limits it per source
// IP, and runs configured actions such as banning the IP or sending email.
//
// Usage:
//
//	band [-c configdir] [-t] [-v] [-V]          run the daemon
//	band [-c configdir] bans [PATTERN]          list active bans, optionally
//	                                            only addresses containing PATTERN
//	band [-c configdir] ban IP ACTION [BANTIME] ban an address by hand
//	band [-c configdir] unban IP                lift every ban of an address
//	band [-c configdir] peers                   show the peers and what they were sent
//
//	-c dir  configuration directory (default /usr/local/etc/band)
//	-t      check the configuration, show the enabled rules' settings, and exit
//	-v      verbose: log every match with its running count
//	-V      print the version and exit
//
// The bans, ban and unban commands talk to the running daemon through its
// REST API, using the address and first user in band.conf.
//
// For compatibility, a configuration directory may also be given as the
// only positional argument.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bsdadmin-org/band/config"
	"github.com/bsdadmin-org/band/database"
	"github.com/bsdadmin-org/band/evaluator"
	"github.com/bsdadmin-org/band/executor"
	"github.com/bsdadmin-org/band/logwatcher"
	"github.com/bsdadmin-org/band/matcher"
	"github.com/bsdadmin-org/band/peer"
	"github.com/bsdadmin-org/band/server"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// pruneInterval is how often old violation history is deleted.
const pruneInterval = time.Hour

func main() {
	cfgDir := flag.String("c", config.DefaultDir, "configuration `directory`")
	testOnly := flag.Bool("t", false, "check the configuration and exit")
	verbose := flag.Bool("v", false, "log every match with its running count")
	showVersion := flag.Bool("V", false, "print the version and exit")
	flag.Usage = usage
	flag.Parse()

	if *showVersion {
		fmt.Println("band", version)
		return
	}
	if flag.NArg() > 0 && isClientCommand(flag.Arg(0)) {
		cfg, err := config.Load(*cfgDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "band: configuration error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(runClient(cfg, flag.Args()))
	}
	if flag.NArg() > 1 {
		flag.Usage()
		os.Exit(64)
	}
	if flag.NArg() == 1 {
		*cfgDir = flag.Arg(0)
	}

	cfg, err := config.Load(*cfgDir)
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}
	if *testOnly {
		fmt.Printf("band: configuration in %s is valid (%d logs, %d filters, %d actions, %d rules)\n",
			cfg.Dir, len(cfg.Logs.Logs), len(cfg.Filters.Filters), len(cfg.Actions.Actions), len(cfg.Rules.Rules))
		fmt.Println(rulesSummary(cfg))
		for _, line := range selfPeers(cfg) {
			fmt.Println(line)
		}
		for _, name := range cfg.Rules.EnabledNames() {
			fmt.Println()
			for _, line := range cfg.DescribeRule(name) {
				fmt.Println(line)
			}
		}
		return
	}

	if err := run(cfg, *verbose); err != nil {
		log.Fatalf("%v", err)
	}
}

// selfPeers says which peer blocks are this server, and so not used.
func selfPeers(cfg *config.Config) []string {
	var out []string
	for _, p := range cfg.Band.Self {
		out = append(out, fmt.Sprintf("peer %s is this server (address %s): not used here", p.Name, p.SelfAddr))
	}
	return out
}

func run(cfg *config.Config, verbose bool) error {
	log.Printf("band %s starting (config %s)", version, cfg.Dir)
	log.Print(rulesSummary(cfg))
	for _, name := range cfg.Rules.EnabledNames() {
		if parts := cfg.Rules.Rules[name].Overridden; len(parts) > 0 {
			log.Printf("rule %q: set in %s: %s", name, config.RulesLocalFile, strings.Join(parts, ", "))
		}
	}
	for _, line := range selfPeers(cfg) {
		log.Print(line)
	}
	if !cfg.Rules.HasLocal {
		log.Printf("note: no %s, so every rule runs; list the rules you want in %s to choose",
			config.RulesLocalFile, config.RulesLocalFile)
	}
	if len(cfg.Rules.EnabledNames()) == 0 {
		log.Printf("warning: no rules are enabled, so band will not act on anything; enable rules in %s",
			config.RulesLocalFile)
	}

	if err := os.MkdirAll(filepath.Dir(cfg.Band.Database.Path), 0750); err != nil {
		return fmt.Errorf("could not create database directory: %w", err)
	}
	db, err := database.Open(cfg.Band.Database.Path)
	if err != nil {
		return fmt.Errorf("could not open database %s: %w", cfg.Band.Database.Path, err)
	}
	defer db.Close()

	if err := db.ResetLogStatus(); err != nil {
		return fmt.Errorf("could not reset log status: %w", err)
	}

	// All matchers feed a single channel read by the evaluator.
	merged := make(chan matcher.Match, 512)

	// Start the executor before any log is read. Start rebuilds the block
	// list from the database, so every active ban is in force before band
	// begins acting on new log lines.
	eval := evaluator.New(merged, cfg, db, verbose)
	exe := executor.New(eval.Violations, cfg, db)
	peers := peer.New(cfg, db, version)
	exe.SetPeers(peers)
	exe.Start()
	eval.Start()
	peers.Start()

	// Open the API's addresses now, so they are logged after the pf rules
	// and a port in use stops band before it reads any log.
	srv := server.New(cfg, db, exe, peers, version)
	serverErr := make(chan error, 1)
	listenErr := srv.Listen()
	if listenErr != nil {
		serverErr <- listenErr
	} else {
		go func() { serverErr <- srv.Serve() }()
	}

	// One logwatcher and one matcher per log that at least one rule uses.
	var fanIn sync.WaitGroup
	var managers []*logwatcher.Manager
	var matchers []*matcher.Matcher

	rulesByLog, err := buildRules(cfg)
	if err != nil {
		return err
	}

	for _, logName := range slices.Sorted(maps.Keys(rulesByLog)) {
		if listenErr != nil {
			break // band is stopping; read no log
		}
		rules := rulesByLog[logName]
		entry := cfg.Logs.Logs[logName]

		mgr := logwatcher.New(logName, entry.Paths, db)
		m := matcher.New(mgr.Lines, rules)
		managers = append(managers, mgr)
		matchers = append(matchers, m)

		fanIn.Add(1)
		go func(out <-chan matcher.Match) {
			defer fanIn.Done()
			for match := range out {
				merged <- match
			}
		}(m.Matches)

		mgr.Start()
		m.Start()
		log.Printf("log %q (%s): %d rule(s)", logName, entry.Describe(), len(rules))
	}

	go func() {
		fanIn.Wait()
		close(merged)
	}()
	if listenErr == nil {
		log.Printf("band %s ready: following %d log(s)", version, len(managers))
	}

	// Hourly removal of violation history older than database.retention.
	housekeepingStop := make(chan struct{})
	historyRetention := max(cfg.Band.Database.RetentionDuration, cfg.Band.Bans.Repeat.LookbackDuration)
	go housekeeping(db, cfg.Band.Database.RetentionDuration, historyRetention, housekeepingStop)

	// SIGHUP is reserved for daemon(8) log reopening; ignore it if it reaches us.
	signal.Ignore(syscall.SIGHUP)
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGTERM, syscall.SIGINT)

	var runErr error
	select {
	case sig := <-quit:
		log.Printf("received %s, shutting down", sig)
	case err := <-serverErr:
		if err != nil {
			runErr = fmt.Errorf("HTTP server: %w", err)
			log.Printf("%v; shutting down", runErr)
		}
	}

	// Stop accepting API requests, then stop the pipeline from the source
	// end so nothing is left sending into a channel nobody reads.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("HTTP shutdown: %v", err)
	}

	close(housekeepingStop)
	for _, mgr := range managers {
		mgr.Stop()
	}
	for _, m := range matchers {
		m.Stop()
	}
	eval.Stop()
	exe.Stop() // removes band's blocks; the database keeps the bans for next start
	peers.Stop()

	log.Println("band stopped")
	return runErr
}

// buildRules groups the configured rules by log name and compiles each
// rule's filters with the variables the rule supplies.
func buildRules(cfg *config.Config) (map[string][]matcher.Rule, error) {
	byLog := make(map[string][]matcher.Rule)

	// Only enabled rules run, so only their logs are watched.
	for _, ruleName := range cfg.Rules.EnabledNames() {
		rule := cfg.Rules.Rules[ruleName]

		var filters []matcher.Filter
		for _, ref := range rule.Filters {
			entry := cfg.Filters.Filters[ref.Name]
			pattern, err := config.CompilePattern(entry.Pattern, ref.Vars)
			if err != nil {
				return nil, fmt.Errorf("rule %q filter %q: %w", ruleName, ref.Name, err)
			}
			filters = append(filters, matcher.Filter{
				Name:    ref.Name,
				Pattern: pattern,
				Capture: entry.CompiledCapture,
			})
		}

		byLog[rule.Log] = append(byLog[rule.Log], matcher.Rule{Name: ruleName, Filters: filters})
	}

	return byLog, nil
}

// rulesSummary says how many rules run and lists the ones that do not.
func rulesSummary(cfg *config.Config) string {
	enabled := cfg.Rules.EnabledNames()
	disabled := cfg.Rules.DisabledNames()
	msg := fmt.Sprintf("band: %d of %d rules enabled", len(enabled), len(cfg.Rules.Rules))
	if len(enabled) > 0 {
		msg += ": " + strings.Join(enabled, ", ")
	}
	if len(disabled) > 0 {
		msg += fmt.Sprintf("\nband: not enabled (add to %s to run): %s",
			config.RulesLocalFile, strings.Join(disabled, ", "))
	}
	return msg
}

// housekeeping deletes violations older than retention and ban history older
// than historyRetention, every hour.
func housekeeping(db *database.DB, retention, historyRetention time.Duration, stop <-chan struct{}) {
	ticker := time.NewTicker(pruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			n, err := db.Prune(retention, historyRetention)
			if err != nil {
				log.Printf("housekeeping: prune failed: %v", err)
			} else if n > 0 {
				log.Printf("housekeeping: removed %d violation(s) older than %s", n, retention)
			}
		}
	}
}
