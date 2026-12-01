package config

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// LogsConfig holds the contents of logs.conf.
type LogsConfig struct {
	Logs map[string]LogEntry
}

// LogEntry defines a named log: one or more files to watch. Each path may
// contain shell-style wildcards (e.g. /var/log/nginx/*access.log). Band
// expands wildcards at startup and rescans every minute so new log files are
// picked up without a restart. A rule using the log reads every file that
// any of its paths match, with one rate count; a file matched by more than
// one path is read once.
type LogEntry struct {
	Paths []string
}

// Describe writes the paths for messages and band -t.
func (l LogEntry) Describe() string {
	return strings.Join(l.Paths, " ")
}

// loadLogsConfig reads logs.conf: one "log NAME PATH [PATH ...];" line per
// log.
func loadLogsConfig(path string) (LogsConfig, error) {
	cfg := LogsConfig{Logs: map[string]LogEntry{}}
	dirs, err := readDirectives(path)
	if err != nil {
		return cfg, err
	}
	const usage = "log takes a name and one or more paths, e.g. log authlog /var/log/auth.log;"
	lines := map[string]int{}
	for _, d := range dirs {
		if d.Name != "log" {
			return cfg, errAt(d.Line, "unknown directive %q; logs.conf takes log, e.g. %s", d.Name, usage[len("log takes a name and one or more paths, e.g. "):])
		}
		if err := noBlock(d, ""); err != nil {
			return cfg, err
		}
		if err := minArgs(d, 2, "", usage); err != nil {
			return cfg, err
		}
		name, err := word(d, 0, "", "a log name")
		if err != nil {
			return cfg, err
		}
		prefix := fmt.Sprintf("log %q: ", name)
		var paths []string
		for i := 1; i < len(d.Args); i++ {
			p, err := value(d, i, prefix)
			if err != nil {
				return cfg, err
			}
			if !filepath.IsAbs(p) {
				return cfg, argErr(d, i, "%s%q must be an absolute path", prefix, p)
			}
			// Catch malformed wildcards (e.g. an unclosed "[") at startup.
			if _, err := filepath.Match(p, ""); err != nil {
				return cfg, argErr(d, i, "%smalformed wildcard in %q: %v", prefix, p, err)
			}
			if slices.Contains(paths, p) {
				return cfg, argErr(d, i, "%s%s is given twice", prefix, p)
			}
			paths = append(paths, p)
		}
		if first, dup := lines[name]; dup {
			return cfg, errAt(d.Line, "log %q already defined at line %d", name, first)
		}
		lines[name] = d.Line
		cfg.Logs[name] = LogEntry{Paths: paths}
	}
	if len(cfg.Logs) == 0 {
		return cfg, fmt.Errorf("defines no logs; add at least one, e.g. log authlog /var/log/auth.log;")
	}
	return cfg, nil
}
