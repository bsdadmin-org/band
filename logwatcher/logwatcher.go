// Package logwatcher follows log files and delivers complete new lines to a
// channel, much like "tail -F".
//
// One Manager handles one logs.conf entry: one or more paths, each a single
// file or a wildcard pattern. A file matched by more than one of them is
// followed once, so its lines are never counted twice.
//
// Single file:
//   - Missing at startup, or disappears and does not come back: the error is
//     written to band's log once and recorded in log_status as "missing".
//     The file is retried every minute.
//
// Wildcard pattern:
//   - No matching files: recorded in log_status as "pending".
//   - The pattern is rescanned every minute and new files are picked up.
//   - A matched file that disappears is dropped silently and its log_status
//     row is removed.
//
// Rotation by newsyslog (rename, then create) and recreation by an
// application (delete, then create) are both followed by reopening the path
// by name. Truncation is detected and reading restarts at the top of the file.
// Partial lines are held back until their newline arrives.
package logwatcher

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/bsdadmin-org/band/database"
)

const (
	// rescanInterval is how often missing files are retried and wildcard
	// patterns are rescanned.
	rescanInterval = time.Minute

	// pollInterval is a safety net: even if a filesystem event is missed,
	// new data and replaced files are noticed within this interval.
	pollInterval = 5 * time.Second

	// reopenGrace is how long to wait for a rotated or deleted file to
	// reappear before handing it back to the minute-by-minute rescan.
	reopenGrace = 10 * time.Second
	reopenStep  = 250 * time.Millisecond

	// startWait caps how long Start waits for the files to be opened, in
	// case one blocks (a FIFO with no writer).
	startWait = 5 * time.Second

	// maxLineLength caps a single log line. Longer lines are truncated.
	maxLineLength = 64 * 1024
)

// LineEvent is one complete log line and where it came from.
type LineEvent struct {
	Line     string
	FilePath string
	Time     time.Time
}

// IsWildcard reports whether path contains a glob character.
func IsWildcard(path string) bool {
	return strings.ContainsAny(path, "*?[")
}

// Manager follows every file matched by one logs.conf entry and sends their
// lines to Lines. Lines is closed after Stop returns.
type Manager struct {
	Lines chan LineEvent

	name     string   // log name from logs.conf
	patterns []string // paths and wildcard patterns
	db       *database.DB

	// Only the run goroutine touches these.
	watchers map[string]*fileWatcher // by file path
	scanned  bool                    // the initial scan has happened
	missing  map[string]bool         // single files last found missing (avoids log spam)

	wg    sync.WaitGroup
	stop  chan struct{}
	ready chan struct{} // closed once the initial scan's files are open
	done  chan struct{}
}

// New creates a Manager for one logs.conf entry with one or more paths.
func New(name string, paths []string, db *database.DB) *Manager {
	return &Manager{
		Lines:    make(chan LineEvent, 256),
		name:     name,
		patterns: paths,
		db:       db,
		watchers: make(map[string]*fileWatcher),
		missing:  make(map[string]bool),
		stop:     make(chan struct{}),
		ready:    make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// statusName is the log_status row for a path or pattern: the log's name
// when it has one path (as before), otherwise NAME:PATH, so each path of
// the entry shows on its own.
func (m *Manager) statusName(pattern string) string {
	if len(m.patterns) == 1 {
		return m.name
	}
	return m.name + ":" + pattern
}

// Start begins monitoring in a background goroutine. It returns once the
// files there are now are open and watched, or have failed, so that no line
// written after Start returns is missed; it waits at most startWait.
func (m *Manager) Start() {
	go m.run()
	select {
	case <-m.ready:
	case <-time.After(startWait):
	}
}

// Stop stops all file watchers and waits for them to exit.
func (m *Manager) Stop() {
	close(m.stop)
	<-m.done
}

func (m *Manager) run() {
	defer close(m.done)
	defer close(m.Lines) // safe: runs after wg.Wait, so no watcher can still send
	defer m.wg.Wait()

	m.scan()
	for _, w := range m.watchers {
		select {
		case <-w.opened:
		case <-w.done:
		case <-m.stop:
		}
	}
	close(m.ready)

	ticker := time.NewTicker(rescanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			m.scan()
		}
	}
}

func (m *Manager) scan() {
	// Forget watchers that have exited (file gone, or failed to open).
	for path, w := range m.watchers {
		select {
		case <-w.done:
			delete(m.watchers, path)
		default:
		}
	}

	// Every file the wildcard patterns match now.
	current := make(map[string]bool)
	for _, p := range m.patterns {
		if IsWildcard(p) {
			m.scanWildcard(p, current)
		}
	}

	// Stop watching wildcard files that no longer match any pattern.
	for path, w := range m.watchers {
		if w.wildcard && !current[path] {
			w.close()
			delete(m.watchers, path)
		}
	}

	for _, p := range m.patterns {
		if !IsWildcard(p) {
			m.scanSingle(p)
		}
	}
	for _, path := range sortedKeys(current) {
		if _, watching := m.watchers[path]; !watching {
			m.startWatcher(m.name+":"+path, path, true)
		}
	}
	m.scanned = true
}

func (m *Manager) scanSingle(path string) {
	if _, watching := m.watchers[path]; watching {
		return
	}

	if _, err := os.Stat(path); err != nil {
		msg := err.Error()
		if !m.missing[path] {
			log.Printf("logwatcher: %s: %s is not available (%v); retrying every %s",
				m.name, path, err, rescanInterval)
			m.missing[path] = true
		}
		setStatus(m.db, m.statusName(path), path, database.StatusMissing, nil, &msg)
		return
	}

	delete(m.missing, path)
	m.startWatcher(m.statusName(path), path, false)
}

// scanWildcard adds the regular files a pattern matches to current, and
// records the pattern as pending while it matches nothing.
func (m *Manager) scanWildcard(pattern string, current map[string]bool) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		log.Printf("logwatcher: %s: invalid wildcard %q: %v", m.name, pattern, err)
		return
	}

	found := false
	for _, path := range matches {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			current[path] = true
			found = true
		}
	}

	if !found {
		setStatus(m.db, m.statusName(pattern), pattern, database.StatusPending, nil, nil)
		return
	}
	// Files exist, so the pattern-level "pending" row no longer applies.
	if err := m.db.DeleteLogStatus(m.statusName(pattern)); err != nil {
		log.Printf("logwatcher: database error: %v", err)
	}
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (m *Manager) startWatcher(name, path string, wildcard bool) {
	w := &fileWatcher{
		name:      name,
		path:      path,
		wildcard:  wildcard,
		fromStart: m.scanned, // files that appear after startup are read from the top
		lines:     m.Lines,
		db:        m.db,
		stop:      m.stop,
		quit:      make(chan struct{}),
		opened:    make(chan struct{}),
		done:      make(chan struct{}),
	}
	m.watchers[path] = w

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		w.run()
	}()
}

// ── fileWatcher ──────────────────────────────────────────────────────────────

// fileWatcher follows one concrete file.
type fileWatcher struct {
	name      string // log_status row name
	path      string
	wildcard  bool
	fromStart bool

	lines chan<- LineEvent
	db    *database.DB

	stop   <-chan struct{} // closed when band shuts down
	quit   chan struct{}   // closed when the Manager drops this file
	opened chan struct{}   // closed once the file is open and watched
	done   chan struct{}   // closed when run returns

	file    *os.File
	reader  *bufio.Reader
	partial string // text read after the last newline
}

// close asks the watcher to stop. Safe to call more than once.
func (w *fileWatcher) close() {
	select {
	case <-w.quit:
	default:
		close(w.quit)
	}
}

func (w *fileWatcher) run() {
	defer close(w.done)
	defer w.closeFile()

	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		w.failed(fmt.Errorf("could not create watcher: %w", err))
		return
	}
	defer fsw.Close()

	if err := w.open(w.fromStart); err != nil {
		w.failed(err)
		return
	}
	if err := fsw.Add(w.path); err != nil {
		w.failed(fmt.Errorf("could not watch: %w", err))
		return
	}

	w.markActive()
	log.Printf("logwatcher: watching %s", w.path)
	close(w.opened)
	if !w.readLines() {
		return
	}

	poll := time.NewTicker(pollInterval)
	defer poll.Stop()

	for {
		select {
		case <-w.stop:
			return

		case <-w.quit:
			w.forget()
			return

		case ev, ok := <-fsw.Events:
			if !ok {
				return
			}
			// Rename = newsyslog rotation, Remove = file deleted. A late event
			// for a file we have already replaced is ignored by replaced().
			if ev.Has(fsnotify.Rename) || ev.Has(fsnotify.Remove) {
				if w.replaced() && !w.reopen(fsw) {
					return
				}
				continue
			}
			// FreeBSD's kqueue reports truncation as an attribute change
			// (NOTE_ATTRIB, fsnotify's Chmod), not as a write, so check
			// for truncation on both. Otherwise a file truncated and then
			// refilled to its old size before the next write event would
			// look unchanged, and the new lines would be missed.
			if ev.Has(fsnotify.Write) || ev.Has(fsnotify.Chmod) {
				w.checkTruncated()
				if !w.readLines() {
					return
				}
			}

		case err, ok := <-fsw.Errors:
			if !ok {
				return
			}
			log.Printf("logwatcher: %s: watcher error: %v", w.path, err)

		case <-poll.C:
			if w.replaced() {
				if !w.reopen(fsw) {
					return
				}
				continue
			}
			w.checkTruncated()
			if !w.readLines() {
				return
			}
		}
	}
}

// open opens the file, positioned at the end unless fromStart is set.
func (w *fileWatcher) open(fromStart bool) error {
	f, err := os.Open(w.path)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return fmt.Errorf("%s is not a regular file", w.path)
	}
	if !fromStart {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			f.Close()
			return err
		}
	}
	w.file = f
	w.reader = bufio.NewReaderSize(f, 64*1024)
	w.partial = ""
	return nil
}

func (w *fileWatcher) closeFile() {
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}
}

// replaced reports whether the path now refers to a different file than the
// one we have open (rotated, deleted, or recreated).
func (w *fileWatcher) replaced() bool {
	onDisk, err := os.Stat(w.path)
	if err != nil {
		return true
	}
	open, err := w.file.Stat()
	if err != nil {
		return true
	}
	return !os.SameFile(onDisk, open)
}

// reopen finishes reading the old file, then waits up to reopenGrace for the
// path to reappear and opens the new file from the top. It returns false if
// the watcher should exit.
func (w *fileWatcher) reopen(fsw *fsnotify.Watcher) bool {
	// Lines written just before rotation are still in the old file.
	if !w.readLines() || !w.flushPartial() {
		return false
	}
	_ = fsw.Remove(w.path) // may fail if the watch already went away
	w.closeFile()

	deadline := time.Now().Add(reopenGrace)
	for {
		if err := w.open(true); err == nil {
			if err := fsw.Add(w.path); err == nil {
				w.markActive()
				log.Printf("logwatcher: reopened %s", w.path)
				return w.readLines()
			}
			w.closeFile()
		}

		if time.Now().After(deadline) {
			break
		}

		select {
		case <-w.stop:
			return false
		case <-w.quit:
			w.forget()
			return false
		case <-time.After(reopenStep):
		}
	}

	if w.wildcard {
		log.Printf("logwatcher: %s is gone; no longer watching it", w.path)
		w.forget()
	} else {
		msg := "file disappeared and was not recreated"
		log.Printf("logwatcher: %s: %s; retrying every %s", w.path, msg, rescanInterval)
		setStatus(w.db, w.name, w.path, database.StatusMissing, nil, &msg)
	}
	return false
}

// checkTruncated restarts from the top if the file shrank below our offset,
// which happens when a file is truncated in place rather than rotated.
func (w *fileWatcher) checkTruncated() {
	info, err := w.file.Stat()
	if err != nil {
		return
	}
	pos, err := w.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return
	}
	if info.Size() < pos-int64(w.reader.Buffered()) {
		log.Printf("logwatcher: %s was truncated; reading from the start", w.path)
		if _, err := w.file.Seek(0, io.SeekStart); err == nil {
			w.reader.Reset(w.file)
			w.partial = ""
		}
	}
}

// readLines sends every complete line available. Text after the last newline
// is kept in w.partial until the rest of the line is written. It returns false
// if the watcher is stopping.
func (w *fileWatcher) readLines() bool {
	for {
		chunk, err := w.reader.ReadString('\n')
		if chunk != "" {
			if err == nil {
				line := w.partial + chunk
				w.partial = ""
				if !w.emit(line) {
					return false
				}
			} else {
				w.partial += chunk
				if len(w.partial) > maxLineLength {
					if !w.emit(w.partial) {
						return false
					}
					w.partial = ""
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("logwatcher: %s: read error: %v", w.path, err)
			}
			return true
		}
	}
}

// flushPartial sends any unterminated final line of a file being retired.
func (w *fileWatcher) flushPartial() bool {
	if w.partial == "" {
		return true
	}
	line := w.partial
	w.partial = ""
	return w.emit(line)
}

func (w *fileWatcher) emit(line string) bool {
	line = strings.TrimRight(line, "\r\n")
	if len(line) > maxLineLength {
		line = line[:maxLineLength]
	}
	select {
	case w.lines <- LineEvent{Line: line, FilePath: w.path, Time: time.Now()}:
		return true
	case <-w.stop:
		return false
	case <-w.quit:
		return false
	}
}

func (w *fileWatcher) markActive() {
	now := time.Now()
	setStatus(w.db, w.name, w.path, database.StatusActive, &now, nil)
}

// failed records a failure to open or watch the file.
func (w *fileWatcher) failed(err error) {
	if w.wildcard && errors.Is(err, fs.ErrNotExist) {
		// A wildcard match vanished between the glob and the open.
		w.forget()
		return
	}
	msg := err.Error()
	log.Printf("logwatcher: %s: %v", w.path, err)
	setStatus(w.db, w.name, w.path, database.StatusMissing, nil, &msg)
}

// forget removes a wildcard file's log_status row.
func (w *fileWatcher) forget() {
	if !w.wildcard {
		return
	}
	if err := w.db.DeleteLogStatus(w.name); err != nil {
		log.Printf("logwatcher: database error: %v", err)
	}
}

func setStatus(db *database.DB, name, path, status string, seen *time.Time, msg *string) {
	if err := db.UpsertLogStatus(name, path, status, seen, msg); err != nil {
		log.Printf("logwatcher: database error updating status of %s: %v", name, err)
	}
}
