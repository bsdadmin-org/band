// Package database manages the SQLite database band uses to track log file
// status, rule violations, rate-limit triggers, bans, and ban history.
package database

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, registers as "sqlite"
)

// Log file status values stored in log_status.status.
const (
	StatusActive  = "active"  // file exists and is being watched
	StatusMissing = "missing" // non-wildcard file not found; retried every minute
	StatusPending = "pending" // wildcard pattern has no matching files yet
)

// DB wraps the SQLite connection and provides typed query methods.
type DB struct {
	db *sql.DB
}

// LogStatus is the current monitoring status of one log file.
type LogStatus struct {
	Name      string
	Path      string
	Status    string
	LastSeen  *time.Time // nil if the file has never been opened
	LastError *string    // nil when status is active
	UpdatedAt time.Time
}

// Ban is one block of one IP by one action, on behalf of one rule (or of
// "manual" for bans made by hand).
type Ban struct {
	Rule      string
	IP        string
	Action    string // "" only for bans carried over from before 0.4.0
	BannedAt  time.Time
	ExpiresAt time.Time
	Origin    string // the peer whose report made the ban; "" for this server's own
}

// Violation is one recorded rule match.
type Violation struct {
	ID        int64
	Rule      string
	IP        string
	Filter    string
	Username  *string
	Email     *string
	Line      string
	Timestamp time.Time
}

// Open opens or creates the SQLite database at path and creates or upgrades
// its tables.
func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("could not open database: %w", err)
	}

	// SQLite allows one writer at a time. A single shared connection
	// serialises access inside band and avoids "database is locked" errors.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL",   // readers do not block the writer
		"PRAGMA synchronous = NORMAL", // safe with WAL, much faster than FULL
		"PRAGMA busy_timeout = 5000",  // wait if sqlite3(1) holds a lock
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}

	d := &DB{db: db}
	if err := d.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migration failed: %w", err)
	}

	return d, nil
}

// Close closes the database connection.
func (d *DB) Close() error {
	return d.db.Close()
}

func (d *DB) migrate() error {
	if err := d.upgradeBansTable(); err != nil {
		return fmt.Errorf("upgrading bans table: %w", err)
	}
	if err := d.addOriginColumn(); err != nil {
		return fmt.Errorf("adding origin to bans table: %w", err)
	}

	_, err := d.db.Exec(`
		CREATE TABLE IF NOT EXISTS log_status (
			name        TEXT    PRIMARY KEY,
			path        TEXT    NOT NULL,
			status      TEXT    NOT NULL,
			last_seen   INTEGER,
			last_error  TEXT,
			updated_at  INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS violations (
			id        INTEGER PRIMARY KEY AUTOINCREMENT,
			rule      TEXT    NOT NULL,
			ip        TEXT    NOT NULL,
			filter    TEXT    NOT NULL,
			username  TEXT,
			email     TEXT,
			line      TEXT    NOT NULL,
			timestamp INTEGER NOT NULL
		);

		-- When a rule last fired for an IP. Violations at or before this time
		-- no longer count toward the rate limit, so a rule without a ban does
		-- not re-fire on every following match.
		CREATE TABLE IF NOT EXISTS triggers (
			rule         TEXT    NOT NULL,
			ip           TEXT    NOT NULL,
			triggered_at INTEGER NOT NULL,
			PRIMARY KEY (rule, ip)
		);

		-- Active bans: one row per rule, IP and action, so each action keeps
		-- its own expiry time.
		CREATE TABLE IF NOT EXISTS bans (
			rule       TEXT    NOT NULL,
			ip         TEXT    NOT NULL,
			action     TEXT    NOT NULL,
			banned_at  INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			origin     TEXT    NOT NULL DEFAULT '',
			PRIMARY KEY (rule, ip, action)
		);

		-- Reports waiting to be sent to peers, oldest first. A row is
		-- deleted once the peer has accepted it.
		CREATE TABLE IF NOT EXISTS peer_outbox (
			id      INTEGER PRIMARY KEY AUTOINCREMENT,
			peer    TEXT    NOT NULL,
			event   TEXT    NOT NULL,
			created INTEGER NOT NULL
		);

		CREATE INDEX IF NOT EXISTS idx_peer_outbox_peer
			ON peer_outbox (peer, id);

		-- Every time an IP was banned, for lengthening repeat offenders' bans.
		CREATE TABLE IF NOT EXISTS ban_history (
			id        INTEGER PRIMARY KEY AUTOINCREMENT,
			ip        TEXT    NOT NULL,
			rule      TEXT    NOT NULL,
			banned_at INTEGER NOT NULL
		);

		CREATE INDEX IF NOT EXISTS idx_violations_rule_ip_time
			ON violations (rule, ip, timestamp);

		CREATE INDEX IF NOT EXISTS idx_violations_time
			ON violations (timestamp);

		CREATE INDEX IF NOT EXISTS idx_bans_expires
			ON bans (expires_at);

		CREATE INDEX IF NOT EXISTS idx_bans_ip
			ON bans (ip);

		CREATE INDEX IF NOT EXISTS idx_ban_history_ip_time
			ON ban_history (ip, banned_at);
	`)
	return err
}

// upgradeBansTable converts a bans table from before 0.4.0, which had one
// row per rule and IP, to one row per rule, IP and action. Old rows are kept
// with an empty action; the executor expands them to the rule's actions at
// startup (see LegacyBans and ExpandLegacyBan).
func (d *DB) upgradeBansTable() error {
	var tables, actionCols int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name = 'bans'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		return nil // new database; migrate creates the current table
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('bans')
		WHERE name = 'action'`).Scan(&actionCols); err != nil {
		return err
	}
	if actionCols > 0 {
		return nil // already current
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, stmt := range []string{
		`ALTER TABLE bans RENAME TO bans_old`,
		`DROP INDEX IF EXISTS idx_bans_expires`,
		`CREATE TABLE bans (
			rule       TEXT    NOT NULL,
			ip         TEXT    NOT NULL,
			action     TEXT    NOT NULL,
			banned_at  INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			PRIMARY KEY (rule, ip, action)
		)`,
		`INSERT INTO bans (rule, ip, action, banned_at, expires_at)
			SELECT rule, ip, '', banned_at, expires_at FROM bans_old`,
		`DROP TABLE bans_old`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("%s: %w", stmt, err)
		}
	}
	return tx.Commit()
}

// addOriginColumn adds the origin column to a bans table from before 0.9.0.
func (d *DB) addOriginColumn() error {
	var tables, cols int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name = 'bans'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		return nil
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('bans')
		WHERE name = 'origin'`).Scan(&cols); err != nil {
		return err
	}
	if cols > 0 {
		return nil
	}
	_, err := d.db.Exec(`ALTER TABLE bans ADD COLUMN origin TEXT NOT NULL DEFAULT ''`)
	return err
}

// ── log_status ───────────────────────────────────────────────────────────────

// ResetLogStatus empties log_status. Called at startup so entries left over
// from a previous run (or an older logs.conf) do not linger.
func (d *DB) ResetLogStatus() error {
	_, err := d.db.Exec(`DELETE FROM log_status`)
	return err
}

// UpsertLogStatus inserts or updates the monitoring status of a log file.
// When lastSeen is nil the previously stored last_seen is kept.
func (d *DB) UpsertLogStatus(name, path, status string, lastSeen *time.Time, lastError *string) error {
	var seen *int64
	if lastSeen != nil {
		t := lastSeen.Unix()
		seen = &t
	}

	_, err := d.db.Exec(`
		INSERT INTO log_status (name, path, status, last_seen, last_error, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			path       = excluded.path,
			status     = excluded.status,
			last_seen  = COALESCE(excluded.last_seen, log_status.last_seen),
			last_error = excluded.last_error,
			updated_at = excluded.updated_at
	`, name, path, status, seen, lastError, time.Now().Unix())
	return err
}

// DeleteLogStatus removes a log file status entry.
func (d *DB) DeleteLogStatus(name string) error {
	_, err := d.db.Exec(`DELETE FROM log_status WHERE name = ?`, name)
	return err
}

// GetAllLogStatus returns the status of all monitored log files.
func (d *DB) GetAllLogStatus() ([]LogStatus, error) {
	rows, err := d.db.Query(`
		SELECT name, path, status, last_seen, last_error, updated_at
		FROM log_status
		ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []LogStatus
	for rows.Next() {
		var s LogStatus
		var seen *int64
		var updated int64
		if err := rows.Scan(&s.Name, &s.Path, &s.Status, &seen, &s.LastError, &updated); err != nil {
			return nil, err
		}
		if seen != nil {
			t := time.Unix(*seen, 0)
			s.LastSeen = &t
		}
		s.UpdatedAt = time.Unix(updated, 0)
		results = append(results, s)
	}
	return results, rows.Err()
}

// ── violations and triggers ──────────────────────────────────────────────────

// RecordViolation records a single rule match.
func (d *DB) RecordViolation(rule, ip, filter, username, email, line string, at time.Time) error {
	_, err := d.db.Exec(`
		INSERT INTO violations (rule, ip, filter, username, email, line, timestamp)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, rule, ip, filter, nullable(username), nullable(email), line, at.Unix())
	return err
}

// CountViolations returns how many violations of rule by ip fall inside the
// rolling window ending at now, ignoring any at or before the rule last fired
// for that ip.
func (d *DB) CountViolations(rule, ip string, window time.Duration, now time.Time) (int, error) {
	var count int
	err := d.db.QueryRow(`
		SELECT COUNT(*) FROM violations
		WHERE rule = ? AND ip = ? AND timestamp >= ?
		  AND timestamp > COALESCE(
		      (SELECT triggered_at FROM triggers WHERE rule = ? AND ip = ?), 0)
	`, rule, ip, now.Add(-window).Unix(), rule, ip).Scan(&count)
	return count, err
}

// RecordTrigger notes that rule fired for ip at the given time.
func (d *DB) RecordTrigger(rule, ip string, at time.Time) error {
	_, err := d.db.Exec(`
		INSERT INTO triggers (rule, ip, triggered_at) VALUES (?, ?, ?)
		ON CONFLICT(rule, ip) DO UPDATE SET triggered_at = excluded.triggered_at
	`, rule, ip, at.Unix())
	return err
}

// RecentViolations returns the most recent violations, newest first.
func (d *DB) RecentViolations(limit int) ([]Violation, error) {
	rows, err := d.db.Query(`
		SELECT id, rule, ip, filter, username, email, line, timestamp
		FROM violations
		ORDER BY id DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []Violation
	for rows.Next() {
		var v Violation
		var ts int64
		if err := rows.Scan(&v.ID, &v.Rule, &v.IP, &v.Filter, &v.Username, &v.Email, &v.Line, &ts); err != nil {
			return nil, err
		}
		v.Timestamp = time.Unix(ts, 0)
		results = append(results, v)
	}
	return results, rows.Err()
}

// Prune deletes violation history and trigger records older than retention,
// and ban history older than historyRetention. It returns the number of
// violations removed.
func (d *DB) Prune(retention, historyRetention time.Duration) (int64, error) {
	cutoff := time.Now().Add(-retention).Unix()

	res, err := d.db.Exec(`DELETE FROM violations WHERE timestamp < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	if _, err := d.db.Exec(`DELETE FROM triggers WHERE triggered_at < ?`, cutoff); err != nil {
		return 0, err
	}
	if _, err := d.db.Exec(`DELETE FROM ban_history WHERE banned_at < ?`,
		time.Now().Add(-historyRetention).Unix()); err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ── bans ─────────────────────────────────────────────────────────────────────

const banColumns = `rule, ip, action, banned_at, expires_at, origin`

// RecordBan inserts or extends the ban of ip by action on behalf of rule.
// origin is the peer whose report caused it, or "" for this server's own.
// An existing ban is never shortened, and a ban this server made itself
// stays its own when a peer reports the same address.
func (d *DB) RecordBan(rule, ip, action, origin string, duration time.Duration) error {
	now := time.Now()
	_, err := d.db.Exec(`
		INSERT INTO bans (rule, ip, action, banned_at, expires_at, origin)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(rule, ip, action) DO UPDATE SET
			banned_at  = excluded.banned_at,
			expires_at = MAX(bans.expires_at, excluded.expires_at),
			origin     = CASE WHEN bans.origin = '' OR excluded.origin = '' THEN ''
			                  ELSE excluded.origin END
	`, rule, ip, action, now.Unix(), now.Add(duration).Unix(), origin)
	return err
}

// IsBanned reports whether ip has an unexpired ban under rule, by any action.
func (d *DB) IsBanned(rule, ip string) (bool, error) {
	var count int
	err := d.db.QueryRow(`
		SELECT COUNT(*) FROM bans
		WHERE rule = ? AND ip = ? AND expires_at > ?
	`, rule, ip, time.Now().Unix()).Scan(&count)
	return count > 0, err
}

// ActiveBans returns all unexpired bans, soonest expiry first.
func (d *DB) ActiveBans() ([]Ban, error) {
	return d.queryBans(`SELECT `+banColumns+` FROM bans
		WHERE expires_at > ? ORDER BY expires_at, ip, rule, action`, time.Now().Unix())
}

// ActiveBansForIP returns every unexpired ban of ip.
func (d *DB) ActiveBansForIP(ip string) ([]Ban, error) {
	return d.queryBans(`SELECT `+banColumns+` FROM bans
		WHERE expires_at > ? AND ip = ?`, time.Now().Unix(), ip)
}

// ExpiredBans returns all bans whose expiry time has passed.
func (d *DB) ExpiredBans() ([]Ban, error) {
	return d.queryBans(`SELECT `+banColumns+` FROM bans
		WHERE expires_at <= ? AND action != ''`, time.Now().Unix())
}

// LegacyBans returns bans carried over from before 0.4.0, which have no action.
func (d *DB) LegacyBans() ([]Ban, error) {
	return d.queryBans(`SELECT ` + banColumns + ` FROM bans WHERE action = ''`)
}

// ExpandLegacyBan replaces a legacy ban with one row per action, keeping its
// times.
func (d *DB) ExpandLegacyBan(ban Ban, actions []string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, action := range actions {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO bans (`+banColumns+`) VALUES (?, ?, ?, ?, ?, ?)`,
			ban.Rule, ban.IP, action, ban.BannedAt.Unix(), ban.ExpiresAt.Unix(), ban.Origin); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM bans WHERE rule = ? AND ip = ? AND action = ''`,
		ban.Rule, ban.IP); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) queryBans(query string, args ...any) ([]Ban, error) {
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var bans []Ban
	for rows.Next() {
		var b Ban
		var bannedAt, expiresAt int64
		if err := rows.Scan(&b.Rule, &b.IP, &b.Action, &bannedAt, &expiresAt, &b.Origin); err != nil {
			return nil, err
		}
		b.BannedAt = time.Unix(bannedAt, 0)
		b.ExpiresAt = time.Unix(expiresAt, 0)
		bans = append(bans, b)
	}
	return bans, rows.Err()
}

// DeleteBan removes one ban record.
func (d *DB) DeleteBan(ban Ban) error {
	_, err := d.db.Exec(`DELETE FROM bans WHERE rule = ? AND ip = ? AND action = ?`,
		ban.Rule, ban.IP, ban.Action)
	return err
}

// ── ban history ──────────────────────────────────────────────────────────────

// RecordBanHistory notes that ip was banned under rule at the given time.
func (d *DB) RecordBanHistory(ip, rule string, at time.Time) error {
	_, err := d.db.Exec(`INSERT INTO ban_history (ip, rule, banned_at) VALUES (?, ?, ?)`,
		ip, rule, at.Unix())
	return err
}

// CountBanHistory returns how many times ip was banned since the given time.
func (d *DB) CountBanHistory(ip string, since time.Time) (int, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM ban_history WHERE ip = ? AND banned_at >= ?`,
		ip, since.Unix()).Scan(&n)
	return n, err
}

// ClearBanHistory forgets every earlier ban of ip, so a later ban starts
// again from the rule's normal bantime.
func (d *DB) ClearBanHistory(ip string) error {
	_, err := d.db.Exec(`DELETE FROM ban_history WHERE ip = ?`, ip)
	return err
}

// ── peer outbox ──────────────────────────────────────────────────────────────

// OutboxEvent is one report waiting to be sent to a peer.
type OutboxEvent struct {
	ID      int64
	Event   string // JSON
	Created time.Time
}

// QueuePeerEvent stores a report for each of the named peers.
func (d *DB) QueuePeerEvent(peers []string, event string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	for _, p := range peers {
		if _, err := tx.Exec(`INSERT INTO peer_outbox (peer, event, created) VALUES (?, ?, ?)`,
			p, event, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PeerEvents returns up to limit of a peer's waiting reports, oldest first.
func (d *DB) PeerEvents(peer string, limit int) ([]OutboxEvent, error) {
	rows, err := d.db.Query(`SELECT id, event, created FROM peer_outbox
		WHERE peer = ? ORDER BY id LIMIT ?`, peer, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxEvent
	for rows.Next() {
		var e OutboxEvent
		var created int64
		if err := rows.Scan(&e.ID, &e.Event, &created); err != nil {
			return nil, err
		}
		e.Created = time.Unix(created, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeletePeerEvents removes a peer's reports up to and including id.
func (d *DB) DeletePeerEvents(peer string, id int64) error {
	_, err := d.db.Exec(`DELETE FROM peer_outbox WHERE peer = ? AND id <= ?`, peer, id)
	return err
}

// DropOldPeerEvents removes a peer's reports older than maxAge.
func (d *DB) DropOldPeerEvents(peer string, maxAge time.Duration) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM peer_outbox WHERE peer = ? AND created < ?`,
		peer, time.Now().Add(-maxAge).Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountPeerEvents returns how many reports are waiting for a peer.
func (d *DB) CountPeerEvents(peer string) (int, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM peer_outbox WHERE peer = ?`, peer).Scan(&n)
	return n, err
}

// PrunePeerEvents drops reports older than maxAge, and every report for a
// peer not in peers (one removed from band.conf). It returns how many went.
func (d *DB) PrunePeerEvents(peers []string, maxAge time.Duration) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM peer_outbox WHERE created < ?`, time.Now().Add(-maxAge).Unix())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	rows, err := d.db.Query(`SELECT DISTINCT peer FROM peer_outbox`)
	if err != nil {
		return n, err
	}
	var gone []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return n, err
		}
		if !contains(peers, p) {
			gone = append(gone, p)
		}
	}
	rows.Close()
	for _, p := range gone {
		res, err := d.db.Exec(`DELETE FROM peer_outbox WHERE peer = ?`, p)
		if err != nil {
			return n, err
		}
		m, _ := res.RowsAffected()
		n += m
	}
	return n, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// nullable stores empty strings as NULL.
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
