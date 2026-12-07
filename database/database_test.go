package database

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This server's own ban stays its own when a peer reports the same one, and
// a peer's ban becomes this server's when this server bans it too.
func TestRecordBanOrigin(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "band.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	origin := func(ip string) string {
		b, _ := db.ActiveBansForIP(ip)
		return b[0].Origin
	}
	db.RecordBan("r", "192.0.2.1", "a", "", time.Hour)
	db.RecordBan("r", "192.0.2.1", "a", "mx2", time.Hour)
	if o := origin("192.0.2.1"); o != "" {
		t.Errorf("own ban became %q's", o)
	}
	db.RecordBan("r", "192.0.2.2", "a", "mx2", time.Hour)
	if o := origin("192.0.2.2"); o != "mx2" {
		t.Errorf("origin = %q", o)
	}
	db.RecordBan("r", "192.0.2.2", "a", "", time.Hour)
	if o := origin("192.0.2.2"); o != "" {
		t.Errorf("own ban of a peer-banned address: origin %q", o)
	}
}

func TestPeerOutbox(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "band.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := 0; i < 3; i++ {
		if err := db.QueuePeerEvent([]string{"a", "b"}, `{"n":1}`); err != nil {
			t.Fatal(err)
		}
	}
	ev, _ := db.PeerEvents("a", 2)
	if len(ev) != 2 {
		t.Fatalf("events = %+v", ev)
	}
	db.DeletePeerEvents("a", ev[1].ID)
	if n, _ := db.CountPeerEvents("a"); n != 1 {
		t.Errorf("a has %d left", n)
	}
	if n, _ := db.CountPeerEvents("b"); n != 3 {
		t.Errorf("b has %d", n)
	}
	// b is no longer a peer
	if n, err := db.PrunePeerEvents([]string{"a"}, time.Hour); err != nil || n != 3 {
		t.Errorf("pruned %d, %v", n, err)
	}
	if n, _ := db.DropOldPeerEvents("a", -time.Second); n != 1 {
		t.Errorf("old events dropped: %d", n)
	}
}

// RecentViolations filters by a part of the address before it applies the
// limit, newest first.
func TestRecentViolationsByIP(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "band.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	for i, ip := range []string{"192.0.2.1", "198.51.100.2", "192.0.2.15", "2001:db8::1", "192.0.2.1"} {
		if err := db.RecordViolation("r", ip, "f", "", "", "line", now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	ips := func(limit int, pattern string) []string {
		vs, err := db.RecentViolations(limit, pattern)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, v := range vs {
			out = append(out, v.IP)
		}
		return out
	}
	for _, c := range []struct {
		limit   int
		pattern string
		want    []string
	}{
		{50, "", []string{"192.0.2.1", "2001:db8::1", "192.0.2.15", "198.51.100.2", "192.0.2.1"}},
		{50, "192.0.2.", []string{"192.0.2.1", "192.0.2.15", "192.0.2.1"}},
		{2, "192.0.2.", []string{"192.0.2.1", "192.0.2.15"}}, // limit after the filter
		{50, "2001:DB8:", []string{"2001:db8::1"}},           // case ignored
		{50, "%", nil}, // no LIKE wildcards
		{50, "203.0.113.", nil},
	} {
		if got := ips(c.limit, c.pattern); strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("RecentViolations(%d, %q) = %v, want %v", c.limit, c.pattern, got, c.want)
		}
	}
}
