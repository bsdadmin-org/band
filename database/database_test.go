package database

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// A bans table from before 0.9.0 gains the origin column, keeping its rows.
func TestOriginColumnAdded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "band.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE bans (rule TEXT NOT NULL, ip TEXT NOT NULL, action TEXT NOT NULL,
		banned_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (rule, ip, action));
		INSERT INTO bans VALUES ('r', '192.0.2.1', 'block', 1, 9999999999);`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	bans, err := db.ActiveBans()
	if err != nil || len(bans) != 1 || bans[0].Origin != "" {
		t.Fatalf("bans = %+v, %v", bans, err)
	}
}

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
