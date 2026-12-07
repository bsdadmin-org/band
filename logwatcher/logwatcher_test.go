package logwatcher

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bsdadmin-org/band/database"
)

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// collect reads lines until none arrive for a moment.
func collect(m *Manager) []string {
	var got []string
	for {
		select {
		case ev := <-m.Lines:
			got = append(got, filepath.Base(filepath.Dir(ev.FilePath))+"/"+filepath.Base(ev.FilePath)+" "+ev.Line)
		case <-time.After(700 * time.Millisecond):
			sort.Strings(got)
			return got
		}
	}
}

// One log with several paths: two wildcards in different directories, one
// of them also matching a file named on its own, and a missing file. Every
// file is read once, and each path has its own status row.
func TestManagerSeveralPaths(t *testing.T) {
	dir := t.TempDir()
	nginx := filepath.Join(dir, "nginx")
	isp := filepath.Join(dir, "ispconfig", "httpd")
	for _, d := range []string{nginx, filepath.Join(isp, "site1"), filepath.Join(isp, "site2")} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	files := []string{
		filepath.Join(nginx, "access.log"),
		filepath.Join(nginx, "example.com-access.log"),
		filepath.Join(isp, "site1", "access.log"),
		filepath.Join(isp, "site2", "access.log"),
	}
	for _, f := range files {
		if err := os.WriteFile(f, []byte("old line\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	db, err := database.Open(filepath.Join(dir, "band.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	m := New("nginx-access", []string{
		filepath.Join(nginx, "*access.log"),
		filepath.Join(isp, "*", "*access.log"),
		filepath.Join(nginx, "access.log"), // also matched by the first
		filepath.Join(dir, "missing.log"),
	}, db)
	m.Start()
	defer m.Stop()
	time.Sleep(500 * time.Millisecond)

	for i, f := range files {
		appendLine(t, f, "new "+string(rune('a'+i)))
	}
	got := collect(m)
	want := []string{"nginx/access.log new a", "nginx/example.com-access.log new b",
		"site1/access.log new c", "site2/access.log new d"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("lines:\n%s\nwant (each file once, from the end):\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	rows, err := db.GetAllLogStatus()
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, r := range rows {
		status[strings.TrimPrefix(r.Name, "nginx-access:"+dir)] = r.Status
	}
	for name, st := range map[string]string{
		"/nginx/access.log": "active", "/nginx/example.com-access.log": "active",
		"/ispconfig/httpd/site1/access.log": "active", "/ispconfig/httpd/site2/access.log": "active",
		"/missing.log": "missing",
	} {
		if status[name] != st {
			t.Errorf("status of %s = %q, want %q (all: %v)", name, status[name], st, status)
		}
	}
}

// With one path, the status rows keep their names: the log's own name.
func TestManagerOnePathStatusName(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "band.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := New("authlog", []string{filepath.Join(dir, "auth.log")}, db)
	m.Start()
	time.Sleep(300 * time.Millisecond)
	m.Stop()
	rows, _ := db.GetAllLogStatus()
	if len(rows) != 1 || rows[0].Name != "authlog" || rows[0].Status != "missing" {
		t.Errorf("rows: %+v", rows)
	}
}

// Start returns once the files are open, so a line written right after it
// is read, and the status rows are already there.
func TestManagerStartIsReady(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "band.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var paths []string
	for _, name := range []string{"a.log", "b.log", "c.log"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("old line\n"), 0644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}

	for i := 0; i < 20; i++ {
		m := New("app", paths, db)
		m.Start()
		rows, _ := db.GetAllLogStatus()
		active := 0
		for _, r := range rows {
			if r.Status == "active" {
				active++
			}
		}
		if active != len(paths) {
			t.Fatalf("run %d: %d of %d files active when Start returned", i, active, len(paths))
		}
		appendLine(t, paths[i%len(paths)], "new line")
		select {
		case ev := <-m.Lines:
			if ev.Line != "new line" {
				t.Fatalf("run %d: read %q, want the new line", i, ev.Line)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("run %d: a line written right after Start was not read", i)
		}
		m.Stop()
		if err := db.ResetLogStatus(); err != nil {
			t.Fatal(err)
		}
	}
}
