package server

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/bsdadmin-org/band/internal/testcert"
)

func TestCertReloaderPicksUpRenewal(t *testing.T) {
	dir := t.TempDir()
	cert, key, err := testcert.Write(dir, "band")
	if err != nil {
		t.Fatal(err)
	}
	c := newCertReloader(cert, key)
	first, _ := c.get(nil)
	if first == nil {
		t.Fatal("no certificate loaded")
	}

	// renewal: new files in place, newer mtime
	newCert, newKey, err := testcert.Write(t.TempDir(), "new")
	if err != nil {
		t.Fatal(err)
	}
	for src, dst := range map[string]string{newCert: cert, newKey: key} {
		b, _ := os.ReadFile(src)
		if err := os.WriteFile(dst, b, 0600); err != nil {
			t.Fatal(err)
		}
		later := time.Now().Add(time.Minute)
		os.Chtimes(dst, later, later)
	}
	if got, _ := c.get(nil); !bytes.Equal(got.Certificate[0], first.Certificate[0]) {
		t.Error("files are looked at no more than once a minute")
	}
	c.checked = time.Now().Add(-2 * time.Minute)
	if got, _ := c.get(nil); bytes.Equal(got.Certificate[0], first.Certificate[0]) {
		t.Error("the renewed certificate is used")
	}

	// a broken renewal keeps the certificate in use
	in, _ := c.get(nil)
	os.WriteFile(cert, []byte("garbage"), 0600)
	later := time.Now().Add(2 * time.Minute)
	os.Chtimes(cert, later, later)
	c.checked = time.Now().Add(-2 * time.Minute)
	if got, _ := c.get(nil); got == nil || !bytes.Equal(got.Certificate[0], in.Certificate[0]) {
		t.Error("a bad file keeps the certificate in use")
	}
}

func TestAuthLimiter(t *testing.T) {
	a := newAuthLimiter()
	for i := 0; i < authMaxFailures-1; i++ {
		a.fail("192.0.2.1")
	}
	if a.blocked("192.0.2.1") {
		t.Fatal("blocked too soon")
	}
	a.fail("192.0.2.1")
	if !a.blocked("192.0.2.1") || a.blocked("192.0.2.2") {
		t.Error("the tenth failure blocks that address only")
	}
	// old failures do not count
	a.failures["192.0.2.3"] = []time.Time{time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)}
	for i := 0; i < authMaxFailures-1; i++ {
		a.fail("192.0.2.3")
	}
	if a.blocked("192.0.2.3") {
		t.Error("failures older than the window count")
	}
}
