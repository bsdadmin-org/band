package server

import (
	"crypto/tls"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// certReloader serves the certificate from the tls block, and loads it again
// when the files change, so a renewed certificate (from acme.sh or
// certbot, say) is used without restarting band. The files are looked at
// at most once a minute.
type certReloader struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
	checked time.Time
}

func newCertReloader(certFile, keyFile string) *certReloader {
	c := &certReloader{certFile: certFile, keyFile: keyFile}
	c.mu.Lock()
	c.reload(time.Now())
	c.mu.Unlock()
	return c
}

func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := time.Now(); now.Sub(c.checked) >= time.Minute {
		c.reload(now)
	}
	return c.cert, nil
}

// reload loads the files when either is newer than the loaded certificate.
// A failed load keeps the certificate in use. Call with c.mu held.
func (c *certReloader) reload(now time.Time) {
	c.checked = now
	newest := time.Time{}
	for _, f := range []string{c.certFile, c.keyFile} {
		info, err := os.Stat(f)
		if err != nil {
			log.Printf("server: tls: %v", err)
			return
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if c.cert != nil && !newest.After(c.modTime) {
		return
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		log.Printf("server: tls: cannot load %s: %v; keeping the certificate in use", c.certFile, err)
		return
	}
	if c.cert != nil {
		log.Printf("server: tls: loaded the renewed certificate from %s", c.certFile)
	}
	c.cert, c.modTime = &cert, newest
}

// serverLog writes the HTTP servers' own messages (TLS handshake errors,
// mostly from scanners) to band's log, marked as the server's.
type serverLog struct{}

func (serverLog) Write(p []byte) (int, error) {
	log.Print("server: " + strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// authLimiter refuses an address for a while after too many failed logins,
// with a user's password or a peer's secret, so a listener on a public
// address cannot be used to guess them.
type authLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	until    map[string]time.Time
	pruned   time.Time
}

const (
	authMaxFailures = 10
	authWindow      = 10 * time.Minute
	authBlockFor    = 10 * time.Minute
)

func newAuthLimiter() *authLimiter {
	return &authLimiter{failures: map[string][]time.Time{}, until: map[string]time.Time{}}
}

func (a *authLimiter) blocked(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Now().Before(a.until[ip])
}

func (a *authLimiter) fail(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if now.Sub(a.pruned) > authWindow {
		for k, ts := range a.failures {
			if now.Sub(ts[len(ts)-1]) > authWindow {
				delete(a.failures, k)
			}
		}
		for k, t := range a.until {
			if now.After(t) {
				delete(a.until, k)
			}
		}
		a.pruned = now
	}
	recent := a.failures[ip][:0]
	for _, t := range a.failures[ip] {
		if now.Sub(t) < authWindow {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	if len(recent) >= authMaxFailures {
		a.until[ip] = now.Add(authBlockFor)
		delete(a.failures, ip)
		log.Printf("server: %s failed to log in %d times in %s; refusing it for %s",
			ip, len(recent), authWindow, authBlockFor)
		return
	}
	a.failures[ip] = recent
}
