// Package peer shares bans between band servers.
//
// When this server bans an address (by a rule or by hand) or an admin lifts
// a ban by hand, a report goes to every peer with send yes:
//
//	{"type": "ban",   "ip": "203.0.113.9", "rule": "ssh-bad-users", "action": "block-ssh", "bantime": "1h", "time": "..."}
//	{"type": "ban",   "ip": "203.0.113.9", "rule": "manual", ...}
//	{"type": "unban", "ip": "203.0.113.9", "time": "..."}
//
// The peer decides with its own configuration what to do with each report
// (see executor.ApplyPeerReport); action and bantime are only for its log.
// Reports a server receives are never passed on, so peers that should all
// share bans must all list each other.
//
// Reports wait in the database (peer_outbox) until the peer accepts them, so
// a peer that is down or unreachable gets them when it is back, even after
// this server restarts. Reports older than MaxAge are dropped unsent.
//
// The wire format: POST {url}/peer/reports with
//
//	Authorization: Bearer SECRET
//	{"from": "mx1.example.com", "reports": [ ... up to BatchSize ... ]}
//
// and the peer answers 200 {"results": ["banned via block-ssh for 1h", ...]}.
package peer

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/bsdadmin-org/band/config"
	"github.com/bsdadmin-org/band/database"
)

// Report types.
const (
	TypeBan   = "ban"
	TypeUnban = "unban"
)

const (
	// BatchSize is the most reports sent, or accepted, in one request.
	BatchSize = 200

	// MaxAge is how long an unsent report is kept.
	MaxAge = 24 * time.Hour

	// Path is the receiving endpoint.
	Path = "/peer/reports"

	minRetry = 10 * time.Second
	maxRetry = 5 * time.Minute
)

// Report is one ban or unban sent to a peer.
type Report struct {
	Type    string `json:"type"`
	IP      string `json:"ip"`
	Rule    string `json:"rule,omitempty"`    // ban only; "manual" for bans by hand
	Action  string `json:"action,omitempty"`  // the sender's action, for the log
	Bantime string `json:"bantime,omitempty"` // the sender's bantime, for the log
	Time    string `json:"time"`              // RFC 3339, when it happened
}

// Request is the body of POST /peer/reports.
type Request struct {
	From    string   `json:"from"` // the sender's host name, for the log
	Reports []Report `json:"reports"`
}

// Reply is the answer to POST /peer/reports: one result per report.
type Reply struct {
	Results []string `json:"results"`
}

// Status is what is known about one peer, for GET /status/peers.
type Status struct {
	Name         string `json:"name"`
	URL          string `json:"url,omitempty"`
	Send         bool   `json:"send"`
	Receive      bool   `json:"receive"`
	Queued       int    `json:"queued"`
	LastSent     string `json:"last_sent,omitempty"`     // last time it accepted reports
	LastError    string `json:"last_error,omitempty"`    // why the last send failed; "" once one works
	LastReceived string `json:"last_received,omitempty"` // last time it sent reports here
	Received     int    `json:"received"`                // reports received since band started
}

// Peers sends reports to the peers and keeps their status.
type Peers struct {
	cfg      *config.Config
	db       *database.DB
	hostname string
	version  string

	mu     sync.Mutex
	status map[string]*Status

	wake map[string]chan struct{}
	stop chan struct{}
	wg   sync.WaitGroup
}

// New creates the peer sender. Nothing is sent until Start.
func New(cfg *config.Config, db *database.DB, version string) *Peers {
	host, _ := os.Hostname()
	p := &Peers{cfg: cfg, db: db, hostname: host, version: version,
		status: map[string]*Status{}, wake: map[string]chan struct{}{}, stop: make(chan struct{})}
	for _, pc := range cfg.Band.Peers {
		p.status[pc.Name] = &Status{Name: pc.Name, URL: pc.URL, Send: pc.Send, Receive: pc.Receive}
		if pc.Send {
			p.wake[pc.Name] = make(chan struct{}, 1)
		}
	}
	return p
}

// Start drops stale reports and starts one sender per peer with send yes.
func (p *Peers) Start() {
	names := make([]string, 0, len(p.cfg.Band.Peers))
	for _, pc := range p.cfg.Band.Peers {
		if pc.Send {
			names = append(names, pc.Name)
		}
	}
	if n, err := p.db.PrunePeerEvents(names, MaxAge); err != nil {
		log.Printf("peers: database error dropping old reports: %v", err)
	} else if n > 0 {
		log.Printf("peers: dropped %d unsent report(s) older than %s or for peers no longer sent to", n, MaxAge)
	}
	for _, pc := range p.cfg.Band.Peers {
		how := map[[2]bool]string{{true, true}: "sends and receives", {true, false}: "sends only",
			{false, true}: "receives only", {false, false}: "neither sends nor receives"}[[2]bool{pc.Send, pc.Receive}]
		where := ""
		if pc.Send {
			where = " to " + pc.URL
		}
		log.Printf("peers: %s: %s%s", pc.Name, how, where)
		if !pc.Send {
			continue
		}
		p.wg.Add(1)
		go p.sender(pc)
	}
}

// Stop stops the senders. Unsent reports stay in the database.
func (p *Peers) Stop() {
	close(p.stop)
	p.wg.Wait()
}

// Notify queues a report for every peer with send yes.
func (p *Peers) Notify(r Report) {
	if r.Time == "" {
		r.Time = time.Now().UTC().Format(time.RFC3339)
	}
	var names []string
	for name := range p.wake {
		names = append(names, name)
	}
	if len(names) == 0 {
		return
	}
	data, err := json.Marshal(r)
	if err != nil {
		log.Printf("peers: %v", err)
		return
	}
	if err := p.db.QueuePeerEvent(names, string(data)); err != nil {
		log.Printf("peers: database error queueing a report on %s: %v", r.IP, err)
		return
	}
	for _, ch := range p.wake {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Received notes reports that arrived from a peer.
func (p *Peers) Received(name string, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s, ok := p.status[name]; ok {
		s.LastReceived = time.Now().UTC().Format(time.RFC3339)
		s.Received += n
	}
}

// Statuses returns every peer's status, in peers.conf order.
func (p *Peers) Statuses() []Status {
	out := make([]Status, 0, len(p.cfg.Band.Peers))
	for _, pc := range p.cfg.Band.Peers {
		p.mu.Lock()
		s := *p.status[pc.Name]
		p.mu.Unlock()
		if pc.Send {
			if n, err := p.db.CountPeerEvents(pc.Name); err == nil {
				s.Queued = n
			}
		}
		out = append(out, s)
	}
	return out
}

func (p *Peers) setResult(name string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.status[name]
	if err != nil {
		s.LastError = err.Error()
		return
	}
	s.LastError = ""
	s.LastSent = time.Now().UTC().Format(time.RFC3339)
}

// sender delivers one peer's reports, oldest first, retrying with a
// growing delay while the peer cannot be reached.
func (p *Peers) sender(pc config.PeerConfig) {
	defer p.wg.Done()
	client := newClient(pc)
	var retry time.Duration // current delay after a failure; 0 when working
	var next time.Time      // no send before this
	for {
		if !time.Now().Before(next) {
			if p.sendAll(pc, client, &retry) {
				next = time.Time{}
			} else {
				next = time.Now().Add(retry)
			}
		}
		// Even with nothing known to be waiting, look again now and then.
		delay := time.Minute
		if d := time.Until(next); d > 0 {
			delay = d
		}
		select {
		case <-p.stop:
			return
		case <-p.wake[pc.Name]:
		case <-time.After(delay):
		}
	}
}

// sendAll sends batches until the peer's queue is empty (true) or a send
// fails (false, with *retry set to the delay before the next try).
func (p *Peers) sendAll(pc config.PeerConfig, client *http.Client, retry *time.Duration) bool {
	for {
		select {
		case <-p.stop:
			return true
		default:
		}
		if n, err := p.db.DropOldPeerEvents(pc.Name, MaxAge); err == nil && n > 0 {
			log.Printf("peers: dropped %d report(s) for %s older than %s, unsent", n, pc.Name, MaxAge)
		}
		events, err := p.db.PeerEvents(pc.Name, BatchSize)
		if err != nil {
			log.Printf("peers: database error reading reports for %s: %v", pc.Name, err)
			*retry = minRetry
			return false
		}
		if len(events) == 0 {
			return true
		}
		req := Request{From: p.hostname}
		for _, e := range events {
			var r Report
			if json.Unmarshal([]byte(e.Event), &r) == nil {
				req.Reports = append(req.Reports, r)
			}
		}
		err = p.post(pc, client, req)
		p.setResult(pc.Name, err)
		if err != nil {
			if *retry == 0 {
				log.Printf("peers: cannot send %d report(s) to %s, will retry: %v", len(req.Reports), pc.Name, err)
			}
			*retry = min(max(*retry*2, minRetry), maxRetry)
			return false
		}
		if *retry > 0 {
			log.Printf("peers: %s can be reached again", pc.Name)
		}
		*retry = 0
		if err := p.db.DeletePeerEvents(pc.Name, events[len(events)-1].ID); err != nil {
			log.Printf("peers: database error removing sent reports for %s: %v", pc.Name, err)
			*retry = minRetry
			return false
		}
		log.Printf("peers: sent %d report(s) to %s", len(req.Reports), pc.Name)
	}
}

func (p *Peers) post(pc config.PeerConfig, client *http.Client, body Request) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, pc.URL+Path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+pc.Secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "band/"+p.version)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(reply, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s: %s", resp.Status, e.Error)
		}
		return fmt.Errorf("%s", resp.Status)
	}
	return nil
}

// newClient makes the HTTP client for one peer: the peer's own CA when ca is
// set, otherwise the system's, and never anything older than TLS 1.2.
func newClient(pc config.PeerConfig) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pc.CAPool}
	tr.Proxy = nil                                                // a peer is reached directly, whatever HTTPS_PROXY says
	return &http.Client{Transport: tr, Timeout: 90 * time.Second} // longer than the peer's 60s write timeout
}
