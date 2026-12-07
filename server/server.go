// Package server provides the band REST API.
//
//	GET    /health                     no authentication
//	GET    /version                    HTTP Basic auth (users in band.conf)
//	GET    /status/logs                HTTP Basic auth
//	GET    /status/violations?limit=N  HTTP Basic auth (default 50, max 1000)
//	GET    /status/peers               HTTP Basic auth
//	GET    /bans                       active bans (also /status/bans)
//	POST   /bans                       ban by hand: {"ip", "action", "bantime"}
//	DELETE /bans/{ip}                  lift every ban of an address
//	POST   /peer/reports               bans and unbans from a peer
//	                                   (Authorization: Bearer PEER-SECRET)
//
// The API listens on every listen address in band.conf: plain HTTP, or
// HTTPS for those with tls. A listener takes connections only from
// loopback, the peers' addresses and its allow list (see allowList). An
// address that keeps failing to log in is refused for a while (see
// authLimiter).
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/bsdadmin-org/band/config"
	"github.com/bsdadmin-org/band/database"
	"github.com/bsdadmin-org/band/executor"
	"github.com/bsdadmin-org/band/peer"
)

// Banner makes and lifts bans by hand and acts on peers' reports. The
// executor implements it.
type Banner interface {
	Ban(ip, action string, d time.Duration) (string, time.Duration, error)
	Unban(ip string) ([]database.Ban, error)
	ApplyPeerReport(from config.PeerConfig, r peer.Report) string
}

// Peers is the peer sender, for its status and to note reports received.
type Peers interface {
	Statuses() []peer.Status
	Received(name string, n int)
}

// Server is the band HTTP API.
type Server struct {
	cfg     *config.Config
	db      *database.DB
	banner  Banner
	peers   Peers
	version string
	users   map[string][32]byte // user name -> SHA-256 of secret
	limiter *authLimiter

	mu        sync.Mutex
	servers   []*http.Server
	listeners []net.Listener // opened by Listen, served by Serve
}

// New creates a Server.
func New(cfg *config.Config, db *database.DB, banner Banner, peers Peers, version string) *Server {
	users := make(map[string][32]byte, len(cfg.Band.Users))
	for _, u := range cfg.Band.Users {
		users[u.Name] = sha256.Sum256([]byte(u.Secret))
	}
	return &Server{cfg: cfg, db: db, banner: banner, peers: peers, version: version, users: users,
		limiter: newAuthLimiter()}
}

// Listen opens every listen address in band.conf and logs each one; Serve
// then serves them. If any address cannot be opened, none is used and the
// error is returned. band calls Listen before it reads any log, so the
// listeners appear in its log right after the pf rules, and a port in use
// stops it at once.
func (s *Server) Listen() error {
	r := chi.NewRouter()
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)

	r.Get("/health", s.handleHealth)

	r.Group(func(r chi.Router) {
		r.Use(s.requireAuth)
		r.Get("/version", s.handleVersion)
		r.Get("/status/logs", s.handleLogStatus)
		r.Get("/status/bans", s.handleBans)
		r.Get("/status/peers", s.handlePeerStatus)
		r.Get("/bans", s.handleBans)
		r.Post("/bans", s.handleBan)
		r.Delete("/bans/{ip}", s.handleUnban)
		r.Get("/status/violations", s.handleViolations)
	})
	r.Post(peer.Path, s.handlePeerReports)

	if len(s.users) == 0 {
		log.Printf("server: warning: no users in band.conf; authenticated endpoints will refuse all requests")
	}

	var certs *certReloader
	if s.cfg.Band.TLS.Line != 0 {
		certs = newCertReloader(s.cfg.Band.TLS.Cert, s.cfg.Band.TLS.Key)
	}

	var listeners []net.Listener
	closeAll := func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}
	for _, l := range s.cfg.Band.Listen {
		ln, err := net.Listen("tcp", l.Addr())
		if err != nil {
			closeAll()
			return err
		}
		listeners = append(listeners, ln)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i, l := range s.cfg.Band.Listen {
		srv := &http.Server{
			Handler:           r,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
			ErrorLog:          log.New(serverLog{}, "", 0),
		}
		var ln net.Listener = allowList{Listener: listeners[i], l: l}
		scheme := "http"
		if l.TLS {
			scheme = "https"
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.get}
			ln = tls.NewListener(ln, srv.TLSConfig)
		}
		s.servers = append(s.servers, srv)
		s.listeners = append(s.listeners, ln)
		log.Printf("server: listening on %s://%s for %s", scheme, l.Addr(), l.Admits())
	}
	return nil
}

// Serve serves the addresses Listen opened until Shutdown is called, or
// until one fails, which stops band.
func (s *Server) Serve() error {
	s.mu.Lock()
	servers, listeners := s.servers, s.listeners
	s.mu.Unlock()

	errs := make(chan error, len(servers))
	for i, srv := range servers {
		go func() {
			err := srv.Serve(listeners[i])
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			errs <- err
		}()
	}
	for range servers {
		if err := <-errs; err != nil {
			return err
		}
	}
	return nil
}

// Shutdown gracefully stops every listener.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	servers := s.servers
	s.mu.Unlock()
	var first error
	for _, srv := range servers {
		if err := srv.Shutdown(ctx); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// allowList closes every connection from an address the listener does not
// admit (see config.ListenConfig.Allowed) as soon as it is accepted, before
// any TLS or HTTP, so nothing else can try a password or probe the server.
type allowList struct {
	net.Listener
	l config.ListenConfig
}

func (a allowList) Accept() (net.Conn, error) {
	for {
		c, err := a.Listener.Accept()
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if a.l.Allowed(host) {
			return c, nil
		}
		log.Printf("server: refused %s on %s: not loopback, a peer or in allow", host, a.l.Addr())
		c.Close()
	}
}

// clientIP is the address a request came from.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// requireAuth checks HTTP Basic credentials against the users in band.conf.
// Secrets are compared as hashes in constant time.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if s.limiter.blocked(ip) {
			writeError(w, http.StatusTooManyRequests, "too many failed logins; try again later")
			return
		}
		name, secret, ok := r.BasicAuth()
		if ok {
			want, known := s.users[name]
			got := sha256.Sum256([]byte(secret))
			if known && subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
				next.ServeHTTP(w, r)
				return
			}
			log.Printf("server: failed login for user %q from %s", name, ip)
			s.limiter.fail(ip)
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="band"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	})
}

// peerFor returns the peer a request comes from: of the peers whose secret
// it carries (Authorization: Bearer SECRET), the one whose addresses hold
// ip, or one without addresses (receive no). known is false when no peer
// has the secret; ok is false when some do but none may send from ip.
// Every secret is compared, in constant time.
func (s *Server) peerFor(r *http.Request, ip string) (p config.PeerConfig, known, ok bool) {
	secret, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !hasBearer || secret == "" {
		return config.PeerConfig{}, false, false
	}
	got := sha256.Sum256([]byte(secret))
	var byAddr, noAddr *config.PeerConfig
	for i := range s.cfg.Band.Peers {
		c := &s.cfg.Band.Peers[i]
		want := sha256.Sum256([]byte(c.Secret))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			continue
		}
		known = true
		switch {
		case c.HasAddress(ip):
			byAddr = c
		case len(c.Addresses) == 0 && noAddr == nil:
			noAddr = c
		}
	}
	switch {
	case byAddr != nil:
		return *byAddr, true, true
	case noAddr != nil:
		return *noAddr, true, true
	}
	return config.PeerConfig{}, known, false
}

// handlePeerReports acts on a batch of reports from a peer.
func (s *Server) handlePeerReports(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.limiter.blocked(ip) {
		writeError(w, http.StatusTooManyRequests, "too many failed logins; try again later")
		return
	}
	p, known, ok := s.peerFor(r, ip)
	if !known {
		log.Printf("server: peer report from %s with an unknown secret", ip)
		s.limiter.fail(ip)
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !ok {
		log.Printf("server: peer report from %s: the secret is a peer's, but no peer with that secret has this address", ip)
		s.limiter.fail(ip)
		writeError(w, http.StatusForbidden, "this address is not one of the peer's addresses here")
		return
	}
	if !p.Receive {
		writeError(w, http.StatusForbidden, "reports from this peer are not used here (receive no)")
		return
	}

	var req peer.Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid request body: %v", err))
		return
	}
	if len(req.Reports) > peer.BatchSize {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("at most %d reports at a time", peer.BatchSize))
		return
	}

	reply := peer.Reply{Results: make([]string, len(req.Reports))}
	for i, rep := range req.Reports {
		reply.Results[i] = s.banner.ApplyPeerReport(p, rep)
		what := rep.Type + " " + rep.IP
		if rep.Rule != "" {
			what += " (rule " + rep.Rule + ")"
		}
		log.Printf("server: peer %s: %s: %s", p.Name, what, reply.Results[i])
	}
	s.peers.Received(p.Name, len(req.Reports))
	writeJSON(w, http.StatusOK, reply)
}

func (s *Server) handlePeerStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.peers.Statuses())
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": s.version})
}

type logStatusJSON struct {
	Name      string  `json:"name"`
	Path      string  `json:"path"`
	Status    string  `json:"status"`
	LastSeen  *string `json:"last_seen,omitempty"`
	LastError *string `json:"last_error,omitempty"`
	UpdatedAt string  `json:"updated_at"`
}

// limitParam reads ?limit=N (1-1000), or def without one (0: no limit). On
// a bad value it answers 400 and returns false.
func limitParam(w http.ResponseWriter, r *http.Request, def int) (int, bool) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 1000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be 1-1000"})
		return 0, false
	}
	return n, true
}

func (s *Server) handleLogStatus(w http.ResponseWriter, r *http.Request) {
	statuses, err := s.db.GetAllLogStatus()
	if err != nil {
		s.dbError(w, "log status", err)
		return
	}

	out := make([]logStatusJSON, 0, len(statuses))
	for _, st := range statuses {
		entry := logStatusJSON{
			Name:      st.Name,
			Path:      st.Path,
			Status:    st.Status,
			LastError: st.LastError,
			UpdatedAt: st.UpdatedAt.Format(time.RFC3339),
		}
		if st.LastSeen != nil {
			t := st.LastSeen.Format(time.RFC3339)
			entry.LastSeen = &t
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, out)
}

type banJSON struct {
	IP        string `json:"ip"`
	Action    string `json:"action"`
	Rule      string `json:"rule"`
	BannedAt  string `json:"banned_at"`
	ExpiresAt string `json:"expires_at"`
	Peer      string `json:"peer,omitempty"` // the peer whose report made the ban
}

func toBanJSON(b database.Ban) banJSON {
	return banJSON{
		IP:        b.IP,
		Action:    b.Action,
		Rule:      b.Rule,
		BannedAt:  b.BannedAt.Format(time.RFC3339),
		ExpiresAt: b.ExpiresAt.Format(time.RFC3339),
		Peer:      b.Origin,
	}
}

// IPContains reports whether ip contains pattern, ignoring case. It is how
// GET /bans?ip=PATTERN and "band bans PATTERN" choose bans: "192.0.2."
// keeps the addresses in 192.0.2.0/24, "2001:db8:" those in 2001:db8::/32.
func IPContains(ip, pattern string) bool {
	return strings.Contains(strings.ToLower(ip), strings.ToLower(pattern))
}

// handleBans lists the active bans, soonest to expire first; with
// ?ip=PATTERN only those whose address contains PATTERN, and with ?limit=N
// at most N of them.
func (s *Server) handleBans(w http.ResponseWriter, r *http.Request) {
	limit, ok := limitParam(w, r, 0)
	if !ok {
		return
	}
	bans, err := s.db.ActiveBans()
	if err != nil {
		s.dbError(w, "bans", err)
		return
	}

	pattern := r.URL.Query().Get("ip")
	out := make([]banJSON, 0, len(bans))
	for _, b := range bans {
		if limit > 0 && len(out) == limit {
			break
		}
		if IPContains(b.IP, pattern) {
			out = append(out, toBanJSON(b))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// BanRequest is the body of POST /bans. Bantime is optional when
// pf { bantime } is set in band.conf.
type BanRequest struct {
	IP      string `json:"ip"`
	Action  string `json:"action"`
	Bantime string `json:"bantime"`
}

// handleBan bans an address by hand.
func (s *Server) handleBan(w http.ResponseWriter, r *http.Request) {
	var req BanRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid request body: %v", err))
		return
	}

	var d time.Duration
	if req.Bantime != "" {
		var err error
		if d, err = config.ParseDuration(req.Bantime); err != nil {
			writeError(w, http.StatusBadRequest, "bantime: "+err.Error())
			return
		}
	}

	ip, d, err := s.banner.Ban(req.IP, req.Action, d)
	switch {
	case errors.Is(err, executor.ErrInvalidIP), errors.Is(err, executor.ErrUnknownAction),
		errors.Is(err, executor.ErrNoBantime):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, executor.ErrIgnored):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		log.Printf("server: manual ban of %s failed: %v", req.IP, err)
		writeError(w, http.StatusInternalServerError, "ban failed: "+err.Error())
		return
	}

	log.Printf("server: user %q banned %s via %s", user(r), ip, req.Action)
	now := time.Now()
	writeJSON(w, http.StatusCreated, toBanJSON(database.Ban{
		IP: ip, Action: req.Action, Rule: config.ManualRule, BannedAt: now, ExpiresAt: now.Add(d),
	}))
}

// handleUnban lifts every ban of an address.
func (s *Server) handleUnban(w http.ResponseWriter, r *http.Request) {
	// The address may arrive percent-encoded (2001%3Adb8%3A%3A1).
	ip, err := url.PathUnescape(chi.URLParam(r, "ip"))
	if err != nil {
		writeError(w, http.StatusBadRequest, executor.ErrInvalidIP.Error())
		return
	}
	removed, err := s.banner.Unban(ip)
	switch {
	case errors.Is(err, executor.ErrInvalidIP):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		log.Printf("server: unban of %s failed: %v", ip, err)
		writeError(w, http.StatusInternalServerError, "unban failed: "+err.Error())
		return
	case len(removed) == 0:
		msg := "address is not banned"
		for _, p := range s.cfg.Band.Peers {
			if p.Send {
				msg += " here; the peers are still told, to lift bans made from this server's reports"
				break
			}
		}
		writeError(w, http.StatusNotFound, msg)
		return
	}

	log.Printf("server: user %q unbanned %s", user(r), ip)
	out := make([]banJSON, 0, len(removed))
	for _, b := range removed {
		out = append(out, toBanJSON(b))
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": out})
}

// user returns the authenticated user name of a request.
func user(r *http.Request) string {
	name, _, _ := r.BasicAuth()
	return name
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type violationJSON struct {
	ID        int64   `json:"id"`
	Rule      string  `json:"rule"`
	IP        string  `json:"ip"`
	Filter    string  `json:"filter"`
	Username  *string `json:"username,omitempty"`
	Email     *string `json:"email,omitempty"`
	Line      string  `json:"line"`
	Timestamp string  `json:"timestamp"`
}

func (s *Server) handleViolations(w http.ResponseWriter, r *http.Request) {
	limit, ok := limitParam(w, r, 50)
	if !ok {
		return
	}

	violations, err := s.db.RecentViolations(limit, r.URL.Query().Get("ip"))
	if err != nil {
		s.dbError(w, "violations", err)
		return
	}

	out := make([]violationJSON, 0, len(violations))
	for _, v := range violations {
		out = append(out, violationJSON{
			ID:        v.ID,
			Rule:      v.Rule,
			IP:        v.IP,
			Filter:    v.Filter,
			Username:  v.Username,
			Email:     v.Email,
			Line:      v.Line,
			Timestamp: v.Timestamp.Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) dbError(w http.ResponseWriter, what string, err error) {
	log.Printf("server: database error fetching %s: %v", what, err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database error"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("server: error writing response: %v", err)
	}
}
