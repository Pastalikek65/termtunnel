package relay

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/termtunnel/termtunnel/pkg/nat"
	"github.com/termtunnel/termtunnel/pkg/protocol"
)

// client is one WebSocket connection. The read loop routes inbound
// envelopes into the hub; the write loop drains the outbound queue.
// A client is bound to a room only while registered/joined.
type client struct {
	conn *websocket.Conn
	send chan protocol.Msg // outbound queue (buffered; never closed)

	id     string // room id once registered/joined ("" = unattached)
	isHost bool   // true: host, false: guest

	closeOnce sync.Once
}

// closeConn tears the socket down (idempotent; unblocks the read loop).
func (c *client) closeConn() { c.closeOnce.Do(func() { c.conn.Close() }) }

// enqueue queues an outbound envelope. It never blocks: if the peer's
// write loop has fallen behind, the peer is considered gone.
func (c *client) enqueue(m protocol.Msg) bool {
	select {
	case c.send <- m:
		return true
	default:
		return false
	}
}

// room is a tunnel room: exactly one host, at most one guest.
type room struct {
	id    string
	token []byte // SHA-256(token), 32 bytes

	host  *client
	guest *client
}

// Server brokers signaling between host and guest peers. It binds one
// TCP listener for HTTP/WebSocket (signaling) and one UDP listener for
// the built-in TURN relay. Serve returns once the listeners are up; the
// server runs until ctx is cancelled or Close is called.
type Server struct {
	cfg Config

	httpAddr   string // bound HTTP/WS listen address
	turnAddr   string // bound TURN UDP address, "" when TURN is disabled
	wsScheme   string // "ws" or "wss"
	turn       *turnServer
	stuns      []string             // announced STUN servers (welcome)
	turnCfg    *protocol.TURNConfig // announced TURN relay (welcome, nil when disabled)
	publicHost string

	mu    sync.Mutex
	rooms map[string]*room

	shutdown  chan struct{} // closed by Close()
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// Config configures the relay. Addr and TurnAddr may be ":0" to bind
// ephemeral ports (used by tests).
type Config struct {
	Addr       string // HTTP/WS listen address
	TurnAddr   string // TURN UDP listen address ("" = no TURN, signaling only)
	PublicHost string // externally reachable host/IP for tunnel URLs, STUN and TURN ("" = detected)
	PublicIP   string // externally reachable IP for TURN relay allocations ("" = PublicHost)
	CertFile   string // TLS certificate (with KeyFile, enables wss://)
	KeyFile    string // TLS private key
}

// Serve starts the relay: it binds the TURN UDP listener and the
// HTTP/WS listener, then returns with the server running. The server
// stops when ctx is cancelled or Close is called.
func Serve(ctx context.Context, cfg Config) (*Server, error) {
	publicHost := cfg.PublicHost
	if publicHost == "" {
		publicHost = DetectPublicIP() // fallback 127.0.0.1 per contract
	}
	publicIP := cfg.PublicIP
	if publicIP == "" {
		publicIP = publicHost
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("relay: listen %s: %w", cfg.Addr, err)
	}

	s := &Server{
		cfg:        cfg,
		rooms:      make(map[string]*room),
		shutdown:   make(chan struct{}),
		httpAddr:   ln.Addr().String(),
		wsScheme:   "ws",
		publicHost: publicHost,
	}
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		s.wsScheme = "wss"
	}

	// TURN is a fallback: a relay with a dead TURN can still broker
	// signaling, so a TURN bootstrap failure only disables TURN. An empty
	// TurnAddr configures no TURN at all (signaling-only relay).
	if cfg.TurnAddr == "" {
		log.Printf("relay: turn disabled (no TurnAddr)")
		s.stuns = nat.DefaultSTUN()
	} else if turn, err := startTURN(cfg.TurnAddr, publicIP); err != nil {
		log.Printf("relay: turn disabled: %v", err)
		s.stuns = nat.DefaultSTUN()
	} else {
		s.turn = turn
		s.turnAddr = turn.addr
		_, port, _ := net.SplitHostPort(turn.addr)
		s.stuns = append([]string{"stun:" + publicHost + ":" + port}, nat.DefaultSTUN()...)
		s.turnCfg = &protocol.TURNConfig{
			URL:  "turn:" + publicHost + ":" + port,
			User: turn.user,
			Pass: turn.pass,
		}
	}

	s.wg.Add(1)
	go s.serveHTTP(ctx, ln)

	return s, nil
}

// serveHTTP runs the HTTP mux until ctx is cancelled or the server shuts
// down.
func (s *Server) serveHTTP(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	defer s.turnClose()

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/t/", s.handleTunnelPage)
	mux.HandleFunc("/ws", s.handleWS)

	hserver := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-s.shutdown:
		}
		hserver.Close()
	}()

	var err error
	if s.wsScheme == "wss" {
		err = hserver.ServeTLS(ln, s.cfg.CertFile, s.cfg.KeyFile)
	} else {
		err = hserver.Serve(ln)
	}
	if err != nil && ctx.Err() == nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("relay: http server: %v", err)
	}
}

func (s *Server) turnClose() {
	if s.turn != nil {
		s.turn.Close()
	}
}

// Addr returns the bound HTTP/WS address (host:port).
func (s *Server) Addr() string { return s.httpAddr }

// TurnAddr returns the bound TURN UDP address, or "" when TURN is disabled.
func (s *Server) TurnAddr() string { return s.turnAddr }

// WSURL returns the signaling WebSocket URL, e.g. ws://127.0.0.1:8080/ws.
func (s *Server) WSURL() string {
	return s.wsScheme + "://" + s.httpAddr + "/ws"
}

// TunnelURL returns the public endpoint URL of a tunnel room.
func (s *Server) TunnelURL(id string) string {
	proto := "http"
	if s.wsScheme == "wss" {
		proto = "https"
	}
	return proto + "://" + s.publicHost + "/t/" + id
}

// TURNUser returns the TURN relay username ("" when TURN is disabled).
func (s *Server) TURNUser() string {
	if s.turnCfg == nil {
		return ""
	}
	return s.turnCfg.User
}

// TURNPass returns the TURN relay password ("" when TURN is disabled).
func (s *Server) TURNPass() string {
	if s.turnCfg == nil {
		return ""
	}
	return s.turnCfg.Pass
}

// Close shuts the server down: HTTP listener, all room connections and
// the TURN listener. Idempotent; safe to call multiple times.
func (s *Server) Close() error {
	s.closeOnce.Do(func() { close(s.shutdown) })
	s.wg.Wait()
	return nil
}

// handleWS upgrades the connection and pumps envelopes in both directions.
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	upgrader := &websocket.Upgrader{
		CheckOrigin: func(*http.Request) bool { return true }, // rooms are token-gated, not origin-gated
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(1 << 20) // 1 MiB envelopes

	c := &client{
		conn: conn,
		send: make(chan protocol.Msg, 8),
	}
	defer c.closeConn()

	// Read loop: route inbound envelopes into the hub.
	go func() {
		defer c.closeConn()
		for {
			var m protocol.Msg
			if err := conn.ReadJSON(&m); err != nil {
				s.leave(c)
				return
			}
			s.route(c, m)
		}
	}()

	// Write loop: drain the outbound queue.
	s.wg.Add(1)
	defer s.wg.Done()
	for {
		select {
		case m := <-c.send:
			if err := conn.WriteJSON(m); err != nil {
				s.leave(c)
				return
			}
		case <-s.shutdown:
			return
		}
	}
}

// route dispatches one inbound envelope.
func (s *Server) route(c *client, m protocol.Msg) {
	switch m.T {
	case protocol.MsgRegister:
		s.register(c, m)
	case protocol.MsgJoin:
		s.join(c, m)
	case protocol.MsgSignal:
		s.relaySignal(c, m)
	default:
		c.enqueue(errMsg("", "bad t"))
	}
}

func errMsg(id, msg string) protocol.Msg {
	return protocol.Msg{T: protocol.MsgError, ID: id, Msg: msg}
}

// register creates a room and makes the caller its host. A room can be
// created only once: a second register for the same id is rejected.
func (s *Server) register(c *client, m protocol.Msg) {
	existing := s.roomOf(c)
	if existing != nil {
		c.enqueue(errMsg(m.ID, "already registered"))
		return
	}
	if !validID(m.ID) {
		c.enqueue(errMsg(m.ID, "invalid id"))
		return
	}
	token, ok := parseTokenHash(m.TokenHash)
	if !ok {
		c.enqueue(errMsg(m.ID, "invalid token_hash"))
		return
	}

	s.mu.Lock()
	if _, exists := s.rooms[m.ID]; exists {
		s.mu.Unlock()
		c.enqueue(errMsg(m.ID, "room busy"))
		return
	}
	r := &room{id: m.ID, token: token, host: c}
	s.rooms[m.ID] = r
	s.mu.Unlock()

	c.id = m.ID
	c.isHost = true
	c.enqueue(protocol.Msg{T: protocol.MsgRegistered, ID: m.ID})
}

// join attaches the caller to an existing room as its guest. Wrong token
// hashes are rejected with "403"; unknown rooms with "404".
func (s *Server) join(c *client, m protocol.Msg) {
	existing := s.roomOf(c)
	if existing != nil {
		c.enqueue(errMsg(m.ID, "already joined"))
		return
	}
	if !validID(m.ID) {
		c.enqueue(errMsg(m.ID, "invalid id"))
		return
	}
	token, ok := parseTokenHash(m.TokenHash)
	if !ok {
		c.enqueue(errMsg(m.ID, "invalid token_hash"))
		return
	}

	s.mu.Lock()
	r, exists := s.rooms[m.ID]
	if !exists {
		s.mu.Unlock()
		c.enqueue(errMsg(m.ID, "404"))
		return
	}
	if subtle.ConstantTimeCompare(r.token, token) != 1 {
		s.mu.Unlock()
		c.enqueue(errMsg(m.ID, "403"))
		return
	}
	if r.guest != nil {
		s.mu.Unlock()
		c.enqueue(errMsg(m.ID, "room busy"))
		return
	}
	r.guest = c
	host := r.host
	s.mu.Unlock()

	c.id = m.ID
	c.isHost = false
	c.enqueue(protocol.Msg{T: protocol.MsgWelcome, Online: true, STUN: s.stuns, TURN: s.turnCfg})
	if host != nil && !host.enqueue(protocol.Msg{T: protocol.MsgReady}) {
		s.leave(host) // host is gone: fold the join and notify the guest
	}
}

// relaySignal forwards a signal envelope verbatim to the room's peer.
func (s *Server) relaySignal(c *client, m protocol.Msg) {
	s.mu.Lock()
	r := s.rooms[c.id]
	var peer *client
	if r != nil {
		switch {
		case r.host == c:
			peer = r.guest
		case r.guest == c:
			peer = r.host
		}
	}
	s.mu.Unlock()

	if peer == nil {
		c.enqueue(errMsg(m.ID, "404"))
		return
	}
	if !peer.enqueue(m) {
		s.leave(peer)
	}
}

// leave detaches c from its room. The host leaving removes the room (the
// guest gets offline); the guest leaving leaves the room registered with
// the host idling. Idempotent.
func (s *Server) leave(c *client) {
	s.mu.Lock()
	r := s.rooms[c.id]
	switch {
	case r == nil:
		s.mu.Unlock()
		return
	case r.host == c:
		guest := r.guest
		delete(s.rooms, c.id)
		s.mu.Unlock()
		if guest != nil {
			guest.enqueue(protocol.Msg{T: protocol.MsgOffline})
		}
	case r.guest == c:
		host := r.host
		r.guest = nil
		s.mu.Unlock()
		if host != nil {
			host.enqueue(protocol.Msg{T: protocol.MsgIdle})
		}
	default:
		s.mu.Unlock()
	}
}

// roomOf returns the room c is attached to, or nil.
func (s *Server) roomOf(c *client) *room {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rooms[c.id]
}

// handleRoot reports the service identity.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	s.writeJSON(w, map[string]string{"service": "termtunnel-relay"})
}

// handleHealthz reports liveness.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, map[string]string{"service": "termtunnel-relay"})
}

// handleTunnelPage renders the public info page for a tunnel room.
func (s *Server) handleTunnelPage(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/t/")
	if !validID(id) {
		http.NotFound(w, r)
		return
	}
	host := s.publicHost
	if h := r.Host; h != "" {
		host = h // the address the requester actually used
	}
	fmt.Fprintf(w,
		"TermTunnel tunnel %s.\n\n"+
			"Connect with: termtunnel connect %s://%s/t/%s#<token>\n"+
			"(the relay never sees the token fragment)\n",
		id, s.wsScheme, host, id)
}

func (s *Server) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

var (
	idRe  = regexp.MustCompile(`^[a-z0-9]{4,24}$`)
	hexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// validID checks the room id charset: lowercase alphanumeric, 4-24 chars.
func validID(id string) bool { return idRe.MatchString(id) }

// parseTokenHash validates and decodes a SHA-256 hex token hash.
func parseTokenHash(h string) ([]byte, bool) {
	if !hexRe.MatchString(h) {
		return nil, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return nil, false
	}
	return b, true
}
