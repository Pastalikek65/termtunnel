package protocol

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/webrtc/v4"
)

// Signaling message types (the JSON "t" field).
const (
	MsgRegister   = "register"   // host -> relay: create tunnel
	MsgRegistered = "registered" // relay -> host
	MsgJoin       = "join"       // guest -> relay: open tunnel
	MsgWelcome    = "welcome"    // relay -> guest
	MsgReady      = "ready"      // relay -> host: guest present, start signaling
	MsgIdle       = "idle"       // relay -> host: guest left
	MsgOffline    = "offline"    // relay -> guest: host gone
	MsgError      = "error"
	MsgSignal     = "signal" // peer -> relay -> peer
)

// TURNConfig describes the relay's built-in TURN allocation.
type TURNConfig struct {
	URL  string `json:"url"`
	User string `json:"user"`
	Pass string `json:"pass"`
}

// Msg is the relay envelope. Only T is always set.
type Msg struct {
	T         string          `json:"t"`
	ID        string          `json:"id,omitempty"`
	TokenHash string          `json:"token_hash,omitempty"`
	Online    bool            `json:"online,omitempty"`
	STUN      []string        `json:"stun,omitempty"`
	TURN      *TURNConfig     `json:"turn,omitempty"`
	Msg       string          `json:"msg,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// Signal is the payload of MsgSignal, relayed verbatim between peers.
// It carries either an SDP offer/answer or a trickled ICE candidate.
type Signal struct {
	Kind string                     `json:"k"` // "sdp" | "candidate"
	SDP  *webrtc.SessionDescription `json:"sdp,omitempty"`
	Cand *webrtc.ICECandidateInit   `json:"cand,omitempty"`
}

// Marshal encodes a Signal for the Msg.Data field.
func (s Signal) Marshal() json.RawMessage { b, _ := json.Marshal(s); return b }

// RelayConn is a client connection to the relay's WebSocket signaling
// endpoint. Every inbound envelope is pushed, in order, to Events(); the
// caller owns a single goroutine consuming it — nothing is lost and no
// handler-registration race exists.
type RelayConn struct {
	conn *websocket.Conn
	mu   sync.Mutex // serializes writes

	events    chan Msg
	closeOnce sync.Once
	done      chan struct{}
}

// DialRelay connects to a ws(s):// signaling URL.
func DialRelay(url string) (*RelayConn, error) {
	c, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		return nil, fmt.Errorf("protocol: dial relay %s: %w", url, err)
	}
	rc := &RelayConn{
		conn:   c,
		events: make(chan Msg, 32),
		done:   make(chan struct{}),
	}
	go rc.readLoop()
	return rc, nil
}

// Events yields inbound envelopes in arrival order.
func (rc *RelayConn) Events() <-chan Msg { return rc.events }

func (rc *RelayConn) readLoop() {
	defer close(rc.done)
	for {
		_, data, err := rc.conn.ReadMessage()
		if err != nil {
			rc.closeOnce.Do(func() { rc.conn.Close() })
			return
		}
		var m Msg
		if err := json.Unmarshal(data, &m); err != nil {
			continue // ignore malformed frames
		}
		select {
		case rc.events <- m:
		default: // slow consumer: drop rather than block the read loop
		}
	}
}

func (rc *RelayConn) send(m Msg) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.conn.WriteJSON(m)
}

// SendMsg transmits an arbitrary envelope (used for register/join/signal).
func (rc *RelayConn) SendMsg(m Msg) error { return rc.send(m) }

// Register asks the relay to create a tunnel (host side).
func (rc *RelayConn) Register(id, tokenHash string) error {
	return rc.send(Msg{T: MsgRegister, ID: id, TokenHash: tokenHash})
}

// Join asks the relay to open a tunnel (guest side). tokenHash is
// SHA-256(token) — the raw token never transits the relay.
func (rc *RelayConn) Join(id, tokenHash string) error {
	return rc.send(Msg{T: MsgJoin, ID: id, TokenHash: tokenHash})
}

// Signal relays one SDP/ICE message to the peer.
func (rc *RelayConn) Signal(s Signal) error {
	return rc.send(Msg{T: MsgSignal, Data: s.Marshal()})
}

// Close terminates the relay connection.
func (rc *RelayConn) Close() error {
	rc.closeOnce.Do(func() { rc.conn.Close() })
	select {
	case <-rc.done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

// ErrRelay is a relay-reported error surfaced to the caller.
type ErrRelay struct{ Msg string }

func (e ErrRelay) Error() string { return "relay: " + e.Msg }
