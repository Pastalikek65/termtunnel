package relay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
	"github.com/termtunnel/termtunnel/pkg/nat"
	"github.com/termtunnel/termtunnel/pkg/protocol"
)

const testToken = "tunnel-secret-token"

// tokenHash returns the SHA-256 hex hash the relay expects.
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// startTestRelay boots a relay on ephemeral ports for one test.
func startTestRelay(t *testing.T) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := Serve(ctx, Config{
		Addr:       "127.0.0.1:0",
		TurnAddr:   "127.0.0.1:0",
		PublicHost: "127.0.0.1",
		PublicIP:   "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("relay.Serve: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv
}

// dial connects a raw protocol client and registers it for cleanup.
func dial(t *testing.T, srv *Server) *protocol.RelayConn {
	t.Helper()
	rc, err := protocol.DialRelay(srv.WSURL())
	if err != nil {
		t.Fatalf("DialRelay: %v", err)
	}
	t.Cleanup(func() { rc.Close() })
	return rc
}

// next waits for the next inbound envelope.
func next(t *testing.T, rc *protocol.RelayConn) protocol.Msg {
	t.Helper()
	select {
	case m := <-rc.Events():
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for relay message")
		return protocol.Msg{}
	}
}

func TestRegisterAndJoinWelcome(t *testing.T) {
	srv := startTestRelay(t)

	host := dial(t, srv)
	if err := host.Register("alpha", tokenHash(testToken)); err != nil {
		t.Fatalf("register: %v", err)
	}
	if m := next(t, host); m.T != protocol.MsgRegistered || m.ID != "alpha" {
		t.Fatalf("expected registered{alpha}, got %+v", m)
	}

	guest := dial(t, srv)
	if err := guest.Join("alpha", tokenHash(testToken)); err != nil {
		t.Fatalf("join: %v", err)
	}

	// Host is told the guest is present.
	if m := next(t, host); m.T != protocol.MsgReady {
		t.Fatalf("expected ready on host, got %+v", m)
	}

	// Guest gets welcome with online + STUN + TURN config.
	w := next(t, guest)
	if w.T != protocol.MsgWelcome {
		t.Fatalf("expected welcome, got %+v", w)
	}
	if !w.Online {
		t.Fatal("welcome.Online = false, want true")
	}
	if w.TURN == nil {
		t.Fatal("welcome.TURN = nil, want the built-in relay config")
	}
	if w.TURN.User != srv.TURNUser() || w.TURN.Pass != srv.TURNPass() {
		t.Fatalf("welcome.TURN creds %q/%q, want %q/%q", w.TURN.User, w.TURN.Pass, srv.TURNUser(), srv.TURNPass())
	}
	if !strings.HasPrefix(w.TURN.URL, "turn:127.0.0.1:") {
		t.Fatalf("welcome.TURN.URL = %q, want turn:127.0.0.1:<port>", w.TURN.URL)
	}
	if len(w.STUN) < 2 || w.STUN[0] != "stun:127.0.0.1:"+strings.TrimPrefix(srv.TurnAddr(), "127.0.0.1:") {
		t.Fatalf("welcome.STUN = %v, want relay STUN first plus public fallbacks", w.STUN)
	}
}

func TestNoTurnConfigDisablesTURN(t *testing.T) {
	// An empty TurnAddr must produce a TURN-less relay: welcome carries no
	// TURN config and the default public STUN fallback list.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := Serve(ctx, Config{
		Addr:       "127.0.0.1:0",
		TurnAddr:   "",
		PublicHost: "127.0.0.1",
		PublicIP:   "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("relay.Serve: %v", err)
	}
	t.Cleanup(func() { srv.Close() })

	if srv.TURNUser() != "" || srv.TURNPass() != "" || srv.TurnAddr() != "" {
		t.Fatalf("TURN-less relay still reports creds/addr: user=%q pass=%q addr=%q", srv.TURNUser(), srv.TURNPass(), srv.TurnAddr())
	}

	host := dial(t, srv)
	if err := host.Register("charlie", tokenHash(testToken)); err != nil {
		t.Fatalf("register: %v", err)
	}
	next(t, host) // registered

	guest := dial(t, srv)
	if err := guest.Join("charlie", tokenHash(testToken)); err != nil {
		t.Fatalf("join: %v", err)
	}
	next(t, host) // ready
	w := next(t, guest)
	if w.T != protocol.MsgWelcome {
		t.Fatalf("expected welcome, got %+v", w)
	}
	if w.TURN != nil {
		t.Fatalf("welcome.TURN = %+v, want nil for a TURN-less relay", w.TURN)
	}
	if len(w.STUN) != len(nat.DefaultSTUN()) || w.STUN[0] != nat.DefaultSTUN()[0] {
		t.Fatalf("welcome.STUN = %v, want default public STUN list %v", w.STUN, nat.DefaultSTUN())
	}
}

func TestJoinWrongTokenHash(t *testing.T) {
	srv := startTestRelay(t)

	host := dial(t, srv)
	if err := host.Register("bravo", tokenHash(testToken)); err != nil {
		t.Fatalf("register: %v", err)
	}
	next(t, host) // registered

	guest := dial(t, srv)
	if err := guest.Join("bravo", tokenHash("wrong-token")); err != nil {
		t.Fatalf("join: %v", err)
	}
	if m := next(t, guest); m.T != protocol.MsgError || m.Msg != "403" {
		t.Fatalf("expected error 403, got %+v", m)
	}
}

func TestJoinUnknownRoom(t *testing.T) {
	srv := startTestRelay(t)

	guest := dial(t, srv)
	if err := guest.Join("ghost", tokenHash(testToken)); err != nil {
		t.Fatalf("join: %v", err)
	}
	if m := next(t, guest); m.T != protocol.MsgError || m.Msg != "404" {
		t.Fatalf("expected error 404, got %+v", m)
	}
}

func TestInvalidIDRejected(t *testing.T) {
	srv := startTestRelay(t)

	host := dial(t, srv)
	if err := host.Register("Bad!", tokenHash(testToken)); err != nil {
		t.Fatalf("register: %v", err)
	}
	if m := next(t, host); m.T != protocol.MsgError || m.Msg != "invalid id" {
		t.Fatalf("expected invalid id error, got %+v", m)
	}
}

func TestSecondRegisterRoomBusy(t *testing.T) {
	srv := startTestRelay(t)

	host1 := dial(t, srv)
	if err := host1.Register("charlie", tokenHash(testToken)); err != nil {
		t.Fatalf("register: %v", err)
	}
	next(t, host1) // registered

	host2 := dial(t, srv)
	if err := host2.Register("charlie", tokenHash(testToken)); err != nil {
		t.Fatalf("second register: %v", err)
	}
	if m := next(t, host2); m.T != protocol.MsgError || m.Msg != "room busy" {
		t.Fatalf("expected room busy, got %+v", m)
	}

	// A second guest in the same room is also rejected.
	guest1 := dial(t, srv)
	if err := guest1.Join("charlie", tokenHash(testToken)); err != nil {
		t.Fatalf("join: %v", err)
	}
	next(t, guest1) // welcome
	next(t, host1)  // ready

	guest2 := dial(t, srv)
	if err := guest2.Join("charlie", tokenHash(testToken)); err != nil {
		t.Fatalf("second join: %v", err)
	}
	if m := next(t, guest2); m.T != protocol.MsgError || m.Msg != "room busy" {
		t.Fatalf("expected room busy for second guest, got %+v", m)
	}
}

func TestSignalRelayedVerbatim(t *testing.T) {
	srv := startTestRelay(t)

	host := dial(t, srv)
	if err := host.Register("delta", tokenHash(testToken)); err != nil {
		t.Fatalf("register: %v", err)
	}
	next(t, host) // registered

	guest := dial(t, srv)
	if err := guest.Join("delta", tokenHash(testToken)); err != nil {
		t.Fatalf("join: %v", err)
	}
	next(t, host)  // ready
	next(t, guest) // welcome

	// Guest -> host.
	sig := protocol.Signal{Kind: "sdp", SDP: &webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer,
		SDP:  "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n",
	}}
	if err := guest.Signal(sig); err != nil {
		t.Fatalf("guest.Signal: %v", err)
	}
	m := next(t, host)
	if m.T != protocol.MsgSignal {
		t.Fatalf("host got %q, want signal", m.T)
	}
	var got protocol.Signal
	if err := json.Unmarshal(m.Data, &got); err != nil {
		t.Fatalf("signal data not JSON: %v (%s)", err, m.Data)
	}
	if got.Kind != "sdp" || got.SDP == nil || got.SDP.Type != webrtc.SDPTypeOffer {
		t.Fatalf("relayed signal mangled: %+v", got)
	}

	// Host -> guest.
	if err := host.Signal(protocol.Signal{Kind: "sdp", SDP: &webrtc.SessionDescription{
		Type: webrtc.SDPTypeAnswer,
		SDP:  "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\n",
	}}); err != nil {
		t.Fatalf("host.Signal: %v", err)
	}
	m = next(t, guest)
	if m.T != protocol.MsgSignal {
		t.Fatalf("guest got %q, want signal", m.T)
	}
	if err := json.Unmarshal(m.Data, &got); err != nil {
		t.Fatalf("signal data not JSON: %v (%s)", err, m.Data)
	}
	if got.Kind != "sdp" || got.SDP == nil || got.SDP.Type != webrtc.SDPTypeAnswer {
		t.Fatalf("relayed signal mangled: %+v", got)
	}
}

func TestGuestDisconnectHostIdleThenNewGuest(t *testing.T) {
	srv := startTestRelay(t)

	host := dial(t, srv)
	if err := host.Register("echo", tokenHash(testToken)); err != nil {
		t.Fatalf("register: %v", err)
	}
	next(t, host) // registered

	guest1 := dial(t, srv)
	if err := guest1.Join("echo", tokenHash(testToken)); err != nil {
		t.Fatalf("join: %v", err)
	}
	next(t, host)   // ready
	next(t, guest1) // welcome

	// Guest hangs up: the host idles but keeps the room.
	guest1.Close()
	if m := next(t, host); m.T != protocol.MsgIdle {
		t.Fatalf("expected idle on host after guest disconnect, got %+v", m)
	}

	// The next guest triggers ready again.
	guest2 := dial(t, srv)
	if err := guest2.Join("echo", tokenHash(testToken)); err != nil {
		t.Fatalf("second join: %v", err)
	}
	if m := next(t, guest2); m.T != protocol.MsgWelcome || !m.Online {
		t.Fatalf("expected welcome online=true for second guest, got %+v", m)
	}
	if m := next(t, host); m.T != protocol.MsgReady {
		t.Fatalf("expected ready on host for second guest, got %+v", m)
	}
}

func TestHostDisconnectRoomGone(t *testing.T) {
	srv := startTestRelay(t)

	host := dial(t, srv)
	if err := host.Register("foxtrot", tokenHash(testToken)); err != nil {
		t.Fatalf("register: %v", err)
	}
	next(t, host) // registered

	guest := dial(t, srv)
	if err := guest.Join("foxtrot", tokenHash(testToken)); err != nil {
		t.Fatalf("join: %v", err)
	}
	next(t, host)  // ready
	next(t, guest) // welcome

	// Host hangs up: the guest goes offline and the room is deleted.
	host.Close()
	if m := next(t, guest); m.T != protocol.MsgOffline {
		t.Fatalf("expected offline on guest after host disconnect, got %+v", m)
	}

	// A fresh register for the same id now succeeds.
	host2 := dial(t, srv)
	if err := host2.Register("foxtrot", tokenHash(testToken)); err != nil {
		t.Fatalf("re-register after host leave: %v", err)
	}
	if m := next(t, host2); m.T != protocol.MsgRegistered {
		t.Fatalf("expected registered, got %+v", m)
	}
}

func TestHTTPEndpoints(t *testing.T) {
	srv := startTestRelay(t)

	var body struct {
		Service string `json:"service"`
	}
	getJSON := func(path string) {
		t.Helper()
		resp, err := http.Get("http://" + srv.Addr() + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if body.Service != "termtunnel-relay" {
			t.Fatalf("GET %s: service = %q", path, body.Service)
		}
	}
	getJSON("/")
	getJSON("/healthz")

	resp, err := http.Get("http://" + srv.Addr() + "/t/golf")
	if err != nil {
		t.Fatalf("GET /t/golf: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /t/golf: status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("GET /t/golf: Content-Type %q", ct)
	}
	buf := new(strings.Builder)
	if _, err := io.Copy(buf, resp.Body); err != nil {
		t.Fatalf("reading /t/golf body: %v", err)
	}
	page := buf.String()
	if !strings.Contains(page, "TermTunnel tunnel golf.") ||
		!strings.Contains(page, "termtunnel connect ws://") ||
		!strings.Contains(page, "the relay never sees the token fragment") {
		t.Fatalf("GET /t/golf page unexpected:\n%s", page)
	}
}
