package client

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"github.com/flynn/noise"
	"github.com/pion/webrtc/v4"
	"github.com/termtunnel/termtunnel/pkg/nat"
	"github.com/termtunnel/termtunnel/pkg/protocol"
	"github.com/termtunnel/termtunnel/pkg/tunnel"
)

// registerAttempts bounds retries when the relay reports the generated id as
// already in use.
const registerAttempts = 3

// HostConfig configures a TermTunnel host.
type HostConfig struct {
	RelayURL  string   // relay WebSocket signaling URL (ws:// or wss://)
	LocalAddr string   // TCP address of the local service to expose
	Stun      []string // optional override for the relay-announced STUN list
	Token     []byte   // optional fixed tunnel token (default: random per run)
}

// Host exposes a local TCP service through a relay-registered tunnel.
type Host struct {
	Config HostConfig
}

// Run registers a tunnel with the relay and serves every guest that joins
// until ctx is cancelled. onURL is invoked once, with the shareable tunnel
// URL, as soon as registration succeeds. Guests are served sequentially;
// each guest gets a fresh peer connection, torn down when it goes idle.
func (h *Host) Run(ctx context.Context, onURL func(string)) error {
	token := h.Config.Token
	if len(token) == 0 {
		var err error
		token, err = protocol.RandomToken(32)
		if err != nil {
			return fmt.Errorf("host: token: %w", err)
		}
	}
	tokenText := tokenTextFromConfig(token)
	token = tokenBytes(tokenText)

	relayWS, err := RelayWSURL(h.Config.RelayURL)
	if err != nil {
		return err
	}
	rc, err := protocol.DialRelay(relayWS)
	if err != nil {
		return fmt.Errorf("host: dial relay: %w", err)
	}
	defer rc.Close()

	static, err := protocol.NewKeypair()
	if err != nil {
		return fmt.Errorf("host: keypair: %w", err)
	}

	onID := func(id string) {
		if onURL == nil {
			return
		}
		if u, err := TunnelURL(relayWS, id, tokenText); err == nil {
			onURL(u)
		}
	}
	if _, err := registerWithRetry(ctx, rc, tokenHashHex(tokenText), onID); err != nil {
		return err
	}

	// Single event loop for the rest of the run: a fresh guest session per
	// MsgReady, torn down on MsgIdle or any relay error.
	for {
		select {
		case <-ctx.Done():
			return nil
		case m := <-rc.Events():
			switch m.T {
			case protocol.MsgReady:
				if err := h.serveGuest(ctx, rc, static, token); err != nil {
					return err
				}
			case protocol.MsgIdle:
				// guest already gone; nothing to tear down
			case protocol.MsgError:
				return fmt.Errorf("host: relay: %s", m.Msg)
			}
		}
	}
}

// registerWithRetry registers the tunnel, retrying with a fresh id when the
// relay reports the id as busy, and invokes onID with the assigned id.
func registerWithRetry(ctx context.Context, rc *protocol.RelayConn, tokenHash string, onID func(string)) (string, error) {
	for attempt := 0; attempt < registerAttempts; attempt++ {
		rb, err := protocol.RandomToken(4)
		if err != nil {
			return "", fmt.Errorf("host: id: %w", err)
		}
		id := hex.EncodeToString(rb)
		if err := rc.Register(id, tokenHash); err != nil {
			return "", fmt.Errorf("host: register: %w", err)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case m := <-rc.Events():
			switch m.T {
			case protocol.MsgRegistered:
				if onID != nil {
					onID(m.ID)
				}
				return m.ID, nil
			case protocol.MsgError:
				if roomBusy(m.Msg) {
					continue
				}
				return "", fmt.Errorf("host: relay: %s", m.Msg)
			default:
				return "", fmt.Errorf("host: unexpected %q while registering", m.T)
			}
		}
	}
	return "", fmt.Errorf("host: register: room busy after %d attempts", registerAttempts)
}

// roomBusy reports whether a relay error text describes an id collision.
func roomBusy(msg string) bool {
	l := strings.ToLower(msg)
	return strings.Contains(l, "busy") || strings.Contains(l, "exists")
}

// serveGuest runs one guest session: ICE offer/answer + candidate signaling,
// the Noise handshake over the datachannel, and the tunnel mux serving the
// local service. It returns when the guest goes idle, the session fails, or
// ctx is cancelled; the outer loop then waits for the next guest.
func (h *Host) serveGuest(ctx context.Context, rc *protocol.RelayConn, static *noise.DHKey, token []byte) error {
	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{
		ICEServers: nat.ICEServers(h.Config.Stun, nil),
	})
	if err != nil {
		return fmt.Errorf("host: peer connection: %w", err)
	}
	dc, err := pc.CreateDataChannel(datachannelLabel, nil)
	if err != nil {
		pc.Close()
		return fmt.Errorf("host: datachannel: %w", err)
	}
	plane := newDataPlane(ctx, pc, dc, protocol.RoleResponder, static, token, hostServeAfter(h.Config.LocalAddr))
	defer plane.close()

	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return // gathering complete
		}
		cj := c.ToJSON()
		_ = rc.Signal(protocol.Signal{Kind: "candidate", Cand: &cj})
	})

	offer, err := pc.CreateOffer(nil)
	if err != nil {
		pc.Close()
		return fmt.Errorf("host: offer: %w", err)
	}
	if err := pc.SetLocalDescription(offer); err != nil {
		pc.Close()
		return fmt.Errorf("host: local description: %w", err)
	}
	if err := rc.Signal(protocol.Signal{Kind: "sdp", SDP: &offer}); err != nil {
		pc.Close()
		return fmt.Errorf("host: signal offer: %w", err)
	}

	// Candidates can outrun the answer on the wire; queue until the remote
	// description is set, then flush.
	var pending []webrtc.ICECandidateInit
	remoteSet := false

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-plane.done:
			// Data path over (handshake failure, peer gone, teardown).
			// The relay will send MsgIdle; the outer loop waits for the
			// next guest. A session-local failure does not kill the host.
			return nil
		case m := <-rc.Events():
			switch m.T {
			case protocol.MsgError:
				return fmt.Errorf("host: relay: %s", m.Msg)
			case protocol.MsgIdle:
				return nil
			case protocol.MsgSignal:
				sig, err := unmarshalSignal(m.Data)
				if err != nil {
					return err
				}
				switch sig.Kind {
				case "sdp":
					if sig.SDP == nil {
						continue
					}
					if err := pc.SetRemoteDescription(*sig.SDP); err != nil {
						return fmt.Errorf("host: remote description: %w", err)
					}
					remoteSet = true
					for _, c := range pending {
						if err := pc.AddICECandidate(c); err != nil {
							return fmt.Errorf("host: candidate: %w", err)
						}
					}
					pending = nil
				case "candidate":
					if sig.Cand == nil {
						continue
					}
					if remoteSet {
						if err := pc.AddICECandidate(*sig.Cand); err != nil {
							return fmt.Errorf("host: candidate: %w", err)
						}
					} else {
						pending = append(pending, *sig.Cand)
					}
				}
			}
		}
	}
}

// hostServeAfter registers the local-service dialer and serves streams until
// the session context is cancelled.
func hostServeAfter(localAddr string) func(context.Context, *tunnel.Multiplexer) error {
	return func(ctx context.Context, m *tunnel.Multiplexer) error {
		m.SetDialer(func() (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", localAddr)
		})
		return m.Serve(ctx)
	}
}
