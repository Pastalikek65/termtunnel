package client

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/pion/webrtc/v4"
	"github.com/termtunnel/termtunnel/pkg/nat"
	"github.com/termtunnel/termtunnel/pkg/protocol"
	"github.com/termtunnel/termtunnel/pkg/tunnel"
)

// GuestConfig configures a TermTunnel guest.
type GuestConfig struct {
	URL       string // shareable tunnel URL, http(s)://host/t/<id>#<token>
	LocalAddr string // local TCP listener address (":0" binds a free port)
}

// Guest connects to a host's tunnel and exposes it as a local TCP listener.
type Guest struct {
	Config GuestConfig

	mu   sync.Mutex
	addr net.Addr
}

// Addr returns the bound local listener address once the listener exists,
// nil before that.
func (g *Guest) Addr() net.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.addr
}

func (g *Guest) setAddr(a net.Addr) {
	g.mu.Lock()
	g.addr = a
	g.mu.Unlock()
}

// Run joins the tunnel, completes the WebRTC signaling dance with the host,
// runs the Noise handshake over the datachannel, and forwards every accepted
// local connection into the tunnel until ctx is cancelled, the host goes
// offline, or the relay reports an error.
func (g *Guest) Run(ctx context.Context) error {
	relayWS, id, token, err := ParseTunnelURL(g.Config.URL)
	if err != nil {
		return err
	}
	rc, err := protocol.DialRelay(relayWS)
	if err != nil {
		return fmt.Errorf("guest: dial relay: %w", err)
	}
	defer rc.Close()

	if err := rc.Join(id, tokenHashHex(hex.EncodeToString(token))); err != nil {
		return fmt.Errorf("guest: join: %w", err)
	}

	static, err := protocol.NewKeypair()
	if err != nil {
		return fmt.Errorf("guest: keypair: %w", err)
	}

	var (
		stuns     []string
		turn      *protocol.TURNConfig
		pc        *webrtc.PeerConnection
		plane     *dataPlane
		pending   []webrtc.ICECandidateInit
		remoteSet bool
	)

	// handleOffer builds the peer connection and answers the host's SDP
	// offer, then flushes any candidates that raced ahead of it.
	handleOffer := func(sig protocol.Signal) error {
		if pc != nil {
			return errors.New("guest: unexpected second offer")
		}
		pc, err = webrtc.NewPeerConnection(webrtc.Configuration{
			ICEServers: nat.ICEServers(stuns, turn),
		})
		if err != nil {
			return fmt.Errorf("guest: peer connection: %w", err)
		}
		pc.OnDataChannel(func(dc *webrtc.DataChannel) {
			plane = newDataPlane(ctx, pc, dc, protocol.RoleInitiator, static, token, g.guestServeAfter)
		})
		pc.OnICECandidate(func(c *webrtc.ICECandidate) {
			if c == nil {
				return // gathering complete
			}
			cj := c.ToJSON()
			_ = rc.Signal(protocol.Signal{Kind: "candidate", Cand: &cj})
		})
		if err := pc.SetRemoteDescription(*sig.SDP); err != nil {
			pc.Close()
			return fmt.Errorf("guest: remote description: %w", err)
		}
		remoteSet = true
		for _, c := range pending {
			if err := pc.AddICECandidate(c); err != nil {
				pc.Close()
				return fmt.Errorf("guest: candidate: %w", err)
			}
		}
		pending = nil
		answer, err := pc.CreateAnswer(nil)
		if err != nil {
			pc.Close()
			return fmt.Errorf("guest: answer: %w", err)
		}
		if err := pc.SetLocalDescription(answer); err != nil {
			pc.Close()
			return fmt.Errorf("guest: local description: %w", err)
		}
		return rc.Signal(protocol.Signal{Kind: "sdp", SDP: &answer})
	}

	for {
		select {
		case <-ctx.Done():
			teardown(plane, pc)
			return nil
		case <-planeDone(plane):
			// Data path over. Clean exit when the outer context is done;
			// otherwise propagate the failure.
			if ctx.Err() != nil {
				return nil
			}
			pc.Close()
			if plane != nil && plane.err != nil {
				return plane.err
			}
			return errors.New("guest: session ended")
		case m := <-rc.Events():
			switch m.T {
			case protocol.MsgWelcome:
				if m.STUN != nil {
					stuns = m.STUN
				}
				if m.TURN != nil {
					turn = m.TURN
				}
			case protocol.MsgOffline:
				teardown(plane, pc)
				return errors.New("guest: tunnel offline")
			case protocol.MsgError:
				teardown(plane, pc)
				return fmt.Errorf("guest: relay: %s", m.Msg)
			case protocol.MsgSignal:
				sig, err := unmarshalSignal(m.Data)
				if err != nil {
					teardown(plane, pc)
					return err
				}
				switch sig.Kind {
				case "sdp":
					if sig.SDP == nil {
						continue
					}
					if err := handleOffer(sig); err != nil {
						teardown(plane, pc)
						return err
					}
				case "candidate":
					if sig.Cand == nil {
						continue
					}
					if remoteSet {
						if err := pc.AddICECandidate(*sig.Cand); err != nil {
							teardown(plane, pc)
							return fmt.Errorf("guest: candidate: %w", err)
						}
					} else {
						pending = append(pending, *sig.Cand)
					}
				}
			}
		}
	}
}

// planeDone returns a channel that closes when the plane's session ends, or
// nil while the plane does not exist yet (a nil channel disables the select
// case).
func planeDone(p *dataPlane) <-chan struct{} {
	if p == nil {
		return nil
	}
	return p.done
}

// teardown cancels the data plane and closes the peer connection.
func teardown(p *dataPlane, pc *webrtc.PeerConnection) {
	if p != nil {
		p.cancel()
	}
	if pc != nil {
		pc.Close()
	}
}

// guestServeAfter binds the local listener and forwards every accepted
// connection into the tunnel until the session context is cancelled.
func (g *Guest) guestServeAfter(ctx context.Context, m *tunnel.Multiplexer) error {
	ln, err := net.Listen("tcp", g.Config.LocalAddr)
	if err != nil {
		return fmt.Errorf("guest: listen: %w", err)
	}
	defer ln.Close()
	g.setAddr(ln.Addr())
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			return nil // listener closed: session over
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = m.Push(ctx, c)
		}()
	}
}
