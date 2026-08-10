package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/flynn/noise"
	"github.com/pion/webrtc/v4"
	"github.com/termtunnel/termtunnel/pkg/protocol"
	"github.com/termtunnel/termtunnel/pkg/tunnel"
)

// datachannelLabel is the negotiated data channel name.
const datachannelLabel = "tt"

// highWater is the transport's outbound buffered-amount threshold (bytes).
const highWater = 1 << 20

// dataPlane owns the encrypted data path over one DataChannel: the Noise XX
// handshake, the frame transport, and the tunnel multiplexer.
//
// All inbound datachannel messages funnel through one buffered channel into
// a single consumer goroutine, so nothing is lost or reordered around the
// handshake: the first few messages feed the Noise handshake, everything
// after it decrypts through the transport. The consumer runs for the whole
// session (transport.Recv must be serial).
type dataPlane struct {
	ctx    context.Context
	cancel context.CancelFunc

	pc *webrtc.PeerConnection
	dc *webrtc.DataChannel

	role   protocol.Role
	static *noise.DHKey
	token  []byte

	// hsCount is how many inbound messages the handshake consumes for this
	// role: initiator 1 (msg2), responder 2 (msg1, msg3).
	hsCount int

	// after runs once the handshake and hello exchange complete, inside the
	// session goroutine: host serves the mux, guest accepts local conns.
	after func(ctx context.Context, m *tunnel.Multiplexer) error

	msgs chan []byte // inbound datachannel messages, fed by OnMessage

	mu  sync.Mutex
	tr  *protocol.Transport // set once the handshake completes
	mux *tunnel.Multiplexer

	done chan struct{} // closed when run() and after() return
	err  error         // valid after done is closed
}

// newDataPlane wires a DataChannel to the data plane. OnOpen starts the
// session goroutine (handshake, hello exchange, after); OnClose and
// peer-connection failure cancel the session. The caller drives SDP/ICE
// signaling around it.
func newDataPlane(ctx context.Context, pc *webrtc.PeerConnection, dc *webrtc.DataChannel, role protocol.Role, static *noise.DHKey, token []byte, after func(context.Context, *tunnel.Multiplexer) error) *dataPlane {
	sctx, cancel := context.WithCancel(ctx)
	p := &dataPlane{
		ctx:    sctx,
		cancel: cancel,
		pc:     pc,
		dc:     dc,
		role:   role,
		static: static,
		token:  token,
		after:  after,
		msgs:   make(chan []byte, 64),
		done:   make(chan struct{}),
	}
	if role == protocol.RoleInitiator {
		p.hsCount = 1
	} else {
		p.hsCount = 2
	}

	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		select {
		case p.msgs <- msg.Data:
		default:
			p.cancel() // runaway peer: drop the session rather than block
		}
	})
	dc.OnOpen(func() { go p.run() })
	dc.OnClose(p.cancel)
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		switch s {
		case webrtc.PeerConnectionStateFailed,
			webrtc.PeerConnectionStateDisconnected,
			webrtc.PeerConnectionStateClosed:
			p.cancel()
		}
	})
	return p
}

// run is the session goroutine: collect the handshake messages, run Noise,
// publish the transport, then act as the single serial consumer of inbound
// frames for the rest of the session.
func (p *dataPlane) run() {
	defer close(p.done)
	defer p.cancel()

	// Phase 1: Noise handshake. A forwarder funnels inbound messages from
	// the serial queue into the handshake as it consumes them (the responder
	// must send msg2 before msg3 can arrive, so prefetching all messages
	// upfront would deadlock). The handshake eats exactly hsCount of them;
	// everything after stays queued for the frame consumer.
	hsRecv := make(chan []byte)
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		for i := 0; i < p.hsCount; i++ {
			select {
			case m := <-p.msgs:
				select {
				case hsRecv <- m:
				case <-p.ctx.Done():
					return
				}
			case <-p.ctx.Done():
				return
			}
		}
	}()
	sess, err := protocol.Handshake(p.ctx, p.dc.Send, hsRecv, p.role, p.static, p.token)
	<-forwardDone
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			p.err = fmt.Errorf("client: handshake: %w", err)
		}
		return
	}

	tr := protocol.NewTransport(p.dc, sess, highWater)
	tr.SetBuffered(p.dc.BufferedAmount)
	mux := tunnel.New(tr.SendFrame)
	tr.OnFrame(mux.HandleFrame)

	p.mu.Lock()
	p.tr = tr
	p.mux = mux
	p.mu.Unlock()

	// Phase 2: the session's single serial frame consumer. It decrypts and
	// dispatches every subsequent message; HandleFrame drives the mux (hello
	// handshake included) synchronously.
	consumerDone := make(chan struct{})
	go func() {
		defer close(consumerDone)
		for {
			select {
			case m := <-p.msgs:
				if err := tr.Recv(m); err != nil {
					p.cancel() // protocol error: kill the session
					return
				}
			case <-p.ctx.Done():
				return
			}
		}
	}()

	// Phase 3: hello exchange (sends ours, waits for the peer's via the
	// consumer above).
	if err := mux.Start(p.ctx); err != nil {
		if !errors.Is(err, context.Canceled) {
			p.err = fmt.Errorf("client: tunnel start: %w", err)
		}
		return
	}

	// Phase 4: role-specific work (serve / accept loop) until teardown.
	if p.after != nil {
		if err := p.after(p.ctx, mux); err != nil && !errors.Is(err, context.Canceled) && p.err == nil {
			p.err = err
		}
	}
	<-consumerDone
}

// close is a synchronous teardown hook for the owning side.
func (p *dataPlane) close() {
	p.cancel()
	p.mu.Lock()
	m := p.mux
	p.mu.Unlock()
	if m != nil {
		m.Close()
	}
	if p.dc != nil {
		p.dc.Close()
	}
}

// unmarshalSignal decodes a relayed signaling payload.
func unmarshalSignal(data json.RawMessage) (protocol.Signal, error) {
	var s protocol.Signal
	if err := json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("client: signal: %w", err)
	}
	return s, nil
}
