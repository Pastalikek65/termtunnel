// Package tunnel multiplexes many TCP connections over one encrypted
// DataChannel. The guest numbers streams and sends open/data/close frames;
// the host dials its local service on open and pumps bytes both ways.
package tunnel

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/termtunnel/termtunnel/pkg/protocol"
)

// SendFn transmits one plaintext frame; the caller's transport encrypts it.
type SendFn func(protocol.Frame) error

// Multiplexer is one direction-agnostic stream multiplexer. The guest calls
// Push for each accepted local connection; the host registers a dialer with
// Serve. All frame handling happens on the HandleFrame goroutine plus one
// pump goroutine per stream.
type Multiplexer struct {
	send SendFn
	dial func() (net.Conn, error) // host-side dialer, set by Serve

	mu      sync.Mutex
	streams map[uint32]net.Conn
	nextID  uint32 // guest-side stream numbering

	helloOnce sync.Once
	helloCh   chan struct{}
	helloErr  error

	closeOnce sync.Once
	closed    chan struct{}
}

// New creates a multiplexer; send must be safe for concurrent use.
func New(send SendFn) *Multiplexer {
	return &Multiplexer{
		send:    send,
		streams: make(map[uint32]net.Conn),
		helloCh: make(chan struct{}),
		closed:  make(chan struct{}),
	}
}

// Start exchanges the hello frame and waits for the peer's hello (version
// check). Call after the Noise handshake, before Serve/Push.
func (m *Multiplexer) Start(ctx context.Context) error {
	if err := m.send(protocol.Frame{Type: protocol.FrameHello, Payload: []byte(protocol.ProtocolVersion)}); err != nil {
		return err
	}
	select {
	case <-m.helloCh:
		return m.helloErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// SetDialer registers the host-side dialer used for every open frame. It
// must be called before any guest pushes a stream (Serve blocks otherwise).
func (m *Multiplexer) SetDialer(dial func() (net.Conn, error)) {
	m.mu.Lock()
	m.dial = dial
	m.mu.Unlock()
}

// Serve is the host side: each open frame dials the local service and pumps.
// It blocks until ctx is cancelled.
func (m *Multiplexer) Serve(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

// Push is the guest side: assigns a stream ID and starts pumping c. Returns
// when the stream ends or ctx is cancelled.
func (m *Multiplexer) Push(ctx context.Context, c net.Conn) error {
	id := m.allocID()
	if err := m.send(protocol.Frame{Type: protocol.FrameOpen, Stream: id}); err != nil {
		c.Close()
		return err
	}
	m.addStream(id, c)
	m.pump(ctx, id, c)
	return nil
}

// HandleFrame routes one inbound frame. Must be reachable from the
// transport's frame dispatcher.
func (m *Multiplexer) HandleFrame(f protocol.Frame) {
	switch f.Type {
	case protocol.FrameHello:
		m.helloOnce.Do(func() {
			if string(f.Payload) != protocol.ProtocolVersion {
				m.helloErr = errors.New("tunnel: peer protocol version mismatch")
			}
			close(m.helloCh)
		})
	case protocol.FrameOpen:
		m.handleOpen(f.Stream, m.dial)
	case protocol.FrameData:
		m.handleData(f.Stream, f.Payload)
	case protocol.FrameClose:
		m.removeStream(f.Stream)
	}
}

// Close tears down every stream. Safe to call multiple times.
func (m *Multiplexer) Close() {
	m.closeOnce.Do(func() {
		close(m.closed)
		m.mu.Lock()
		for id, c := range m.streams {
			c.Close()
			delete(m.streams, id)
		}
		m.mu.Unlock()
	})
}

func (m *Multiplexer) allocID() uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	return m.nextID
}

func (m *Multiplexer) addStream(id uint32, c net.Conn) {
	m.mu.Lock()
	m.streams[id] = c
	m.mu.Unlock()
}

func (m *Multiplexer) removeStream(id uint32) {
	m.mu.Lock()
	c, ok := m.streams[id]
	if ok {
		delete(m.streams, id)
	}
	m.mu.Unlock()
	if ok {
		c.Close()
	}
}

func (m *Multiplexer) handleOpen(id uint32, dial func() (net.Conn, error)) {
	if dial == nil {
		m.removeStream(id)
		return
	}
	c, err := dial()
	if err != nil {
		m.removeStream(id)
		m.send(protocol.Frame{Type: protocol.FrameClose, Stream: id})
		return
	}
	m.addStream(id, c)
	go m.pump(context.Background(), id, c)
}

func (m *Multiplexer) handleData(id uint32, b []byte) {
	m.mu.Lock()
	c, ok := m.streams[id]
	m.mu.Unlock()
	if !ok {
		m.send(protocol.Frame{Type: protocol.FrameClose, Stream: id})
		return
	}
	if _, err := c.Write(b); err != nil {
		m.removeStream(id)
		m.send(protocol.Frame{Type: protocol.FrameClose, Stream: id})
	}
}

// pump copies conn -> frames until EOF, then closes the stream.
func (m *Multiplexer) pump(ctx context.Context, id uint32, c net.Conn) {
	defer m.removeStream(id)
	buf := make([]byte, protocol.MaxPayload)
	for {
		select {
		case <-m.closed:
			return
		case <-ctx.Done():
			return
		default:
		}
		n, err := c.Read(buf)
		if n > 0 {
			if serr := m.send(protocol.Frame{Type: protocol.FrameData, Stream: id, Payload: buf[:n]}); serr != nil {
				m.send(protocol.Frame{Type: protocol.FrameClose, Stream: id})
				return
			}
		}
		if err != nil {
			// Always notify the peer when the stream ends (EOF or error);
			// the peer tears down its TCP side. Best-effort: if the
			// channel is dead, the whole tunnel is gone anyway.
			m.send(protocol.Frame{Type: protocol.FrameClose, Stream: id})
			return
		}
	}
}
