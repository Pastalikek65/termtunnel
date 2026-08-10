package protocol

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// Channel is a reliable, ordered, binary message transport — a WebRTC
// DataChannel in production, an in-memory pipe in tests.
type Channel interface {
	// Send enqueues one complete message.
	Send([]byte) error
}

// Transport encrypts plaintext frames with the Noise session and hands
// decrypted inbound frames to OnFrame.
type Transport struct {
	ch        Channel
	sendCS    *noise.CipherState
	recvCS    *noise.CipherState
	buffered  func() uint64
	highWater uint64

	mu      sync.Mutex // serializes ch.Send
	onFrame func(Frame)
}

// NewTransport wraps a Noise session around a channel. hwm is the outbound
// buffered-amount threshold (bytes) above which SendFrame pauses.
func NewTransport(ch Channel, s *Session, hwm uint64) *Transport {
	return &Transport{
		ch:        ch,
		sendCS:    s.SendCS,
		recvCS:    s.RecvCS,
		buffered:  func() uint64 { return 0 },
		highWater: hwm,
	}
}

// SetBuffered registers a function returning the transport's queued bytes
// (DataChannel.BufferedAmount); used to drive send-side flow control.
func (t *Transport) SetBuffered(f func() uint64) { t.buffered = f }

// OnFrame registers the frame dispatcher, called synchronously from Recv.
func (t *Transport) OnFrame(f func(Frame)) { t.onFrame = f }

// SendFrame encrypts and transmits one frame, pausing while the underlying
// buffer is above highWater so a slow peer cannot cause unbounded growth.
func (t *Transport) SendFrame(f Frame) error {
	if t.sendCS == nil {
		return errors.New("protocol: no send cipher state")
	}
	ct, err := t.sendCS.Encrypt(nil, nil, f.Marshal())
	if err != nil {
		return err
	}
	for t.buffered != nil && t.buffered() > t.highWater {
		time.Sleep(5 * time.Millisecond)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ch.Send(ct)
}

// Recv decrypts one inbound datachannel message and dispatches its frame.
// It MUST be called serially (datachannel ordering guarantees this).
func (t *Transport) Recv(data []byte) error {
	if t.recvCS == nil {
		return errors.New("protocol: no recv cipher state")
	}
	pt, err := t.recvCS.Decrypt(nil, nil, data)
	if err != nil {
		return fmt.Errorf("protocol: decrypt: %w", err)
	}
	f, err := UnmarshalFrame(pt)
	if err != nil {
		return err
	}
	if t.onFrame != nil {
		t.onFrame(f)
	}
	return nil
}
