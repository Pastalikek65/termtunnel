// Wire frame format shared by every TermTunnel peer.
//
// A frame is: [type:1][stream:4][payload...] (big-endian). Frames travel
// inside Noise-encrypted DataChannel messages, so the transport layer never
// exposes frame boundaries — DataChannel delivers complete messages and Noise
// keeps them opaque.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Frame types.
const (
	// FrameHello is sent once by each side after the Noise handshake; its
	// payload is the protocol version string. It exists so both peers learn
	// the session is live before any stream traffic flows.
	FrameHello byte = 0x01
	// FrameOpen (guest -> host) asks the host to dial its local service and
	// start pumping a new stream.
	FrameOpen byte = 0x02
	// FrameData carries stream payload bytes (guest <-> host).
	FrameData byte = 0x03
	// FrameClose terminates a stream in either direction; the receiver
	// closes its side of the TCP connection and drops the stream.
	FrameClose byte = 0x04
)

// ProtocolVersion is the payload of FrameHello.
const ProtocolVersion = "tt/1"

// MaxPayload caps a single FrameData payload so a frame stays well under
// the DataChannel/DTLS message ceiling.
const MaxPayload = 16 << 10

// Frame is one multiplexed, plaintext protocol unit.
type Frame struct {
	Type    byte   // one of the Frame* constants
	Stream  uint32 // stream identifier, allocated by the guest
	Payload []byte
}

// Marshal encodes a frame into wire bytes.
func (f Frame) Marshal() []byte {
	out := make([]byte, 5+len(f.Payload))
	out[0] = f.Type
	binary.BigEndian.PutUint32(out[1:5], f.Stream)
	copy(out[5:], f.Payload)
	return out
}

// UnmarshalFrame decodes a wire frame; it does not copy the payload.
func UnmarshalFrame(b []byte) (Frame, error) {
	if len(b) < 5 {
		return Frame{}, errors.New("protocol: frame shorter than 5 bytes")
	}
	t := b[0]
	if t != FrameHello && t != FrameOpen && t != FrameData && t != FrameClose {
		return Frame{}, fmt.Errorf("protocol: unknown frame type 0x%02x", t)
	}
	return Frame{
		Type:    t,
		Stream:  binary.BigEndian.Uint32(b[1:5]),
		Payload: b[5:],
	}, nil
}
