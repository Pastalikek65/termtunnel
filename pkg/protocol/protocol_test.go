package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

// memPipe is a two-ended ordered message channel used to test the Noise
// handshake and Transport without WebRTC.
type memPipe struct {
	c chan []byte
}

func newMemPipe() *memPipe { return &memPipe{c: make(chan []byte, 64)} }

func (p *memPipe) Send(b []byte) error {
	select {
	case p.c <- b:
		return nil
	case <-time.After(2 * time.Second):
		return errPipeTimeout
	}
}

var errPipeTimeout = &pipeTimeoutErr{}

type pipeTimeoutErr struct{}

func (*pipeTimeoutErr) Error() string { return "memPipe: send timeout" }

// link couples two memPipes so a's sends arrive at b and vice versa.
// Returns the two endpoints (a-side, b-side); each endpoint sends into the
// opposite endpoint's inbox.
type endpoint struct {
	send *memPipe // outbound
	recv *memPipe // inbound
}

func link() (*endpoint, *endpoint) {
	aToB, bToA := newMemPipe(), newMemPipe()
	return &endpoint{send: aToB, recv: bToA}, &endpoint{send: bToA, recv: aToB}
}

func TestNoiseHandshakeAndTransport(t *testing.T) {
	hostKP, _ := NewKeypair()
	guestKP, _ := NewKeypair()
	token := []byte("0123456789abcdef0123456789abcdef")

	pairA, pairB := link()

	type result struct {
		s   *Session
		err error
	}
	resA := make(chan result, 1)
	resB := make(chan result, 1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		s, err := Handshake(ctx, pairA.send.Send, pairA.recv.c, RoleInitiator, guestKP, token)
		resA <- result{s, err}
	}()
	go func() {
		s, err := Handshake(ctx, pairB.send.Send, pairB.recv.c, RoleResponder, hostKP, token)
		resB <- result{s, err}
	}()

	ga := <-resA
	gb := <-resB
	if ga.err != nil || gb.err != nil {
		t.Fatalf("handshake failed: initiator=%v responder=%v", ga.err, gb.err)
	}

	// Transport in both directions.
	trA := NewTransport(pairA.send, ga.s, 1<<20)
	trB := NewTransport(pairB.send, gb.s, 1<<20)

	framesA := make(chan Frame, 8)
	framesB := make(chan Frame, 8)
	trA.OnFrame(func(f Frame) { framesA <- f })
	trB.OnFrame(func(f Frame) { framesB <- f })

	// Drain both inbound queues so sends reach the peer's dispatcher.
	go func() {
		for b := range pairA.recv.c {
			trA.Recv(b)
		}
	}()
	go func() {
		for b := range pairB.recv.c {
			trB.Recv(b)
		}
	}()

	msg := []byte("hello through the tunnel")
	if err := trA.SendFrame(Frame{Type: FrameData, Stream: 1, Payload: msg}); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-framesB:
		if f.Type != FrameData || f.Stream != 1 || !bytes.Equal(f.Payload, msg) {
			t.Fatalf("unexpected frame: %+v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no frame received")
	}

	// Reverse direction.
	if err := trB.SendFrame(Frame{Type: FrameClose, Stream: 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-framesA:
		if f.Type != FrameClose || f.Stream != 1 {
			t.Fatalf("unexpected frame: %+v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no close received")
	}
}

func TestNoiseHandshakeRejectsWrongToken(t *testing.T) {
	hostKP, _ := NewKeypair()
	guestKP, _ := NewKeypair()

	pairA, pairB := link()

	errCh := make(chan error, 2)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		_, err := Handshake(ctx, pairA.send.Send, pairA.recv.c, RoleInitiator, guestKP, []byte("token-A"))
		errCh <- err
	}()
	go func() {
		_, err := Handshake(ctx, pairB.send.Send, pairB.recv.c, RoleResponder, hostKP, []byte("token-B"))
		errCh <- err
	}()

	for i := 0; i < 2; i++ {
		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("handshake with mismatched prologue must fail")
			}
		case <-time.After(4 * time.Second):
			t.Fatal("handshake hung")
		}
	}
}

func TestSignalMarshalRoundTrip(t *testing.T) {
	s := Signal{
		Kind: "sdp",
		SDP:  &webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: "v=0\r\nm=application 9 webrtc-datachannel 0"},
	}
	b := s.Marshal()
	var back Signal
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Kind != "sdp" || back.SDP == nil || back.SDP.SDP == "" || back.SDP.Type != webrtc.SDPTypeOffer {
		t.Fatalf("round trip failed: %+v", back)
	}
}
