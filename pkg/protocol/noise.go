package protocol

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/flynn/noise"
)

// Role identifies which side of the Noise XX handshake a peer is.
// The guest (URL holder) is the initiator, the host (Termux device)
// is the responder.
type Role bool

const (
	RoleInitiator Role = true
	RoleResponder Role = false
)

// Session is the result of a completed Noise handshake: one CipherState
// per direction. All payloads exchanged afterwards are ChaCha20-Poly1305
// encrypted with fresh per-message nonces (perfect forward secrecy via
// XX ephemerals).
type Session struct {
	SendCS *noise.CipherState // encrypt outbound frames
	RecvCS *noise.CipherState // decrypt inbound frames
}

// CipherSuite is the single suite used everywhere: X25519 + ChaCha20Poly1305
// + SHA-256 (fast on ARM64, no AES-NI dependency — Termux friendly).
func CipherSuite() noise.CipherSuite {
	return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
}

// NewKeypair generates a fresh X25519 keypair from crypto/rand.
func NewKeypair() (*noise.DHKey, error) {
	kp, err := CipherSuite().GenerateKeypair(nil)
	if err != nil {
		return nil, err
	}
	return &kp, nil
}

// Handshake runs the Noise XX handshake to completion over a reliable,
// ordered message channel. recv delivers inbound messages in order; it is
// already drained by the caller's OnMessage handler. Sends go through send.
// ctx cancels a pending receive (e.g. user interrupt or dead peer).
//
// The prologue binds the handshake transcript to the tunnel token: a peer
// that does not know the token cannot complete the handshake, so an attacker
// relaying packets (or the relay itself) cannot forge the session.
func Handshake(ctx context.Context, send func([]byte) error, recv <-chan []byte, role Role, static *noise.DHKey, prologue []byte) (*Session, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   CipherSuite(),
		Pattern:       noise.HandshakeXX,
		Initiator:     bool(role),
		Prologue:      prologue,
		StaticKeypair: *static,
	})
	if err != nil {
		return nil, fmt.Errorf("protocol: new handshake state: %w", err)
	}

	recvMsg := func() ([]byte, error) {
		select {
		case m := <-recv:
			return m, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	sendMsg := func(out []byte) error {
		if err := send(out); err != nil {
			return fmt.Errorf("protocol: handshake send: %w", err)
		}
		return nil
	}

	if role == RoleInitiator {
		msg1, _, _, err := hs.WriteMessage(nil, nil) // -> e
		if err != nil {
			return nil, fmt.Errorf("protocol: hs msg1: %w", err)
		}
		if err := sendMsg(msg1); err != nil {
			return nil, err
		}
		msg2, err := recvMsg() // <- e, dhee, s, dhse
		if err != nil {
			return nil, err
		}
		if _, _, _, err := hs.ReadMessage(nil, msg2); err != nil {
			return nil, fmt.Errorf("protocol: hs msg2: %w", err)
		}
		msg3, csI0, csI1, err := hs.WriteMessage(nil, nil) // -> s, dhse
		if err != nil {
			return nil, fmt.Errorf("protocol: hs msg3: %w", err)
		}
		if err := sendMsg(msg3); err != nil {
			return nil, err
		}
		if csI0 == nil || csI1 == nil {
			return nil, errors.New("protocol: handshake did not yield cipher states")
		}
		return &Session{SendCS: csI0, RecvCS: csI1}, nil
	}

	msg1, err := recvMsg() // -> e
	if err != nil {
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, fmt.Errorf("protocol: hs msg1: %w", err)
	}
	msg2, _, _, err := hs.WriteMessage(nil, nil) // <- e, dhee, s, dhse
	if err != nil {
		return nil, fmt.Errorf("protocol: hs msg2: %w", err)
	}
	if err := sendMsg(msg2); err != nil {
		return nil, err
	}
	msg3, err := recvMsg() // -> s, dhse
	if err != nil {
		return nil, err
	}
	_, csR0, csR1, err := hs.ReadMessage(nil, msg3)
	if err != nil {
		return nil, fmt.Errorf("protocol: hs msg3: %w", err)
	}
	if csR0 == nil || csR1 == nil {
		return nil, errors.New("protocol: handshake did not yield cipher states")
	}
	return &Session{SendCS: csR1, RecvCS: csR0}, nil
}

// RandomToken returns n cryptographically random bytes; used for tunnel
// access tokens and TURN credentials.
func RandomToken(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}
