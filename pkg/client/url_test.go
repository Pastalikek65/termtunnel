package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestParseTunnelURL(t *testing.T) {
	const raw = "https://relay.example.com:8443/t/a1b2c3d4#00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	relayWS, id, token, err := ParseTunnelURL(raw)
	if err != nil {
		t.Fatalf("ParseTunnelURL: %v", err)
	}
	if relayWS != "wss://relay.example.com:8443/ws" {
		t.Errorf("relayWS = %q, want wss://relay.example.com:8443/ws", relayWS)
	}
	if id != "a1b2c3d4" {
		t.Errorf("id = %q, want a1b2c3d4", id)
	}
	want, _ := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if !bytes.Equal(token, want) {
		t.Errorf("token = %x, want %x", token, want)
	}
}

func TestParseTunnelURLHTTP(t *testing.T) {
	relayWS, id, token, err := ParseTunnelURL("http://relay.example.com/t/deadbeef#00ff")
	if err != nil {
		t.Fatalf("ParseTunnelURL: %v", err)
	}
	if relayWS != "ws://relay.example.com/ws" {
		t.Errorf("relayWS = %q, want ws://relay.example.com/ws", relayWS)
	}
	if id != "deadbeef" {
		t.Errorf("id = %q, want deadbeef", id)
	}
	if hex.EncodeToString(token) != "00ff" {
		t.Errorf("token = %x, want 00ff", token)
	}
}

func TestParseTunnelURLErrors(t *testing.T) {
	cases := []struct {
		name string
		url  string
	}{
		{"empty", ""},
		{"bad scheme", "ftp://relay.example.com/t/abcd#00ff"},
		{"no host", "http:///t/abcd#00ff"},
		{"wrong path", "http://relay.example.com/other/abcd#00ff"},
		{"too short path", "http://relay.example.com/t#00ff"},
		{"no token", "http://relay.example.com/t/abcd"},
		{"non-hex token", "http://relay.example.com/t/abcd#xyz"},
		{"empty token", "http://relay.example.com/t/abcd#"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := ParseTunnelURL(tc.url); err == nil {
				t.Errorf("ParseTunnelURL(%q): want error, got nil", tc.url)
			}
		})
	}
}

func TestRelayWSURL(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"ws://relay.example.com", "ws://relay.example.com/ws"},
		{"http://relay.example.com", "ws://relay.example.com/ws"},
		{"https://relay.example.com:8443", "wss://relay.example.com:8443/ws"},
		{"wss://relay.example.com", "wss://relay.example.com/ws"},
		{"ws://relay.example.com/", "ws://relay.example.com/ws"},
		{"ws://relay.example.com/ws", "ws://relay.example.com/ws"}, // kept verbatim
		{"ws://relay.example.com/signaling", "ws://relay.example.com/signaling"},
	}
	for _, tc := range cases {
		got, err := RelayWSURL(tc.in)
		if err != nil {
			t.Errorf("RelayWSURL(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("RelayWSURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := RelayWSURL("gopher://relay.example.com"); err == nil {
		t.Error("RelayWSURL(gopher://...): want error, got nil")
	}
	if _, err := RelayWSURL("http://"); err == nil {
		t.Error("RelayWSURL(http://): want error, got nil")
	}
}

func TestTunnelURLCycle(t *testing.T) {
	// TunnelURL must be the inverse of ParseTunnelURL for the canonical
	// relay URLs (path arrives as /ws).
	in := "https://relay.example.com/t/deadbeef#00ff"
	relayWS, id, token, err := ParseTunnelURL(in)
	if err != nil {
		t.Fatalf("ParseTunnelURL: %v", err)
	}
	out, err := TunnelURL(relayWS, id, hex.EncodeToString(token))
	if err != nil {
		t.Fatalf("TunnelURL: %v", err)
	}
	if out != in {
		t.Errorf("round trip = %q, want %q", out, in)
	}
	if !strings.HasPrefix(out, "https://relay.example.com/t/") {
		t.Errorf("unexpected tunnel URL: %q", out)
	}
}

func TestTokenHashHex(t *testing.T) {
	// The hash sent to the relay must be hex(sha256(token bytes)).
	tokenText := "00112233445566778899aabbccddeeff"
	raw, _ := hex.DecodeString(tokenText)
	sum := sha256.Sum256(raw)
	want := hex.EncodeToString(sum[:])
	if got := tokenHashHex(tokenText); got != want {
		t.Errorf("tokenHashHex(%q) = %q, want %q", tokenText, got, want)
	}
}
