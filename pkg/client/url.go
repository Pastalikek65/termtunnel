package client

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Tunnel URLs look like http(s)://<relayHost>/t/<id>#<token>, where the relay
// host is the public endpoint the relay serves and the fragment is the raw
// access token in hex form. The signaling WebSocket lives at /ws on the same
// host.

// RelayWSURL normalizes a relay base URL to its WebSocket signaling endpoint:
// http -> ws, https -> wss, and "/ws" is appended when the path is empty.
func RelayWSURL(base string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", fmt.Errorf("client: parse relay URL %q: %w", base, err)
	}
	switch u.Scheme {
	case "ws", "wss":
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	default:
		return "", fmt.Errorf("client: unsupported relay URL scheme %q in %q", u.Scheme, base)
	}
	if u.Host == "" {
		return "", fmt.Errorf("client: relay URL %q has no host", base)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/ws"
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// ParseTunnelURL parses a shareable tunnel URL of the form
// http(s)://<relayHost>/t/<id>#<tokenHex> into the relay's WebSocket
// signaling URL, the tunnel id, and the raw token bytes.
func ParseTunnelURL(raw string) (relayWS string, id string, token []byte, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", nil, fmt.Errorf("client: parse tunnel URL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", nil, fmt.Errorf("client: tunnel URL %q must use http or https", raw)
	}
	if u.Host == "" {
		return "", "", nil, fmt.Errorf("client: tunnel URL %q has no host", raw)
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 2 || parts[0] != "t" || parts[1] == "" {
		return "", "", nil, fmt.Errorf("client: tunnel URL %q path must be /t/<id>", raw)
	}
	if u.Fragment == "" {
		return "", "", nil, fmt.Errorf("client: tunnel URL %q has no token fragment", raw)
	}
	token, err = hex.DecodeString(u.Fragment)
	if err != nil {
		return "", "", nil, fmt.Errorf("client: tunnel URL %q token is not hex: %v", raw, err)
	}
	if len(token) == 0 {
		return "", "", nil, errors.New("client: tunnel URL token is empty")
	}
	relayWS, err = RelayWSURL(u.Scheme + "://" + u.Host)
	if err != nil {
		return "", "", nil, err
	}
	return relayWS, parts[1], token, nil
}

// TunnelURL builds the shareable tunnel URL from the relay's WebSocket
// signaling URL, the tunnel id, and the hex token text: ws -> http, wss ->
// https, path /t/<id>, token as fragment.
func TunnelURL(relayWS, id, tokenText string) (string, error) {
	u, err := url.Parse(relayWS)
	if err != nil {
		return "", fmt.Errorf("client: parse relay URL %q: %w", relayWS, err)
	}
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	default:
		return "", fmt.Errorf("client: not a websocket relay URL: %q", relayWS)
	}
	if u.Host == "" {
		return "", errors.New("client: relay URL has no host")
	}
	u.Path = "/t/" + id
	u.RawQuery = ""
	u.Fragment = tokenText
	return u.String(), nil
}

// tokenHashHex derives the relay-visible token hash from the tunnel token's
// hex text form: hex(sha256(token bytes)). Tokens are generated as raw random
// bytes and canonically exchanged as hex text, so both peers decode the text
// before hashing.
func tokenHashHex(text string) string {
	raw := []byte(text)
	if b, err := hex.DecodeString(text); err == nil && len(b) > 0 {
		raw = b
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// tokenTextFromConfig normalizes a configured Host token to its canonical
// hex text form: raw bytes are hex-encoded; hex text is passed through
// verbatim. This keeps the token appearing in a tunnel URL identical to the
// configured value.
func tokenTextFromConfig(token []byte) string {
	s := string(token)
	if b, err := hex.DecodeString(s); err == nil && len(b) > 0 {
		return s // already hex text
	}
	return hex.EncodeToString(token)
}

// tokenBytes decodes canonical hex token text back to raw bytes.
func tokenBytes(text string) []byte {
	b, err := hex.DecodeString(text)
	if err != nil {
		return []byte(text)
	}
	return b
}
