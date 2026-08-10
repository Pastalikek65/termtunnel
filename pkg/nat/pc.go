// Package nat assembles ICE server configuration for the WebRTC peer
// connection: public STUN by default, plus the relay's built-in TURN
// as fallback when direct P2P is impossible.
package nat

import (
	"github.com/pion/webrtc/v4"
	"github.com/termtunnel/termtunnel/pkg/protocol"
)

// DefaultSTUN returns public STUN servers used when no relay configuration
// is available yet (zero-config fallback for direct connectivity).
func DefaultSTUN() []string {
	return []string{
		"stun:stun.l.google.com:19302",
		"stun:stun1.l.google.com:19302",
	}
}

// ICEServers builds the ICE server list from the relay-announced config.
// stuns may be empty; turn may be nil. Defaults are appended when nothing
// is configured.
func ICEServers(stuns []string, turn *protocol.TURNConfig) []webrtc.ICEServer {
	if len(stuns) == 0 {
		stuns = DefaultSTUN()
	}
	out := make([]webrtc.ICEServer, 0, len(stuns)+1)
	for _, u := range stuns {
		out = append(out, webrtc.ICEServer{URLs: []string{u}})
	}
	if turn != nil {
		out = append(out, webrtc.ICEServer{
			URLs:       []string{turn.URL},
			Username:   turn.User,
			Credential: turn.Pass,
		})
	}
	return out
}
