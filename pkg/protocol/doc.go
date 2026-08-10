// Package protocol defines the TermTunnel wire protocol: the signaling
// messages exchanged during connection setup plus the Noise-based
// end-to-end encryption layer carried inside the data channel. The
// relay transports signaling only and never possesses session keys.
package protocol
