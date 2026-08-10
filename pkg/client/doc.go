// Package client implements the TermTunnel client: it exposes a local
// TCP/HTTP listener to the public internet through a P2P WebRTC/QUIC
// tunnel, falling back to the relay server when direct NAT traversal
// is impossible.
package client
