// Package relay implements the TermTunnel relay server: it brokers
// signaling between client and guest peers and, when P2P fails, acts
// as a last-resort TURN-style packet relay. All tunnel payloads are
// end-to-end encrypted, so the relay never sees plaintext.
package relay
