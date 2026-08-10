// Package tunnel forwards local TCP connections through the P2P data
// channel: accept, wrap, pump bytes in both directions, and propagate
// close semantics without per-connection user-space buffering.
package tunnel
