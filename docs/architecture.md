# TermTunnel architecture

TermTunnel exposes a local TCP/HTTP service to the internet over a peer-to-peer WebRTC DataChannel. A relay server brokers WebSocket signaling and provides a built-in TURN fallback; once the data path is established, all traffic is end-to-end encrypted with Noise and the relay is out of the packet path except in TURN fallback mode.

Two roles:

- **Host** — the device running the local service (e.g. Termux). Registers a tunnel with the relay, answers SDP/ICE signaling, and dials the local service for every inbound stream.
- **Guest** — the party connecting to the tunnel (a browser or another TermTunnel client). Joins a registered tunnel, signals, and forwards local TCP connections into the tunnel. The guest allocates stream IDs.

## Protocol overview

```
┌─────────────┐  ws(s)://  ┌─────────────┐  ws(s)://  ┌─────────────┐
│    Host     │◄──────────►│    Relay    │◄──────────►│    Guest     │
│ (Termux)    │  signaling │   signaling │  signaling │ (browser/CLI)│
└──────┬──────┘            └──────┬──────┘            └──────┬──────┘
       │                          │  TURN (fallback)          │
       └──────────────┬───────────┘        │                  │
                      │        WebRTC DataChannel (ICE)        │
                      └───────────────────┬───────────────────┘
                                          │
                                     local service
```

## Wire format

### Multiplexed frames

Every payload inside the DataChannel is a frame:

```
[type:1][stream:4][payload...]
```

All integers are big-endian. The 5-byte header is followed by `len(payload)` bytes.

| Name  | Type  | Stream | Payload | Direction     | Meaning |
|-------|-------|--------|---------|---------------|---------|
| hello | 0x01  | 0      | `"tt/1"` | both          | Protocol version; sent once per side after the Noise handshake to confirm the session is live |
| open  | 0x02  | id     | none    | guest → host  | Dial the local service and start pumping a new stream |
| data  | 0x03  | id     | bytes   | both          | Stream payload |
| close | 0x04  | id     | none    | both          | Terminate the stream; receiver closes its TCP side |

`FrameData` payloads are capped at 16 KiB (`MaxPayload`) so a frame stays well under the DataChannel/DTLS message ceiling. Stream identifiers are allocated monotonically by the guest.

### Noise envelope

Frames never travel in plaintext. The transport wraps each marshaled frame with the Noise session cipher state:

```
DataChannel message = ChaCha20-Poly1305(fresh_nonce, frame)
```

Connection setup uses the **Noise XX** handshake pattern over the DataChannel, with the tunnel token as the handshake **prologue**:

- Cipher suite: `X25519` + `ChaCha20-Poly1305` + `SHA-256` (fast on ARM64, no AES-NI dependency).
- The guest is the initiator, the host is the responder.
- The prologue binds the handshake transcript to the token, so a peer that does not know the token cannot complete the handshake.
- The completed handshake yields two independent `CipherState`s (one per direction), each encrypting with fresh per-message nonces. XX ephemerals give perfect forward secrecy.

Each side only ever sees ciphertext; the relay never possesses session keys. Encrypted DataChannel messages arrive whole and in order, which is what the framing layer relies on. A failed decrypt or an unknown frame type is a protocol error and terminates the session.

## Signaling

The relay is a WebSocket JSON broker. Every envelope has a `t` type field; peers exchange SDP offers/answers and trickled ICE candidates through it.

| Message   | Sender      | Payload fields   | Meaning |
|-----------|-------------|------------------|---------|
| `register`  | host → relay   | `id`, `token_hash` | Create a tunnel |
| `registered`| relay → host  | `id`, `stun`, `turn` | Tunnel created; ICE server config |
| `join`      | guest → relay | `id`, `token_hash` | Open an existing tunnel |
| `welcome`   | relay → guest | `stun`, `turn` | ICE server config |
| `ready`     | relay → host  | `online` | Guest present, start signaling |
| `idle`      | relay → host  | — | Guest left |
| `offline`   | relay → guest | — | Host gone |
| `error`     | relay → peer  | `msg` | Relay-reported failure |
| `signal`    | peer → relay → peer | `data` (SDP offer/answer or ICE candidate) | Relayed verbatim |

`token_hash` is the SHA-256 digest of the tunnel token; **the raw token never transits the relay**. The relay announced `stun` list and `turn` credentials (URL, username, password) build the ICE server configuration; public Google STUN servers (`stun:stun.l.google.com:19302`, `stun:stun1.l.google.com:19302`) are the default when the relay configures none.

## Connection lifecycle

```
Host (Termux)                  Relay                    Guest
     │ register(id, h(token))   │                         │
     │─────────────────────────►│                         │
     │  registered(id, ICE cfg) │                         │
     │◄─────────────────────────│                         │
     │                          │   join(id, h(token))   │
     │                          │◄────────────────────────│
     │                          │  welcome(ICE cfg)       │
     │                          │ ───────────────────────►│
     │         ready(online)    │                         │
     │◄─────────────────────────│                         │
     │  signal(offer)           │                         │
     │──────────────────────────┼────────────────────────►│
     │                          │   signal(answer)        │
     │◄─────────────────────────┼─────────────────────────│
     │  signal(candidate)       │                         │
     │──────────┬───────────────┼────────────────────────►│
     │          │    signal(candidate)                    │
     │◄─────────┼───────────────┼─────────────────────────│
     │          │               │                         │
     │◄═════════╪═══ ICE: direct P2P path ═══════════════►│
     │          │    or TURN-relayed path                 │
     │          │               │                         │
     │◄═════════╪═══ DataChannel opens ══════════════════►│
     │          │               │                         │
     │◄═════════╪═══ Noise XX handshake (token prologue)═►│
     │          │               │                         │
     │◄═════════╪═══ hello "tt/1" ═══════════════════════►│
     │          │               │                         │
     │          │               │   open(stream 1)        │
     │◄─────────┼───────────────┼─────────────────────────│
     │ dial local service       │                         │
     │◄═════════╪═══ data(stream 1) ═════════════════════►│
     │◄═════════╪═══ data(stream 1) ═════════════════════►│
     │          │               │   close(stream 1)       │
     │◄─────────┼───────────────┼─────────────────────────│
     │          │               │                         │
```

```mermaid
sequenceDiagram
    participant H as Host (Termux)
    participant R as Relay (signaling + TURN)
    participant G as Guest (browser/CLI)
    participant S as Local service
    H->>R: register(id, SHA-256(token))
    R-->>H: registered(id, stun, turn)
    G->>R: join(id, SHA-256(token))
    R-->>G: welcome(stun, turn)
    R-->>H: ready(online)
    H->>R: signal: SDP offer
    R->>G: signal: SDP offer
    G->>R: signal: SDP answer
    R->>H: signal: SDP answer
    loop ICE
        H->>R: signal: candidate
        R->>G: signal: candidate
        G->>R: signal: candidate
        R->>H: signal: candidate
    end
    Note over H,G: ICE selects direct P2P or TURN relay
    H->>G: DataChannel opens
    H->>G: Noise XX handshake (token prologue)
    G->>H: hello "tt/1"
    H->>G: hello "tt/1"
    G->>H: open(stream 1)
    H->>S: dial local service
    S-->>H: connection
    H->>G: data(stream 1) (encrypted)
    G->>H: data(stream 1) (encrypted)
    G->>H: close(stream 1)
    H-->>S: close
```

## NAT traversal strategy

ICE runs inside a standard WebRTC peer connection (pion/webrtc v4):

1. **STUN only** — by default each peer uses public STUN servers to discover its server-reflexive address; most NATs are traversed directly with a UDP hole-punch between the peers.
2. **STUN + TURN** — the relay announces its TURN credentials during signaling; when direct paths fail, the peers allocate a TURN relay and the encrypted DataChannel travels through it. TURN is a last resort, not the default.

The relay is a standard SIP-style signaling broker; it cannot observe or modify SDP/ICE beyond relaying it.

## Flow control

Each direction of the DataChannel feeds the multiplexer through a `Transport` that:

- Encrypts each marshaled frame with the send `CipherState`, then writes the ciphertext to the DataChannel.
- Polls the DataChannel `BufferedAmount` (registered via `SetBuffered`) and **pauses sending while buffered bytes exceed the high-water mark**; a slow peer cannot cause unbounded memory growth.
- Decrypts inbound messages (serially — ordering is guaranteed by the DataChannel), validates the frame header, and dispatches to the stream handler.

Frame-level flow control is complemented by per-stream EOF semantics: when one side's TCP connection reaches EOF, the pump sends a `close` frame and the peer closes its TCP side, propagating half-close and teardown without per-connection user-space buffering.

## Threat model

**Assumptions**

- The relay is **honest-but-curious**: during setup it follows the signaling protocol, but it may record every message it sees and may attempt to inject its own.
- The tunnel token is a high-entropy secret (cryptographically random) shared out of band between host and guest.

**What the relay can do**

- Observe signaling: tunnel IDs, IP addresses, timing.
- Attempt to join a tunnel it knows the ID of — without the raw token it cannot complete the Noise handshake (prologue binding), so it cannot decrypt or inject into the session.
- Attempt to MITM a session — requires capturing the raw token at join time (a deliberately malicious relay that reads the guest's out-of-band channel); this is out of the honest-but-curious model and addressed by future static-key pinning.

**What the relay cannot do**

- See plaintext: payloads are ChaCha20-Poly1305 encrypted with per-message nonces.
- Forge a session: the token prologue binds the handshake transcript.
- Replay a token digest: `token_hash` is only useful for joining; it is useless for decryption.

**Future hardening**

- Static-key pinning: hosts pin a long-term public key and guests prove possession of it during the handshake, removing reliance on token secrecy against a fully malicious relay.