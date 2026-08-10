package relay

import (
	"encoding/hex"
	"fmt"
	"log"
	"net"

	"github.com/pion/turn/v4"
	"github.com/termtunnel/termtunnel/pkg/protocol"
)

// turnServer is a running pion TURN allocation with its ephemeral
// credentials. TURN acts as the last-resort packet relay when P2P
// fails; signaling never depends on it.
type turnServer struct {
	addr   string // bound UDP address (host:port)
	user   string
	pass   string
	server *turn.Server
}

// startTURN binds the TURN UDP listener on addr and starts the pion
// TURN server with fresh random credentials. addr may be ":0".
func startTURN(addr, publicIP string) (*turnServer, error) {
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}

	userBytes, err := protocol.RandomToken(12)
	if err != nil {
		udp.Close()
		return nil, fmt.Errorf("creds: %w", err)
	}
	passBytes, err := protocol.RandomToken(24)
	if err != nil {
		udp.Close()
		return nil, fmt.Errorf("creds: %w", err)
	}
	user := hex.EncodeToString(userBytes)
	pass := hex.EncodeToString(passBytes)

	srv, err := turn.NewServer(turn.ServerConfig{
		Realm: "termtunnel",
		AuthHandler: func(username, realm string, srcAddr net.Addr) ([]byte, bool) {
			if username == user {
				return turn.GenerateAuthKey(username, realm, pass), true
			}
			return nil, false
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: udp,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP(publicIP),
				Address:      "0.0.0.0",
			},
		}},
	})
	if err != nil {
		udp.Close()
		return nil, fmt.Errorf("start: %w", err)
	}

	return &turnServer{
		addr:   udp.LocalAddr().String(),
		user:   user,
		pass:   pass,
		server: srv,
	}, nil
}

// Close shuts the TURN server down.
func (t *turnServer) Close() error {
	if t == nil || t.server == nil {
		return nil
	}
	return t.server.Close()
}

// DetectPublicIP finds the host's externally reachable IP by dialing a
// public UDP endpoint, falling back to 127.0.0.1 when no route exists.
// The result is used for TURN relay allocations and the STUN/TURN URLs.
func DetectPublicIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		log.Printf("relay: public IP detection failed (%v); using 127.0.0.1", err)
		return "127.0.0.1"
	}
	defer conn.Close()
	if ip, ok := conn.LocalAddr().(*net.UDPAddr); ok && ip.IP != nil {
		return ip.IP.String()
	}
	return "127.0.0.1"
}
