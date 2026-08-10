// Command termtunnel-relay runs a TermTunnel signaling relay with a
// built-in TURN fallback: it brokers WebRTC offers/answers between host
// and guest and relays packets when direct P2P is impossible.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/termtunnel/termtunnel/pkg/relay"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	addr := flag.String("addr", ":8080", "HTTP/WebSocket listen address")
	turnAddr := flag.String("turn-addr", ":3478", "TURN UDP listen address")
	host := flag.String("host", "", "public host/IP for tunnel, STUN and TURN URLs (default: detected public IP)")
	publicIP := flag.String("public-ip", "", "public IP for TURN relay allocations (default: same as --host)")
	cert := flag.String("cert", "", "TLS certificate file (with --key, serves wss://)")
	key := flag.String("key", "", "TLS private key file")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	h := *host
	if h == "" {
		h = relay.DetectPublicIP()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := relay.Serve(ctx, relay.Config{
		Addr:       *addr,
		TurnAddr:   *turnAddr,
		PublicHost: h,
		PublicIP:   *publicIP,
		CertFile:   *cert,
		KeyFile:    *key,
	})
	if err != nil {
		log.Fatalf("relay: %v", err)
	}

	wsURL := srv.WSURL()
	turnURL := srv.TurnAddr()
	log.Printf("termtunnel-relay %s", version)
	log.Printf("HTTP/WS listening on %s (%s)", srv.Addr(), wsURL)
	if turnURL != "" {
		_, port, _ := net.SplitHostPort(turnURL)
		log.Printf("TURN listening on %s (relay at turn:%s:%s)", turnURL, h, port)
		log.Printf("TURN credentials: user=%s pass=%s", srv.TURNUser(), srv.TURNPass())
	} else {
		log.Printf("TURN disabled")
	}
	log.Printf("tunnel page: %s", srv.TunnelURL("<id>"))

	<-ctx.Done()
	log.Printf("shutting down")
	done := make(chan struct{})
	go func() { srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Printf("forced shutdown")
	}
}
