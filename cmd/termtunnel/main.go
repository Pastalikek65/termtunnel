// Command termtunnel is the TermTunnel client: exposing a local service to
// the internet (serve) or connecting to a shared tunnel (connect).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/termtunnel/termtunnel/pkg/client"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "--version" || args[0] == "-v") {
		fmt.Printf("termtunnel %s\n", version)
		return
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, rest := args[0], args[1:]
		switch cmd {
		case "serve":
			runServe(rest)
			return
		case "connect":
			runConnect(rest)
			return
		case "help":
			usage()
			return
		}
		fmt.Fprintf(os.Stderr, "termtunnel: unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	usage()
	os.Exit(2)
}

func usage() {
	fmt.Fprint(os.Stderr, `termtunnel - expose a local service through a P2P tunnel

Usage:
  termtunnel serve [flags]          expose a local service
  termtunnel connect <url> [flags]  connect to a shared tunnel
  termtunnel --version              print version

Commands:
  serve    Registers a tunnel with the relay and prints the shareable URL.
  connect  Opens a tunnel URL and listens locally, forwarding connections.

Run 'termtunnel <command> -h' for command flags.
`)
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// signalCtx returns a context cancelled on SIGINT/SIGTERM.
func signalCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ch
		cancel()
	}()
	return ctx
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	local := fs.String("local", "127.0.0.1:8080", "TCP address of the local service to expose")
	relay := fs.String("relay", "wss://relay.termtunnel.dev", "relay signaling URL (ws:// or wss://)")
	var stuns multiFlag
	fs.Var(&stuns, "stun", "STUN server URL to use (repeatable)")
	fs.Parse(args)

	host := &client.Host{Config: client.HostConfig{
		RelayURL:  *relay,
		LocalAddr: *local,
		Stun:      stuns,
	}}

	fmt.Fprintf(os.Stderr, "termtunnel: registering tunnel for %s ...\n", *local)
	err := host.Run(signalCtx(), func(u string) {
		fmt.Printf("\n  Tunnel ready: %s\n\n", u)
		fmt.Fprintf(os.Stderr, "  Share this URL; guests connect with:\n")
		fmt.Fprintf(os.Stderr, "    termtunnel connect '%s'\n\n", u)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "termtunnel: %v\n", err)
		os.Exit(1)
	}
}

func runConnect(args []string) {
	// Go's flag parser stops at the first positional argument, so
	// `connect <url> --local :0` would strand the flags. Hoist any leading
	// positionals to the end: both `connect <url> [flags]` and
	// `connect [flags] <url>` then parse correctly.
	var pos []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos = append(pos, args[0])
		args = args[1:]
	}

	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	local := fs.String("local", "127.0.0.1:8080", "local TCP listener address (use :0 for a free port)")
	fs.Parse(append(args, pos...))
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "termtunnel: connect requires a tunnel URL")
		fs.Usage()
		os.Exit(2)
	}

	guest := &client.Guest{Config: client.GuestConfig{
		URL:       fs.Arg(0),
		LocalAddr: *local,
	}}
	ctx := signalCtx()

	// With a dynamic port, announce the bound address as soon as the
	// listener exists.
	if strings.HasSuffix(*local, ":0") {
		go func() {
			ticker := time.NewTicker(50 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				if addr := guest.Addr(); addr != nil {
					fmt.Printf("  Listening on http://%s\n", addr)
					return
				}
			}
		}()
	}

	fmt.Fprintf(os.Stderr, "termtunnel: connecting to tunnel ...\n")
	if err := guest.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "termtunnel: %v\n", err)
		os.Exit(1)
	}
}
