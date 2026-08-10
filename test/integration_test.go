//go:build integration

// Package integration runs the full TermTunnel stack in one process:
// a real relay server, real WebRTC DataChannel, real Noise handshake, and
// real HTTP/TCP round trips through the tunnel.
//
// Run with: go test -tags=integration ./test/...
package integration

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/termtunnel/termtunnel/pkg/client"
	"github.com/termtunnel/termtunnel/pkg/relay"
)

const testToken = "0123456789abcdef0123456789abcdef" // 32 bytes, hex

// relaySrv is shared by every test in this package. It runs without TURN:
// loopback ICE never needs it, and TURN boot (interface enumeration via
// netlink) is flaky in sandboxed kernels.
var relaySrv *relay.Server

func TestMain(m *testing.M) {
	srv, err := relay.Serve(context.Background(), relay.Config{
		Addr:       "127.0.0.1:0",
		TurnAddr:   "",
		PublicHost: "127.0.0.1",
		PublicIP:   "127.0.0.1",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "relay: %v\n", err)
		os.Exit(1)
	}
	relaySrv = srv
	code := m.Run()
	srv.Close()
	os.Exit(code)
}

// startStack brings up a host + guest pair against the shared relay and
// returns the tunnel URL plus the guest's bound address. Bring-up is
// retried: pion occasionally fails netlink interface/route discovery in
// sandboxed kernels ("route ip+net: netlinkrib: invalid argument"), which
// kills the ICE agent before any TermTunnel logic runs.
func startStack(t *testing.T, token, serviceAddr string) (tunnelURL, guestAddr string) {
	t.Helper()

	const attempts = 3
	var lastErr error
	for i := 0; i < attempts; i++ {
		tunnelURL, guestAddr, lastErr = tryStack(t, token, serviceAddr)
		if lastErr == nil {
			return tunnelURL, guestAddr
		}
		t.Logf("stack bring-up attempt %d/%d failed: %v", i+1, attempts, lastErr)
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("stack bring-up failed after %d attempts: %v", attempts, lastErr)
	return "", ""
}

// tryStack runs one bring-up attempt. A failed attempt's context is
// cancelled on return so its host/guest are torn down before the next
// attempt; the successful attempt's context is registered with t.Cleanup
// and stays alive for the rest of the test (the tunnel must outlive
// startStack).
func tryStack(t *testing.T, token, serviceAddr string) (tunnelURL, guestAddr string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	keep := false
	defer func() {
		if !keep {
			cancel()
		}
	}()

	urlCh := make(chan string, 1)
	hostErr := make(chan error, 1)
	go func() {
		hostErr <- (&client.Host{Config: client.HostConfig{
			RelayURL:  relaySrv.WSURL(),
			LocalAddr: serviceAddr,
			Token:     []byte(token),
		}}).Run(ctx, func(u string) { urlCh <- u })
	}()

	select {
	case tunnelURL = <-urlCh:
	case err := <-hostErr:
		return "", "", fmt.Errorf("host exited early: %w", err)
	case <-ctx.Done():
		return "", "", fmt.Errorf("timed out waiting for tunnel URL: %w", ctx.Err())
	}

	guest := &client.Guest{Config: client.GuestConfig{
		URL:       tunnelURL,
		LocalAddr: "127.0.0.1:0",
	}}
	guestErr := make(chan error, 1)
	go func() { guestErr <- guest.Run(ctx) }()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if a := guest.Addr(); a != nil {
			keep = true
			t.Cleanup(cancel)
			return tunnelURL, a.String(), nil
		}
		select {
		case err := <-guestErr:
			return "", "", fmt.Errorf("guest exited early: %w", err)
		case <-ctx.Done():
			return "", "", fmt.Errorf("guest setup: %w", ctx.Err())
		default:
			time.Sleep(50 * time.Millisecond)
		}
	}
	return "", "", fmt.Errorf("guest listener never bound")
}

func TestTunnelHTTP(t *testing.T) {
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "termtunnel-ok")
	}))
	t.Cleanup(svc.Close)

	_, guestAddr := startStack(t, testToken, strings.TrimPrefix(svc.URL, "http://"))

	deadline := time.Now().Add(30 * time.Second)
	var resp *http.Response
	var err error
	for time.Now().Before(deadline) {
		resp, err = http.Get("http://" + guestAddr + "/")
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("tunneled http request failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "termtunnel-ok") {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, body)
	}
}

func TestTunnelTCPEcho(t *testing.T) {
	// Real TCP echo service (not HTTP): the tunnel must carry arbitrary
	// byte streams over the multiplexer.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c) // echo
			}()
		}
	}()

	_, guestAddr := startStack(t, testToken, echo.Addr().String())

	conn, err := net.DialTimeout("tcp", guestAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial guest: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("echo-me")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "echo-me" {
		t.Fatalf("echo mismatch: %q", buf)
	}
}

func TestTunnelWrongTokenRejected(t *testing.T) {
	// A guest presenting a bad token hash must be rejected by the relay.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	urlCh := make(chan string, 1)
	go func() {
		(&client.Host{Config: client.HostConfig{
			RelayURL:  relaySrv.WSURL(),
			LocalAddr: "127.0.0.1:1", // never dialed: no guest ever joins
			Token:     []byte(testToken),
		}}).Run(ctx, func(u string) { urlCh <- u })
	}()
	var url string
	select {
	case url = <-urlCh:
	case <-ctx.Done():
		t.Fatal("host did not register")
	}

	// Same id, wrong token.
	bad := strings.Replace(url, testToken, "deadbeef", 1)
	guest := &client.Guest{Config: client.GuestConfig{
		URL:       bad,
		LocalAddr: "127.0.0.1:0",
	}}
	if err := guest.Run(ctx); err == nil {
		t.Fatal("guest with wrong token must fail")
	}
}
