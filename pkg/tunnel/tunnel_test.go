package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/termtunnel/termtunnel/pkg/protocol"
)

// fakeChannel wires two multiplexers together over in-memory channels
// (no Noise — the transport layer is covered by protocol tests).
func pairMuxes(t testing.TB) (*Multiplexer, *Multiplexer) {
	t.Helper()
	qA := make(chan protocol.Frame, 256)
	qB := make(chan protocol.Frame, 256)

	mA := New(func(f protocol.Frame) error { return enqueue(qB, f) })
	mB := New(func(f protocol.Frame) error { return enqueue(qA, f) })

	// Cross-wire: A's frames arrive at B and vice versa.
	go drain(t, qA, mA)
	go drain(t, qB, mB)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	// Start must run on both sides concurrently: each Start sends its own
	// hello and then waits for the peer's, so a sequential pair deadlocks.
	startErr := make(chan error, 2)
	go func() { startErr <- mA.Start(ctx) }()
	go func() { startErr <- mB.Start(ctx) }()
	for i := 0; i < 2; i++ {
		if err := <-startErr; err != nil {
			t.Fatal(err)
		}
	}
	return mA, mB
}

func enqueue(q chan<- protocol.Frame, f protocol.Frame) error {
	select {
	case q <- f:
		return nil
	case <-time.After(5 * time.Second):
		return context.DeadlineExceeded
	}
}

func drain(t testing.TB, q <-chan protocol.Frame, m *Multiplexer) {
	t.Helper()
	for f := range q {
		m.HandleFrame(f)
	}
}

// echoServer accepts one connection and echoes everything back.
func echoServer(t testing.TB) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	t.Cleanup(func() { l.Close() })
	return l
}

func TestMultiplexerEcho(t *testing.T) {
	guestMux, hostMux := pairMuxes(t)
	echo := echoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Host side: dial the echo server for every open frame.
	hostMux.SetDialer(func() (net.Conn, error) {
		return net.Dial("tcp", echo.Addr().String())
	})
	go hostMux.Serve(ctx)

	// Guest side: push a fake local client conn through the tunnel.
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- guestMux.Push(ctx, server)
	}()

	// Write "ping", read "ping" back through the multiplexed stream.
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read from tunnel: %v", err)
	}
	if !bytes.Equal(buf, []byte("ping")) {
		t.Fatalf("echo mismatch: %q", buf)
	}
	client.Close()
	<-done
}

func TestMultiplexerLargeTransfer(t *testing.T) {
	guestMux, hostMux := pairMuxes(t)
	echo := echoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hostMux.SetDialer(func() (net.Conn, error) {
		return net.Dial("tcp", echo.Addr().String())
	})
	go hostMux.Serve(ctx)

	// One stream: client writes the payload; the tunneled echo returns it
	// to the same client.
	client, server := net.Pipe()
	go guestMux.Push(ctx, server)

	payload := make([]byte, 256<<10) // 256 KiB, spans many data frames
	for i := range payload {
		payload[i] = byte(i)
	}
	go func() {
		client.Write(payload)
		// Do not close: the echo must flow back through the same pipe.
	}()

	out := make([]byte, 0, len(payload))
	buf := make([]byte, 32<<10)
	for len(out) < len(payload) {
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := client.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			t.Fatalf("read: %v (got %d bytes)", err, len(out))
		}
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("large transfer mismatch: got %d want %d", len(out), len(payload))
	}
	client.Close()
	server.Close()
}

func TestMultiplexerClosePropagation(t *testing.T) {
	guestMux, hostMux := pairMuxes(t)
	echo := echoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hostMux.SetDialer(func() (net.Conn, error) {
		return net.Dial("tcp", echo.Addr().String())
	})
	go hostMux.Serve(ctx)

	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- guestMux.Push(ctx, server) }()

	client.Write([]byte("x"))
	time.Sleep(50 * time.Millisecond)
	// Closing the multiplexer must release the pushed connection and stop
	// the pump.
	guestMux.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Push did not return after multiplexer close")
	}
}

func BenchmarkMultiplexerThroughput(b *testing.B) {
	guestMux, hostMux := pairMuxes(b)
	echo := echoServer(b)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	hostMux.SetDialer(func() (net.Conn, error) {
		return net.Dial("tcp", echo.Addr().String())
	})
	go hostMux.Serve(ctx)

	const sz = 1 << 20 // 1 MiB echoed per iteration (2 MiB on the wire)
	payload := make([]byte, sz)
	for i := range payload {
		payload[i] = byte(i)
	}
	buf := make([]byte, 64<<10)
	b.SetBytes(sz)
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		client, server := net.Pipe()
		go func() {
			client.Write(payload)
			// Keep the pipe open so the echo flows back to client.
		}()
		go guestMux.Push(ctx, server)
		out := 0
		for out < sz {
			client.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, err := client.Read(buf)
			out += n
			if err != nil && out < sz {
				b.Fatalf("read: %v (got %d)", err, out)
			}
		}
		client.Close()
		server.Close()
	}
}
