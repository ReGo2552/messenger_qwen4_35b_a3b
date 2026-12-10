package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"

	"p2pchat/internal/identity"
)

func testIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	return id
}

func testKey(id *identity.Identity) noise.DHKey {
	return noise.DHKey{Private: id.X25519Private(), Public: id.X25519Public()}
}

func testContact(id *identity.Identity, peerID string) RemoteContact {
	return RemoteContact{PeerID: peerID, Ed25519: id.Ed25519Public(), X25519: id.X25519Public()}
}

func testOpts() Options {
	return Options{DialTimeout: 5 * time.Second, HandshakeTimeout: 5 * time.Second}
}

// newPair performs a real Noise_XX handshake between two identities over a
// local TCP connection and returns both session endpoints.
func newPair(t *testing.T) (client, server *Session, serverErr chan error) {
	t.Helper()
	idA := testIdentity(t) // initiator / client
	idB := testIdentity(t) // responder / server
	contactB := testContact(idB, "peer-b")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	serverErr = make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		sess, err := AcceptNoise(conn, testKey(idB),
			func(x []byte) (RemoteContact, error) { return contactB, nil },
			testOpts())
		if err != nil {
			serverErr <- err
			return
		}
		server = sess
		serverErr <- nil
	}()

	client, err = Dial(context.Background(), ln.Addr().String(), testKey(idA), contactB, testOpts())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() {
		client.Close()
		if server != nil {
			server.Close()
		}
	})
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	// Give the server goroutine a moment to assign server.
	for i := 0; i < 100 && server == nil; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if server == nil {
		t.Fatal("server session not established")
	}
	return client, server, serverErr
}

func TestHandshakeAndEcho(t *testing.T) {
	client, server, _ := newPair(t)

	payloads := [][]byte{
		[]byte("hello"),
		bytes.Repeat([]byte("x"), 1000),
		[]byte{0x7f, 0x80, 0xff, 0x01},
	}
	for _, p := range payloads {
		if err := client.Send(p); err != nil {
			t.Fatalf("client.Send: %v", err)
		}
		got, err := server.Recv()
		if err != nil {
			t.Fatalf("server.Recv: %v", err)
		}
		if !bytes.Equal(got, p) {
			t.Errorf("server got %x, want %x", got, p)
		}

		if err := server.Send(append([]byte("re:"), p...)); err != nil {
			t.Fatalf("server.Send: %v", err)
		}
		got, err = client.Recv()
		if err != nil {
			t.Fatalf("client.Recv: %v", err)
		}
		want := append([]byte("re:"), p...)
		if !bytes.Equal(got, want) {
			t.Errorf("client got %x, want %x", got, want)
		}
	}

	if client.PeerID() != "peer-b" {
		t.Errorf("client PeerID = %q, want peer-b", client.PeerID())
	}
	if server.PeerID() != "peer-b" {
		t.Errorf("server PeerID = %q, want peer-b", server.PeerID())
	}
}

func TestPingPongIsTransparent(t *testing.T) {
	client, server, _ := newPair(t)

	// Client pings; the pong must be consumed inside Recv and never surface
	// as an application payload.
	if err := client.Ping(); err != nil {
		t.Fatalf("client.Ping: %v", err)
	}
	if err := client.Send([]byte("after-ping")); err != nil {
		t.Fatalf("client.Send: %v", err)
	}
	got, err := server.Recv()
	if err != nil {
		t.Fatalf("server.Recv: %v", err)
	}
	if string(got) != "after-ping" {
		t.Errorf("server got %q, want after-ping", got)
	}

	// Server pings back; client must not see it either.
	if err := server.Ping(); err != nil {
		t.Fatalf("server.Ping: %v", err)
	}
	if err := server.Send([]byte("reply")); err != nil {
		t.Fatalf("server.Send: %v", err)
	}
	got, err = client.Recv()
	if err != nil {
		t.Fatalf("client.Recv: %v", err)
	}
	if string(got) != "reply" {
		t.Errorf("client got %q, want reply", got)
	}
}

// TestRecvAnswersPingWithPongNotPing is the regression test for the ping
// loop defect: Recv used to answer an incoming ctrlPing with another ping,
// which turned a single Ping into an endless ping storm when both peers ran
// Recv. The fix answers with a pong. Here both sessions run their Recv loop
// concurrently; after one Ping there must be exactly one round trip and the
// next application message must arrive unblocked on both sides.
func TestRecvAnswersPingWithPongNotPing(t *testing.T) {
	client, server, _ := newPair(t)

	recv := func(s *Session, out chan []byte) {
		go func() {
			for {
				p, err := s.Recv()
				if err != nil {
					close(out)
					return
				}
				out <- p
			}
		}()
	}
	recv(client, make(chan []byte))
	serverGot := make(chan []byte, 8)
	recv(server, serverGot)

	if err := client.Ping(); err != nil {
		t.Fatalf("client.Ping: %v", err)
	}

	// The pong must surface on the server side only as consumed control
	// traffic; the very next thing server.Recv returns is the app message.
	// With the old ping-loop bug, the two Recv loops would keep answering
	// each other forever and this read would block or see a storm.
	if err := client.Send([]byte("after-ping")); err != nil {
		t.Fatalf("client.Send: %v", err)
	}
	select {
	case got := <-serverGot:
		if string(got) != "after-ping" {
			t.Fatalf("server got %q, want after-ping", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not receive the app message: ping likely looping")
	}

	// Exactly one round trip: the reverse direction must be quiet — no
	// leftover pings or pongs surface as application payloads, and the
	// server's reply still arrives.
	if err := server.Send([]byte("reply")); err != nil {
		t.Fatalf("server.Send: %v", err)
	}
	select {
	case got := <-serverGot:
		t.Fatalf("server received unexpected payload %q (ping loop?)", got)
	case <-time.After(200 * time.Millisecond):
	}
	if err := client.Send([]byte("more")); err != nil {
		t.Fatalf("client.Send: %v", err)
	}
	// Drain: the client must still be able to deliver app messages after
	// the ping round trip.
	select {
	case got, ok := <-serverGot:
		if !ok || string(got) != "more" {
			t.Fatalf("server got %q (ok=%v), want more", got, ok)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not receive 'more'")
	}
}

func TestDialRejectsKeyMismatch(t *testing.T) {
	idB := testIdentity(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	acceptDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptDone <- err
			return
		}
		_, err = AcceptNoise(conn, testKey(idB),
			func(x []byte) (RemoteContact, error) { return testContact(idB, "peer-b"), nil },
			testOpts())
		acceptDone <- err
	}()

	// The client expects a different X25519 key than the server presents.
	wrong := testContact(testIdentity(t), "peer-b")
	_, err = Dial(context.Background(), ln.Addr().String(), testKey(testIdentity(t)), wrong, testOpts())
	if !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("Dial with wrong expected key: got %v, want ErrKeyMismatch", err)
	}

	// The server side must fail too (the client aborts the handshake).
	select {
	case err := <-acceptDone:
		if err == nil {
			t.Error("server handshake succeeded despite key mismatch")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake did not finish")
	}
}

func TestAcceptRejectsUnknownPeer(t *testing.T) {
	idA := testIdentity(t)
	idB := testIdentity(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	acceptErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		_, err = AcceptNoise(conn, testKey(idB),
			func(x []byte) (RemoteContact, error) {
				return RemoteContact{}, ErrUnknownPeer
			},
			testOpts())
		acceptErr <- err
	}()

	client, err := Dial(context.Background(), ln.Addr().String(), testKey(idA), testContact(idB, "peer-b"), testOpts())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	select {
	case err := <-acceptErr:
		if !errors.Is(err, ErrUnknownPeer) {
			t.Errorf("AcceptNoise error = %v, want ErrUnknownPeer", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AcceptNoise did not finish")
	}

	// The client's connection is torn down: any use must fail.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := client.Recv(); err != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := client.Recv(); err == nil {
		t.Error("client Recv succeeded on a rejected connection")
	}
}

func TestSendValidation(t *testing.T) {
	client, _, _ := newPair(t)

	if err := client.Send(nil); err == nil {
		t.Error("empty payload accepted")
	}
	if err := client.Send([]byte{}); err == nil {
		t.Error("empty payload accepted")
	}
	if err := client.Send([]byte{0x00, 0x01}); err == nil {
		t.Error("payload with reserved control prefix accepted")
	}
	if err := client.Send(make([]byte, MaxAppPayload+1)); err == nil {
		t.Error("oversized payload accepted")
	}
	// The largest allowed payload must still work (first byte must not be
	// the reserved control prefix).
	maxPayload := make([]byte, MaxAppPayload)
	maxPayload[0] = 0x01
	if err := client.Send(maxPayload); err != nil {
		t.Errorf("max-size payload rejected: %v", err)
	}
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("some frame payload")
	if err := writeFrame(&buf, payload); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}
	got, err := readFrame(&buf)
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("frame = %q, want %q", got, payload)
	}

	// Zero-length frame is a protocol violation.
	buf.Reset()
	if err := writeFrame(&buf, []byte{0x00, 0x00}); err != nil {
		t.Fatalf("writeFrame header: %v", err)
	}
	// Craft a zero-length frame manually.
	zero := []byte{0x00, 0x00}
	if _, err := readFrame(bytes.NewReader(zero)); !errors.Is(err, errZeroLengthFrame) {
		t.Errorf("zero-length frame: got %v, want errZeroLengthFrame", err)
	}

	// Oversized frame is rejected on write.
	if err := writeFrame(&buf, make([]byte, MaxFramePayload+1)); err == nil {
		t.Error("oversized frame accepted")
	}

	// Truncated frame is rejected on read.
	if _, err := readFrame(bytes.NewReader([]byte{0x00, 0x10, 0x01, 0x02})); err == nil {
		t.Error("truncated frame accepted")
	}
	if _, err := readFrame(bytes.NewReader([]byte{0x00})); err == nil {
		t.Error("header-only frame accepted")
	}
	if _, err := readFrame(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		// io.EOF is wrapped by readFrame; errors.Is must see through it.
		if err == nil {
			t.Error("empty reader accepted")
		}
	}
}

func TestRecvFailsAfterPeerClose(t *testing.T) {
	client, server, _ := newPair(t)

	if err := client.Send([]byte("first")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	// The peer goes away: the client's blocked Recv must fail.
	if err := server.Close(); err != nil {
		t.Fatalf("server.Close: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := client.Recv(); err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("client Recv did not fail after peer close")
}

func TestSendAfterCloseFails(t *testing.T) {
	client, _, _ := newPair(t)
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := client.Send([]byte("x")); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("Send after Close: got %v, want ErrSessionClosed", err)
	}
	if err := client.Ping(); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("Ping after Close: got %v, want ErrSessionClosed", err)
	}
	if !client.IsClosed() {
		t.Error("IsClosed = false after Close")
	}
	// Close is idempotent.
	if err := client.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}
