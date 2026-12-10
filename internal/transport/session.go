// Package transport implements the peer-to-peer wire layer: TCP connections
// secured with Noise_XX_25519_ChaChaPoly_SHA256 (github.com/flynn/noise) and
// length-prefixed framing, with mandatory mutual verification of the remote
// static key against the locally stored contact. A connection whose peer
// presents different keys is rejected outright (MITM protection).
package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"
)

// Control frames carry a 0x00 prefix byte followed by a type byte.
// Application payloads must never start with 0x00, which keeps control and
// application frames unambiguous on the same encrypted stream.
const (
	ctrlByte = 0x00
	ctrlPing = 0x01
	ctrlPong = 0x02
)

var (
	// ErrKeyMismatch reports that the remote peer's Noise static key does
	// not match the key stored for the contact. This is treated as a
	// security failure (possible MITM), never as a reconnectable error.
	ErrKeyMismatch = errors.New("transport: remote static key does not match the stored contact (possible key substitution / MITM)")

	// ErrUnknownPeer reports an inbound connection whose remote static key
	// is not present in the contact list.
	ErrUnknownPeer = errors.New("transport: connection from an unknown peer")

	// ErrSessionClosed reports use of a session after Close.
	ErrSessionClosed = errors.New("transport: session is closed")
)

// RemoteContact is the trusted identity of the peer at the other end of a
// connection, as stored locally (verified at invite import time).
type RemoteContact struct {
	PeerID  string
	Ed25519 []byte
	X25519  []byte
}

// LookupRemote maps the remote X25519 static key revealed by a completed
// Noise_XX handshake to a trusted contact. Any error (including
// ErrUnknownPeer) rejects the connection.
type LookupRemote func(x25519Pub []byte) (RemoteContact, error)

// Options tunes connection timeouts. Zero values select the defaults.
type Options struct {
	DialTimeout      time.Duration // TCP connect timeout (default 10s)
	HandshakeTimeout time.Duration // Noise handshake deadline (default 10s)
}

const (
	defaultDialTimeout      = 10 * time.Second
	defaultHandshakeTimeout = 10 * time.Second
)

func (o Options) withDefaults() Options {
	if o.DialTimeout <= 0 {
		o.DialTimeout = defaultDialTimeout
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = defaultHandshakeTimeout
	}
	return o
}

func cipherSuite() noise.CipherSuite {
	return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
}

// Dial connects to addr, performs the Noise_XX handshake as initiator using
// local as the static X25519 keypair, and verifies that the responder's
// static key equals want.X25519. On any mismatch or handshake failure the
// connection is closed and an error is returned.
func Dial(ctx context.Context, addr string, local noise.DHKey, want RemoteContact, opts Options) (*Session, error) {
	opts = opts.withDefaults()

	d := net.Dialer{Timeout: opts.DialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("transport: dial %s: %w", addr, err)
	}
	if err := conn.SetDeadline(time.Now().Add(opts.HandshakeTimeout)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("transport: set handshake deadline: %w", err)
	}

	sess, err := handshakeInitiator(conn, local, want)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		sess.Close()
		return nil, fmt.Errorf("transport: clear handshake deadline: %w", err)
	}
	return sess, nil
}

// handshakeInitiator runs the initiator side of Noise_XX over an already
// connected, deadline-bounded conn.
func handshakeInitiator(conn net.Conn, local noise.DHKey, want RemoteContact) (*Session, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite(),
		Pattern:       noise.HandshakeXX,
		Initiator:     true,
		StaticKeypair: local,
	})
	if err != nil {
		return nil, fmt.Errorf("transport: init handshake state: %w", err)
	}

	// -> e
	msg, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("transport: handshake msg1: %w", err)
	}
	if err := writeFrame(conn, msg); err != nil {
		return nil, err
	}

	// <- e, ee, s, es
	frame, err := readFrame(conn)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, frame); err != nil {
		return nil, fmt.Errorf("transport: handshake msg2: %w", err)
	}

	// The responder's static key is now known. Verify it against the stored
	// contact BEFORE completing the handshake, so a key substitution is
	// rejected without ever finishing the session.
	if !bytes.Equal(hs.PeerStatic(), want.X25519) {
		return nil, ErrKeyMismatch
	}

	// -> s, es
	msg, sendCS, recvCS, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("transport: handshake msg3: %w", err)
	}
	if err := writeFrame(conn, msg); err != nil {
		return nil, err
	}

	return &Session{
		conn:   conn,
		sendCS: sendCS,
		recvCS: recvCS,
		peer:   want,
	}, nil
}

// AcceptNoise runs the responder side of Noise_XX on an accepted TCP
// connection. After the handshake the initiator's static key is passed to
// lookup, which must resolve it to a trusted contact; any error rejects the
// connection (it is closed by AcceptNoise).
func AcceptNoise(conn net.Conn, local noise.DHKey, lookup LookupRemote, opts Options) (*Session, error) {
	opts = opts.withDefaults()
	if err := conn.SetDeadline(time.Now().Add(opts.HandshakeTimeout)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("transport: set handshake deadline: %w", err)
	}

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite(),
		Pattern:       noise.HandshakeXX,
		Initiator:     false,
		StaticKeypair: local,
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("transport: init handshake state: %w", err)
	}

	// <- e
	frame, err := readFrame(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, frame); err != nil {
		conn.Close()
		return nil, fmt.Errorf("transport: handshake msg1: %w", err)
	}

	// -> e, ee, s, es
	msg, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("transport: handshake msg2: %w", err)
	}
	if err := writeFrame(conn, msg); err != nil {
		conn.Close()
		return nil, err
	}

	// -> s, es
	frame, err = readFrame(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	// On the responder side the first cipher state received from Split is
	// the one used to DECRYPT initiator traffic, the second to encrypt.
	_, recvCS, sendCS, err := hs.ReadMessage(nil, frame)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("transport: handshake msg3: %w", err)
	}

	peer, err := lookup(hs.PeerStatic())
	if err != nil {
		conn.Close()
		return nil, err
	}

	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, fmt.Errorf("transport: clear handshake deadline: %w", err)
	}
	return &Session{
		conn:   conn,
		sendCS: sendCS,
		recvCS: recvCS,
		peer:   peer,
	}, nil
}

// Session is an established, mutually authenticated and encrypted connection
// to a verified peer. It is safe for concurrent use: one goroutine should
// call Recv while Send/Ping may be called from any goroutine.
type Session struct {
	conn   net.Conn
	sendCS *noise.CipherState
	recvCS *noise.CipherState
	peer   RemoteContact

	writeMu sync.Mutex
	closed  atomic.Bool
}

// PeerID returns the verified peer's PeerID.
func (s *Session) PeerID() string { return s.peer.PeerID }

// Peer returns a copy of the verified remote contact record.
func (s *Session) Peer() RemoteContact {
	return RemoteContact{
		PeerID:  s.peer.PeerID,
		Ed25519: append([]byte(nil), s.peer.Ed25519...),
		X25519:  append([]byte(nil), s.peer.X25519...),
	}
}

// RemoteAddr returns the peer's network address.
func (s *Session) RemoteAddr() string { return s.conn.RemoteAddr().String() }

// Send encrypts and sends an application payload. The payload must be
// non-empty, at most MaxAppPayload bytes, and must not start with the
// reserved control prefix 0x00.
func (s *Session) Send(payload []byte) error {
	if len(payload) == 0 {
		return errors.New("transport: empty payload")
	}
	if len(payload) > MaxAppPayload {
		return fmt.Errorf("transport: payload of %d bytes exceeds the %d byte maximum", len(payload), MaxAppPayload)
	}
	if payload[0] == ctrlByte {
		return errors.New("transport: payload must not start with 0x00 (reserved for control frames)")
	}
	return s.writeEncrypted(payload)
}

// Ping sends a control ping. The peer answers with a pong automatically;
// pongs are consumed transparently by Recv.
func (s *Session) Ping() error {
	return s.writeEncrypted([]byte{ctrlByte, ctrlPing})
}

func (s *Session) writeEncrypted(plain []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return ErrSessionClosed
	}
	ct, err := s.sendCS.Encrypt(nil, nil, plain)
	if err != nil {
		return fmt.Errorf("transport: encrypt: %w", err)
	}
	return writeFrame(s.conn, ct)
}

// Recv blocks until the next application payload arrives. Control frames are
// handled internally: pings are answered with pongs, pongs and unknown
// control frames are discarded. Any error means the session is dead and
// should not be reused.
func (s *Session) Recv() ([]byte, error) {
	for {
		frame, err := readFrame(s.conn)
		if err != nil {
			return nil, err
		}
		plain, err := s.recvCS.Decrypt(nil, nil, frame)
		if err != nil {
			return nil, fmt.Errorf("transport: decrypt: %w", err)
		}
		if len(plain) == 2 && plain[0] == ctrlByte {
			switch plain[1] {
			case ctrlPing:
				// Answer with a pong, not another ping: replying with a
				// ping would start an endless ping/pong storm.
				if err := s.writeEncrypted([]byte{ctrlByte, ctrlPong}); err != nil {
					return nil, err
				}
			case ctrlPong:
				// keepalive confirmed; nothing to do
			default:
				// Unknown control type: ignore for forward compatibility.
			}
			continue
		}
		return plain, nil
	}
}

// Close terminates the session and the underlying connection. It is safe to
// call Close concurrently and more than once; a blocked Recv returns with an
// error.
func (s *Session) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	return s.conn.Close()
}

// IsClosed reports whether Close has been called.
func (s *Session) IsClosed() bool { return s.closed.Load() }
