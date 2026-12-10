package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/flynn/noise"
)

// Wire framing: every message on a TCP connection is a frame consisting of a
// 2-byte big-endian payload length followed by the payload itself. The
// payload is a Noise handshake message during the handshake and an
// encrypted payload afterwards.
const (
	// MaxFramePayload is the largest payload a single frame can carry.
	MaxFramePayload = noise.MaxMsgLen

	// aeadTagLen is the Poly1305 tag appended by ChaChaPoly encryption.
	aeadTagLen = 16

	// MaxAppPayload limits application payloads: the ciphertext (payload +
	// AEAD tag) must fit into one frame.
	MaxAppPayload = MaxFramePayload - aeadTagLen
)

var errZeroLengthFrame = errors.New("transport: zero-length frame")

// writeFrame writes one length-prefixed frame.
func writeFrame(w io.Writer, payload []byte) error {
	if len(payload) > MaxFramePayload {
		return fmt.Errorf("transport: frame payload of %d bytes exceeds the %d byte maximum", len(payload), MaxFramePayload)
	}
	buf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(buf, uint16(len(payload)))
	copy(buf[2:], payload)
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("transport: write frame: %w", err)
	}
	return nil
}

// readFrame reads one length-prefixed frame.
func readFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("transport: read frame header: %w", err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return nil, errZeroLengthFrame
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("transport: read frame body: %w", err)
	}
	return buf, nil
}
