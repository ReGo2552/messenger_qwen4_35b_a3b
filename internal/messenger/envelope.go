package messenger

import (
	"fmt"

	"p2pchat/internal/ratchet"
)

// Envelope is the wire format of every E2EE payload carried over a Noise
// session:
//
//	version u8 (0x01) | type u8 | msg_id 16 bytes |
//	ratchet header 41 bytes | nonce 24 bytes || ciphertext+tag
//
// The version byte is 0x01 (not 0x00) so envelopes never collide with the
// transport's control-frame prefix. msg_id travels in the clear: it is the
// deduplication and DELIVERY_ACK correlation key. The ratchet header and the
// payload are authenticated by the Double Ratchet AEAD, whose associated
// data binds the envelope context (version, type and msg_id), the header and
// both parties' static public keys. The single exception is TypeTyping: it
// is an ephemeral signal relayed over the authenticated Noise session
// without ratchet sealing (see SendTyping), so its header is all zeroes and
// its payload a one-byte placeholder.
type Envelope struct {
	Type    uint8
	MsgID   []byte // 16-byte wire identifier
	Header  ratchet.Header
	Payload []byte // nonce || ciphertext
}

const (
	// EnvelopeVersion is the wire format version of every envelope.
	EnvelopeVersion = 0x01

	// TypeMessage marks an E2EE chat message.
	TypeMessage uint8 = 0x01

	// TypeDeliveryAck marks a delivery acknowledgment; its MsgID is the
	// wire id of the message being acknowledged.
	TypeDeliveryAck uint8 = 0x02

	// TypeTyping marks an ephemeral typing indicator. It is not sealed
	// under the ratchet session (see SendTyping): the header is all
	// zeroes, the payload a one-byte placeholder (the envelope format
	// requires a non-empty payload) and the MsgID a fresh random value.
	// The signal is neither correlated nor deduplicated nor persisted.
	TypeTyping uint8 = 0x03

	// TypeReadReceipt marks a read receipt; its MsgID is the wire id of
	// the latest inbound message the sender has read, so the receiver can
	// flip exactly that outbound message to read.
	TypeReadReceipt uint8 = 0x04

	// TypeGroupControl carries group management material (group invite,
	// key distribution) sealed under the 1-1 Double Ratchet session with
	// the recipient. It travels through the outbox and is acknowledged
	// like a chat message, so an offline member receives the current epoch
	// key and membership list as soon as it comes back online.
	TypeGroupControl uint8 = 0x05

	// TypeGroupMessage carries a signed+encrypted group envelope (see
	// internal/group) sealed under the 1-1 Double Ratchet session with one
	// recipient. The payload is the group envelope verbatim, so any member
	// can also forward it later; author authentication travels inside the
	// group envelope, not in this wrapper.
	TypeGroupMessage uint8 = 0x06

	// TypeGroupSyncReq starts gossip history synchronization for every
	// group the two peers share: the payload lists the sender's known
	// group message ids per group.
	TypeGroupSyncReq uint8 = 0x07

	// TypeGroupSyncResp answers a sync request with the full envelopes the
	// requester is missing. Each envelope is verified (author Ed25519
	// signature, membership, epoch key) before it is stored.
	TypeGroupSyncResp uint8 = 0x08
)

// msgIDSize is the size of the wire message identifier.
const msgIDSize = 16

// envelopeHeaderSize is the size of everything preceding the ratchet header.
const envelopeHeaderSize = 2 + msgIDSize

// headerWireSize is the serialized size of a ratchet header: 1 version byte
// + 32-byte ratchet public key + 4-byte message number + 4-byte previous
// chain length.
const headerWireSize = ratchet.HeaderSize

// ParseEnvelope deserializes a wire envelope, validating its structure.
func ParseEnvelope(b []byte) (Envelope, error) {
	if len(b) < envelopeHeaderSize+headerWireSize {
		return Envelope{}, fmt.Errorf("messenger: envelope too short (%d bytes)", len(b))
	}
	if b[0] != EnvelopeVersion {
		return Envelope{}, fmt.Errorf("messenger: unsupported envelope version %d", b[0])
	}
	hdr, err := ratchet.ParseHeader(b[envelopeHeaderSize : envelopeHeaderSize+headerWireSize])
	if err != nil {
		return Envelope{}, err
	}
	payloadStart := envelopeHeaderSize + headerWireSize
	payload := b[payloadStart:]
	if len(payload) == 0 {
		return Envelope{}, fmt.Errorf("messenger: envelope carries no payload")
	}
	return Envelope{
		Type:    b[1],
		MsgID:   append([]byte(nil), b[2:2+msgIDSize]...),
		Header:  hdr,
		Payload: append([]byte(nil), payload...),
	}, nil
}

// context returns the caller context bound into the AEAD associated data:
// the envelope version, type and the wire message id. Both parties derive
// the identical context for the same envelope, which binds the envelope
// type (a message can never be reinterpreted as an ACK) and the message id.
func (e Envelope) context() []byte {
	ctx := make([]byte, 0, envelopeHeaderSize)
	ctx = append(ctx, EnvelopeVersion, e.Type)
	return append(ctx, e.MsgID...)
}

// BuildEnvelope assembles the wire bytes of an envelope from its parts.
func BuildEnvelope(typ uint8, msgID []byte, hdr ratchet.Header, payload []byte) []byte {
	out := make([]byte, 0, envelopeHeaderSize+headerWireSize+len(payload))
	out = append(out, EnvelopeVersion, typ)
	out = append(out, msgID...)
	out = append(out, hdr.Marshal()...)
	return append(out, payload...)
}
