// Package ratchet implements the Signal Double Ratchet for the P2PChat
// E2EE layer: a DH ratchet over X25519, a root key ratchet chain over
// HKDF-SHA256 and sending/receiving symmetric key chains over HMAC-SHA256,
// with XChaCha20-Poly1305 AEAD whose associated data binds the ratchet
// header and both parties' static public keys. Out-of-order delivery is
// supported through skipped message keys with a hard MaxSkip limit.
//
// Session initialization is deterministic and race-free: the initial root
// key is HKDF-SHA256 over the symmetric X25519 ECDH secret of the two
// static keys, so both parties derive the same value independently of who
// connects or sends first. Roles are assigned by comparing the static
// public keys: the owner of the lexicographically smaller static public key
// is the initiator and bootstraps the first sending chain with a DH between
// a fresh ephemeral key and the responder's static key; the responder
// mirrors that DH with its static private key when it opens the first
// message (X25519 is commutative). Every later direction change rotates the
// ephemeral key pair via a standard DH ratchet step. Because every derived
// value depends only on the static keys and locally generated ephemerals,
// simultaneous startup from both sides cannot race.
package ratchet

import (
	"bytes"
	"errors"
	"fmt"
)

const (
	// KeySize is the size in bytes of X25519 keys and of all ratchet keys
	// (root key, chain keys, message keys).
	KeySize = 32

	// MaxSkip is the hard limit of message keys that may be skipped (or
	// stored as skipped) for a single receiving chain. Exceeding it is
	// treated as a DoS attempt and the message is rejected.
	MaxSkip = 1000

	// headerVersion is the first byte of every serialized ratchet header.
	headerVersion = 0x01
)

// HeaderSize is the size of the serialized ratchet header: version byte +
// ratchet public key + message number + previous-chain length (all integers
// big endian).
const HeaderSize = 1 + KeySize + 4 + 4

var (
	// ErrNotInitialized reports sealing on a state whose sending chain was
	// never established. The responder has no sending chain until it has
	// received (and ratcheted) the initiator's first message.
	ErrNotInitialized = errors.New("ratchet: session is not initialized for sending")

	// ErrMaxSkipExceeded reports an out-of-order message that would require
	// skipping more than MaxSkip message keys.
	ErrMaxSkipExceeded = errors.New("ratchet: message number too far ahead (MaxSkip exceeded)")

	// ErrTooOld reports a message whose number was already consumed on its
	// chain and for which no skipped key is stored.
	ErrTooOld = errors.New("ratchet: message number already consumed")

	// ErrBadPublicKey reports a malformed X25519 public key.
	ErrBadPublicKey = errors.New("ratchet: malformed X25519 public key")

	// ErrBadHeader reports a malformed ratchet header.
	ErrBadHeader = errors.New("ratchet: malformed header")

	// ErrBadState reports a corrupted serialized state.
	ErrBadState = errors.New("ratchet: corrupted serialized state")
)

// Role identifies one party of a conversation. Roles are assigned
// deterministically by comparing the static X25519 public keys, so both
// parties agree without any negotiation.
type Role uint8

const (
	// RoleInitiator is the party owning the lexicographically smaller
	// static public key. It bootstraps the first sending chain.
	RoleInitiator Role = iota
	// RoleResponder is the party owning the larger static public key. It
	// initializes its first receiving chain from the initiator's header.
	RoleResponder
)

// State is the Double Ratchet state of one conversation. It is pure
// cryptography with no database access; persistence (including skipped
// message keys, which live in their own table) is handled by the caller via
// the SkippedKeys interface passed to Open.
//
// The static X25519 private key is deliberately NOT part of the state: it
// lives only in the encrypted vault and is supplied to Open by the caller
// for the first DH ratchet step of the responder.
type State struct {
	role           Role
	myStaticPub    []byte
	theirStaticPub []byte

	rootKey []byte // current root key

	sendChainKey []byte // sending chain key, nil before the first DH ratchet
	sendNumber   uint32 // next message number of the sending chain

	recvChainKey []byte // receiving chain key, nil before the first DH ratchet
	recvNumber   uint32 // next expected message number of the receiving chain

	// prevChainLen is the number of messages the sending chain that our
	// current sending chain replaced used. It is captured at every DH
	// ratchet step (before sendNumber resets) and stamped into the headers
	// of the next chain as PN, telling the receiver exactly how many old
	// chain keys may still arrive. It is zero for the first chain of each
	// party.
	prevChainLen uint32

	// ratchetPublic/ratchetPrivate are our current (ephemeral) ratchet key
	// pair, rotated at every DH ratchet step.
	ratchetPublic  []byte
	ratchetPrivate []byte

	// remoteRatchet is the latest remote ratchet public key we have
	// ratcheted against. It starts out as the peer's static public key, so
	// the peer's first ephemeral header always triggers a DH ratchet step.
	remoteRatchet []byte
}

// Header is the plaintext ratchet header carried with every sealed message.
// It is bound into the AEAD associated data together with the static public
// keys of both parties, so it cannot be substituted.
type Header struct {
	RatchetPub []byte // sender's current ratchet public key (32 bytes)
	MsgNum     uint32 // message number within the sender's sending chain

	// PrevChainLen (PN) is the number of messages the sender's PREVIOUS
	// sending chain used. The receiver stores exactly PN - recvNumber keys
	// of the chain it is leaving behind, so no speculative skip window is
	// needed. It is zero for the first chain of each party.
	PrevChainLen uint32
}

// Marshal serializes the header: version byte, ratchet public key, message
// number and previous-chain length (all integers big endian).
func (h Header) Marshal() []byte {
	out := make([]byte, HeaderSize)
	out[0] = headerVersion
	copy(out[1:], h.RatchetPub)
	out[33] = byte(h.MsgNum >> 24)
	out[34] = byte(h.MsgNum >> 16)
	out[35] = byte(h.MsgNum >> 8)
	out[36] = byte(h.MsgNum)
	out[37] = byte(h.PrevChainLen >> 24)
	out[38] = byte(h.PrevChainLen >> 16)
	out[39] = byte(h.PrevChainLen >> 8)
	out[40] = byte(h.PrevChainLen)
	return out
}

// ParseHeader deserializes a header produced by Marshal.
func ParseHeader(b []byte) (Header, error) {
	if len(b) != HeaderSize {
		return Header{}, fmt.Errorf("%w: expected %d bytes, got %d", ErrBadHeader, HeaderSize, len(b))
	}
	if b[0] != headerVersion {
		return Header{}, fmt.Errorf("%w: unsupported version %d", ErrBadHeader, b[0])
	}
	h := Header{
		RatchetPub:   append([]byte(nil), b[1:1+KeySize]...),
		MsgNum:       uint32(b[33])<<24 | uint32(b[34])<<16 | uint32(b[35])<<8 | uint32(b[36]),
		PrevChainLen: uint32(b[37])<<24 | uint32(b[38])<<16 | uint32(b[39])<<8 | uint32(b[40]),
	}
	return h, nil
}

// New creates the conversation state for one party. The role is determined
// by comparing the static public keys (see RoleForKeys). myStaticPriv is the
// caller's static X25519 private key; it is required to open the first
// messages of the responder and is never stored in the state.
//
// For the initiator the first sending chain is established immediately (a
// fresh ephemeral key pair ratcheted against the responder's static key),
// so messages can be sealed right away even while the peer is offline. For
// the responder the state carries only the agreed root key until the first
// message arrives. Neither constructor performs network I/O, so both sides
// can initialize simultaneously without racing.
func New(myStaticPriv, myStaticPub, theirStaticPub []byte) (*State, error) {
	if len(myStaticPriv) != KeySize || len(myStaticPub) != KeySize || len(theirStaticPub) != KeySize {
		return nil, fmt.Errorf("ratchet: static keys must be %d bytes", KeySize)
	}
	rootKey, err := InitRootKey(myStaticPriv, myStaticPub, theirStaticPub)
	if err != nil {
		return nil, err
	}
	s := &State{
		role:           RoleForKeys(myStaticPub, theirStaticPub),
		myStaticPub:    append([]byte(nil), myStaticPub...),
		theirStaticPub: append([]byte(nil), theirStaticPub...),
		rootKey:        rootKey,
		remoteRatchet:  append([]byte(nil), theirStaticPub...),
	}
	if s.role == RoleInitiator {
		if err := s.bootstrapSending(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// RoleForKeys returns the role of the party owning pubA when compared with
// pubB: the lexicographically smaller key belongs to the initiator. Both
// parties compute the same assignment.
func RoleForKeys(pubA, pubB []byte) Role {
	if bytes.Compare(pubA, pubB) <= 0 {
		return RoleInitiator
	}
	return RoleResponder
}

// Role reports the party's deterministic role.
func (s *State) Role() Role { return s.role }

// MyStaticPublic returns a copy of our static X25519 public key.
func (s *State) MyStaticPublic() []byte {
	return append([]byte(nil), s.myStaticPub...)
}

// TheirStaticPublic returns a copy of the peer's static X25519 public key.
func (s *State) TheirStaticPublic() []byte {
	return append([]byte(nil), s.theirStaticPub...)
}

// RatchetPublic returns a copy of our current ratchet public key. It is the
// value carried in the headers of the messages we seal.
func (s *State) RatchetPublic() []byte {
	return append([]byte(nil), s.ratchetPublic...)
}

// InitializedForSending reports whether the sending chain exists. The
// responder returns false until its first DH ratchet step.
func (s *State) InitializedForSending() bool {
	return s.sendChainKey != nil
}

// SendNumber returns the next message number of the sending chain.
func (s *State) SendNumber() uint32 { return s.sendNumber }

// RecvNumber returns the next expected message number of the receiving
// chain.
func (s *State) RecvNumber() uint32 { return s.recvNumber }

// bootstrapSending establishes the first sending chain of the session
// initiator: a fresh ephemeral key pair is ratcheted against the
// responder's static public key. The root key advances exactly as it does
// in a regular DH ratchet step, so the responder — which mirrors the same
// DH with its static private key on the first received header — stays in
// lockstep.
func (s *State) bootstrapSending() error {
	priv, pub, err := generateRatchetKey()
	if err != nil {
		return err
	}
	s.ratchetPrivate, s.ratchetPublic = priv, pub

	dhOut, err := x25519(priv, s.theirStaticPub)
	if err != nil {
		return err
	}
	s.rootKey, s.sendChainKey, err = kdfRatchet(s.rootKey, dhOut)
	if err != nil {
		return err
	}
	s.sendNumber = 0
	return nil
}

// associatedData builds the AEAD associated data: ctx || header ||
// min(myStaticPub, theirStaticPub) || max(myStaticPub, theirStaticPub).
// The header and both static keys are bound so neither the ratchet header
// nor the conversation endpoints can be substituted; the static keys are
// appended in canonically sorted order so both parties compute the same AD.
// ctx is caller-defined (the messenger binds the envelope type and message
// id into it).
func (s *State) associatedData(ctx []byte, hdr Header) []byte {
	hb := hdr.Marshal()
	lo, hi := s.myStaticPub, s.theirStaticPub
	if bytes.Compare(lo, hi) > 0 {
		lo, hi = hi, lo
	}
	ad := make([]byte, 0, len(ctx)+HeaderSize+2*KeySize)
	ad = append(ad, ctx...)
	ad = append(ad, hb...)
	ad = append(ad, lo...)
	ad = append(ad, hi...)
	return ad
}
