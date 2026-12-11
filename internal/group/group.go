// Package group implements the cryptographic core of private P2P group
// chats (stage 7). There is no server and no group controller: every member
// holds the same epoch key and the group membership list, and messages are
// distributed over the existing personal E2EE 1-1 Double Ratchet channels
// (see internal/messenger). Control material (invites, key distribution)
// travels on those channels too; the group message envelope itself is
// self-contained so any member can forward it to another member later
// (gossip sync, stage 7B) without weakening authentication.
//
// Message key schedule:
//
//	msg_key = HKDF-SHA256(ikm = group_key,
//	                      salt = group_id || epoch || msg_id,
//	                      info = "p2pchat group msg key v1")
//
// The body is sealed with XChaCha20-Poly1305 under msg_key with a random
// 24-byte nonce and associated data binding the envelope context
// (version, group_id, epoch, sender_peer_id, msg_id). Author authentication
// inside the group is separate: the sender signs the whole canonical
// envelope with their long-term Ed25519 key, and every receiver verifies
// that signature against the membership list, so neither a fellow member
// nor a forwarding peer can forge a message from somebody else.
//
// Epochs provide post-compromise security for exclusions: removing a member
// rotates the 32-byte group key (epoch+1) and distributes the new key only
// to the remaining members (RotateKey / GroupKeyDist). Old epoch keys stay
// in group_keys so late-arriving messages of an old epoch remain
// decryptable; the excluded member never receives the new key and cannot
// open messages of the new epoch.
package group

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"io"

	"p2pchat/internal/identity"
)

// Version is the group envelope wire format version.
const Version = 0x01

const (
	// GroupIDSize is the size of a group identifier in bytes.
	GroupIDSize = 32
	// MsgIDSize is the size of the wire message identifier, matching the
	// 16-byte msg_id used by direct conversations.
	MsgIDSize = 16
	// KeySize is the size of an epoch group key in bytes.
	KeySize = 32
	// NonceSize is the XChaCha20-Poly1305 nonce size (24 bytes, not the
	// 12-byte nonce of plain ChaCha20-Poly1305).
	NonceSize = chacha20poly1305.NonceSizeX
)

// msgKeyInfo domain-separates the per-message key derivation.
var msgKeyInfo = []byte("p2pchat group msg key v1")

// Errors returned by this package.
var (
	ErrInvalidGroupID   = errors.New("group: invalid group id size")
	ErrInvalidKey       = errors.New("group: invalid key size")
	ErrInvalidMsgID     = errors.New("group: invalid message id size")
	ErrInvalidNonce     = errors.New("group: invalid nonce size")
	ErrInvalidSignature = errors.New("group: invalid signature size")
	ErrBadEnvelope      = errors.New("group: malformed envelope")
	ErrGroupMismatch    = errors.New("group: envelope group id mismatch")
	ErrEpochMismatch    = errors.New("group: envelope epoch mismatch")
	ErrBadSignature     = errors.New("group: bad author signature")
	ErrDecrypt          = errors.New("group: decryption failed")
	ErrEmptySender      = errors.New("group: empty sender peer id")
	// ErrPeerIDMismatch reports that a member's PeerID does not match the
	// PeerID derived from its Ed25519 key (identity binding violation).
	ErrPeerIDMismatch = errors.New("group: member peer id does not match ed25519 key")
)

// GroupID is a 32-byte group identifier. It travels as raw bytes on the
// wire and as lowercase hex in APIs and CLI output.
type GroupID [GroupIDSize]byte

// NewGroupID returns a cryptographically random group identifier.
func NewGroupID() (GroupID, error) {
	var id GroupID
	if _, err := rand.Read(id[:]); err != nil {
		return GroupID{}, fmt.Errorf("group: generate group id: %w", err)
	}
	return id, nil
}

// Bytes returns the identifier as a 32-byte slice (no copy).
func (g GroupID) Bytes() []byte { return g[:] }

// String returns the lowercase hex representation used by APIs and CLI.
func (g GroupID) String() string { return hex.EncodeToString(g[:]) }

// ParseGroupID parses a hex-encoded group identifier.
func ParseGroupID(s string) (GroupID, error) {
	var id GroupID
	raw, err := hex.DecodeString(s)
	if err != nil {
		return GroupID{}, fmt.Errorf("group: parse group id: %w", err)
	}
	if len(raw) != GroupIDSize {
		return GroupID{}, ErrInvalidGroupID
	}
	copy(id[:], raw)
	return id, nil
}

// Member is one group participant as advertised in invites and key
// distribution. The Ed25519 key authenticates the member's messages, the
// X25519 key and address locate the member on the overlay.
type Member struct {
	PeerID     string
	Ed25519Pub []byte // 32 bytes
	X25519Pub  []byte // 32 bytes
	Addr       string
}

// Validate checks the member fields against the wire constraints. The
// PeerID must be the identity binding of the advertised Ed25519 key
// (hex of SHA-256 over the public key), so a control message cannot list
// somebody else's key under a foreign PeerID.
func (m Member) Validate() error {
	if m.PeerID == "" {
		return ErrEmptySender
	}
	if len(m.PeerID) > 65535 {
		return ErrEmptySender
	}
	if len(m.Ed25519Pub) != ed25519.PublicKeySize {
		return fmt.Errorf("group: member %s: bad ed25519 key size", m.PeerID)
	}
	if m.PeerID != identity.PeerIDFromEd25519(ed25519.PublicKey(m.Ed25519Pub)) {
		return fmt.Errorf("group: member %s: %w", m.PeerID, ErrPeerIDMismatch)
	}
	if len(m.X25519Pub) != 32 {
		return fmt.Errorf("group: member %s: bad x25519 key size", m.PeerID)
	}
	return nil
}

// MsgKey derives the per-message AEAD key for one (epoch, msg_id) pair:
// HKDF-SHA256(ikm = group_key, salt = group_id || epoch || msg_id,
// info = "p2pchat group msg key v1").
func MsgKey(groupKey []byte, gid GroupID, epoch uint64, msgID []byte) ([]byte, error) {
	if len(groupKey) != KeySize {
		return nil, ErrInvalidKey
	}
	if len(msgID) != MsgIDSize {
		return nil, ErrInvalidMsgID
	}
	salt := make([]byte, 0, GroupIDSize+8+MsgIDSize)
	salt = append(salt, gid[:]...)
	var eb [8]byte
	binary.BigEndian.PutUint64(eb[:], epoch)
	salt = append(salt, eb[:]...)
	salt = append(salt, msgID...)

	out := make([]byte, KeySize)
	h := hkdf.New(sha256.New, groupKey, salt, msgKeyInfo)
	if _, err := io.ReadFull(h, out); err != nil {
		return nil, fmt.Errorf("group: derive message key: %w", err)
	}
	return out, nil
}

// Envelope is a parsed group message envelope: the canonical context, the
// sealed body and the author's Ed25519 signature. The wire format is
//
//	version u8 (0x01) | group_id 32 | epoch u64 BE |
//	sender_peer_id u16 LE length || bytes | msg_id 16 |
//	nonce 24 || ciphertext+tag | signature 64
//
// The signature covers every byte before it, so a forwarded envelope can be
// verified byte-for-byte by any member holding the author's membership key.
type Envelope struct {
	Version      byte
	GroupID      GroupID
	Epoch        uint64
	SenderPeerID string
	MsgID        []byte // 16 bytes
	Nonce        []byte // 24 bytes
	Ciphertext   []byte
	Signature    []byte // 64 bytes
}

// contextBytes binds the envelope context without the message id: it is
// the prefix shared by the AEAD associated data and the signature.
func (e *Envelope) contextBytes() []byte {
	ad := make([]byte, 0, 1+GroupIDSize+8+2+len(e.SenderPeerID))
	ad = append(ad, e.Version)
	ad = append(ad, e.GroupID[:]...)
	var eb [8]byte
	binary.BigEndian.PutUint64(eb[:], e.Epoch)
	ad = append(ad, eb[:]...)
	var lb [2]byte
	binary.LittleEndian.PutUint16(lb[:], uint16(len(e.SenderPeerID)))
	ad = append(ad, lb[:]...)
	ad = append(ad, e.SenderPeerID...)
	return ad
}

// associatedData is the AEAD associated data: the context plus the message
// id, so no field can be swapped without detection.
func (e *Envelope) associatedData() []byte {
	ad := e.contextBytes()
	return append(ad, e.MsgID...)
}

// CanonicalBytes is the full wire encoding without the signature; the
// signature is computed over exactly these bytes:
// version || group_id || epoch || sender_peer_id || msg_id || nonce ||
// ciphertext.
func (e *Envelope) CanonicalBytes() []byte {
	out := make([]byte, 0, 1+GroupIDSize+8+2+len(e.SenderPeerID)+MsgIDSize+NonceSize+len(e.Ciphertext))
	out = append(out, e.contextBytes()...)
	out = append(out, e.MsgID...)
	out = append(out, e.Nonce...)
	out = append(out, e.Ciphertext...)
	return out
}

// Marshal encodes the envelope (canonical bytes followed by the signature).
func (e *Envelope) Marshal() []byte {
	out := e.CanonicalBytes()
	return append(out, e.Signature...)
}

// Parse decodes and structurally validates a wire envelope. Structural
// validity is not cryptographic validity: the caller must still verify the
// signature against the membership list (see Open).
func Parse(data []byte) (*Envelope, error) {
	// version(1) + group_id(32) + epoch(8) + sender_len(2) + msg_id(16)
	// + nonce(24) + signature(64)
	const minSize = 1 + GroupIDSize + 8 + 2 + MsgIDSize + NonceSize + ed25519.SignatureSize
	if len(data) < minSize {
		return nil, ErrBadEnvelope
	}
	e := &Envelope{}
	off := 0
	e.Version = data[off]
	off++
	if e.Version != Version {
		return nil, fmt.Errorf("group: unsupported envelope version %d", e.Version)
	}
	copy(e.GroupID[:], data[off:off+GroupIDSize])
	off += GroupIDSize
	e.Epoch = binary.BigEndian.Uint64(data[off : off+8])
	off += 8
	senderLen := int(binary.LittleEndian.Uint16(data[off : off+2]))
	off += 2
	if len(data) < off+senderLen+MsgIDSize+NonceSize+ed25519.SignatureSize {
		return nil, ErrBadEnvelope
	}
	e.SenderPeerID = string(data[off : off+senderLen])
	off += senderLen
	e.MsgID = append([]byte(nil), data[off:off+MsgIDSize]...)
	off += MsgIDSize
	e.Nonce = append([]byte(nil), data[off:off+NonceSize]...)
	off += NonceSize
	ctEnd := len(data) - ed25519.SignatureSize
	e.Ciphertext = append([]byte(nil), data[off:ctEnd]...)
	e.Signature = append([]byte(nil), data[ctEnd:]...)
	return e, nil
}

// Seal encrypts plaintext for the group epoch and signs the resulting
// envelope with the sender's long-term Ed25519 key. groupKey is the epoch
// key, msgID the 16-byte wire identifier, edPriv the sender's 64-byte
// Ed25519 private key.
func Seal(groupKey []byte, gid GroupID, epoch uint64, senderPeerID string, msgID []byte, plaintext []byte, edPriv []byte) ([]byte, error) {
	if len(groupKey) != KeySize {
		return nil, ErrInvalidKey
	}
	if len(msgID) != MsgIDSize {
		return nil, ErrInvalidMsgID
	}
	if senderPeerID == "" {
		return nil, ErrEmptySender
	}
	if len(senderPeerID) > 65535 {
		return nil, ErrEmptySender
	}
	if len(edPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("group: invalid ed25519 private key size")
	}

	mk, err := MsgKey(groupKey, gid, epoch, msgID)
	if err != nil {
		return nil, err
	}
	e := &Envelope{
		Version:      Version,
		GroupID:      gid,
		Epoch:        epoch,
		SenderPeerID: senderPeerID,
		MsgID:        msgID,
	}
	e.Nonce = make([]byte, NonceSize)
	if _, err := rand.Read(e.Nonce); err != nil {
		return nil, fmt.Errorf("group: generate nonce: %w", err)
	}
	aead, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return nil, fmt.Errorf("group: init aead: %w", err)
	}
	// XChaCha20-Poly1305 Seal never fails for valid inputs; it panics on
	// misuse (bad nonce size), which the structural checks above rule out.
	e.Ciphertext = aead.Seal(nil, e.Nonce, plaintext, e.associatedData())

	canonical := e.CanonicalBytes()
	sig := ed25519.Sign(ed25519.PrivateKey(edPriv), canonical)
	e.Signature = sig
	return e.Marshal(), nil
}

// Open verifies and decrypts one group envelope. expectedGroup and
// expectedEpoch pin the context the envelope must belong to; groupKey is
// the epoch key for that epoch; senderPub resolves the author's long-term
// Ed25519 public key from the membership list (it must fail for unknown
// senders). The author signature is verified unconditionally, including
// when the envelope arrived forwarded from a third party.
func Open(envelope []byte, expectedGroup GroupID, expectedEpoch uint64, groupKey []byte, senderPub func(senderPeerID string) ([]byte, error)) ([]byte, error) {
	e, err := Parse(envelope)
	if err != nil {
		return nil, err
	}
	if e.GroupID != expectedGroup {
		return nil, ErrGroupMismatch
	}
	if e.Epoch != expectedEpoch {
		return nil, ErrEpochMismatch
	}
	if senderPub == nil {
		return nil, fmt.Errorf("group: missing sender key lookup")
	}
	pub, err := senderPub(e.SenderPeerID)
	if err != nil {
		return nil, fmt.Errorf("group: unknown sender %s: %w", e.SenderPeerID, err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("group: sender %s: bad ed25519 public key size", e.SenderPeerID)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), e.CanonicalBytes(), e.Signature) {
		return nil, ErrBadSignature
	}

	mk, err := MsgKey(groupKey, e.GroupID, e.Epoch, e.MsgID)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return nil, fmt.Errorf("group: init aead: %w", err)
	}
	plain, err := aead.Open(nil, e.Nonce, e.Ciphertext, e.associatedData())
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// NewMsgID returns a fresh random 16-byte wire message identifier.
func NewMsgID() ([]byte, error) {
	id := make([]byte, MsgIDSize)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("group: generate message id: %w", err)
	}
	return id, nil
}

// RotateKey prepares the next epoch after an exclusion or departure: it
// returns epoch+1 and a fresh random 32-byte group key. The caller
// persists the key in group_keys and distributes it (GroupKeyDist) only to
// the members that remain; the excluded member never sees it, so messages
// of the new epoch stay private from them (post-compromise security).
func RotateKey(currentEpoch uint64) (uint64, []byte, error) {
	next := currentEpoch + 1
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return 0, nil, fmt.Errorf("group: rotate key: %w", err)
	}
	return next, key, nil
}