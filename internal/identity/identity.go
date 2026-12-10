// Package identity implements the long-term node identity: an Ed25519 key
// pair (the PeerID) plus a static X25519 key pair cryptographically bound
// to the Ed25519 key via an Ed25519 signature over the X25519 public key.
package identity

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// X25519KeySize is the size in bytes of X25519 keys.
const X25519KeySize = 32

var (
	// ErrInvalidEd25519Private is returned for a malformed Ed25519 private key.
	ErrInvalidEd25519Private = errors.New("invalid ed25519 private key")
	// ErrInvalidX25519Private is returned for a malformed X25519 private key.
	ErrInvalidX25519Private = errors.New("invalid x25519 private key")
	// ErrInvalidBinding is returned when the X25519 public key is not signed
	// by the Ed25519 private key (binding signature check failed).
	ErrInvalidBinding = errors.New("x25519 key is not bound to ed25519 key: invalid binding signature")
)

// Identity is the long-term identity of a node.
type Identity struct {
	peerID     string
	edPriv     ed25519.PrivateKey // 64 bytes: seed(32) || public(32)
	xPriv      []byte             // raw 32-byte X25519 seed
	xPub       []byte             // derived 32-byte X25519 public key
	bindingSig []byte             // Ed25519 signature over xPub
}

// Generate creates a fresh identity: a new Ed25519 key pair and a new
// X25519 key pair bound to it by signature Ed25519.Sign(x25519_pub).
func Generate() (*Identity, error) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate x25519 key: %w", err)
	}
	return FromPrivateKeys(edPriv, xPriv.Bytes())
}

// FromPrivateKeys builds an Identity from raw key material. The binding
// signature Ed25519.Sign(x25519_pub) is recomputed and attached; call
// FromPrivateKeysWithBinding to verify a signature produced elsewhere.
func FromPrivateKeys(edPriv ed25519.PrivateKey, xPrivRaw []byte) (*Identity, error) {
	if len(edPriv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidEd25519Private
	}
	if len(xPrivRaw) != X25519KeySize {
		return nil, ErrInvalidX25519Private
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(xPrivRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidX25519Private, err)
	}
	edPub, ok := edPriv.Public().(ed25519.PublicKey)
	if !ok || len(edPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidEd25519Private
	}
	xPub := xPriv.PublicKey().Bytes()
	bindingSig := ed25519.Sign(edPriv, xPub)
	return &Identity{
		peerID:     PeerIDFromEd25519(edPub),
		edPriv:     edPriv,
		xPriv:      append([]byte(nil), xPrivRaw...),
		xPub:       xPub,
		bindingSig: bindingSig,
	}, nil
}

// FromPrivateKeysWithBinding is FromPrivateKeys plus verification of an
// externally provided binding signature: it must equal Ed25519.Sign over
// the derived X25519 public key, otherwise the identity is rejected.
func FromPrivateKeysWithBinding(edPriv ed25519.PrivateKey, xPrivRaw, bindingSig []byte) (*Identity, error) {
	id, err := FromPrivateKeys(edPriv, xPrivRaw)
	if err != nil {
		return nil, err
	}
	edPub, _ := id.edPriv.Public().(ed25519.PublicKey)
	if !ed25519.Verify(edPub, id.xPub, bindingSig) {
		return nil, ErrInvalidBinding
	}
	id.bindingSig = append([]byte(nil), bindingSig...)
	return id, nil
}

// PeerID returns the fingerprint of the Ed25519 public key
// (lowercase hex of SHA-256).
func (id *Identity) PeerID() string { return id.peerID }

// Ed25519Public returns a copy of the Ed25519 public key.
func (id *Identity) Ed25519Public() []byte {
	edPub, _ := id.edPriv.Public().(ed25519.PublicKey)
	return append([]byte(nil), edPub...)
}

// X25519Public returns a copy of the X25519 public key.
func (id *Identity) X25519Public() []byte {
	return append([]byte(nil), id.xPub...)
}

// Ed25519Private returns a copy of the 64-byte Ed25519 private key.
func (id *Identity) Ed25519Private() []byte {
	return append([]byte(nil), id.edPriv...)
}

// X25519Private returns a copy of the raw 32-byte X25519 private seed.
func (id *Identity) X25519Private() []byte {
	return append([]byte(nil), id.xPriv...)
}

// BindingSignature returns a copy of the Ed25519 signature over the
// X25519 public key.
func (id *Identity) BindingSignature() []byte {
	return append([]byte(nil), id.bindingSig...)
}

// PublicKeys is the pair of public keys of one party.
type PublicKeys struct {
	Ed25519 []byte
	X25519  []byte
}

// Validate checks that both keys have the expected sizes.
func (p PublicKeys) Validate() error {
	if len(p.Ed25519) != ed25519.PublicKeySize {
		return fmt.Errorf("ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(p.Ed25519))
	}
	if len(p.X25519) != X25519KeySize {
		return fmt.Errorf("x25519 public key must be %d bytes, got %d", X25519KeySize, len(p.X25519))
	}
	return nil
}

// PublicKeys returns the public key pair of the identity.
func (id *Identity) PublicKeys() PublicKeys {
	return PublicKeys{
		Ed25519: id.Ed25519Public(),
		X25519:  id.X25519Public(),
	}
}

// PeerIDFromEd25519 computes the PeerID: lowercase hex of SHA-256
// over the Ed25519 public key.
func PeerIDFromEd25519(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}
