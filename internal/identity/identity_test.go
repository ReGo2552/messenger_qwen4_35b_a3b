package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestGenerateUniquePeerIDs(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	b, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if a.PeerID() == b.PeerID() {
		t.Fatal("two generated identities have the same PeerID")
	}
}

func TestPeerIDIsSHA256OfEd25519Pub(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	edPub := id.Ed25519Public()
	sum := sha256.Sum256(edPub)
	want := hex.EncodeToString(sum[:])
	if id.PeerID() != want {
		t.Errorf("PeerID = %s, want %s", id.PeerID(), want)
	}
	if got := PeerIDFromEd25519(ed25519.PublicKey(edPub)); got != want {
		t.Errorf("PeerIDFromEd25519 = %s, want %s", got, want)
	}
}

func TestFromPrivateKeysRoundTrip(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	restored, err := FromPrivateKeys(id.Ed25519Private(), id.X25519Private())
	if err != nil {
		t.Fatalf("FromPrivateKeys: %v", err)
	}
	if restored.PeerID() != id.PeerID() {
		t.Errorf("PeerID mismatch: %s != %s", restored.PeerID(), id.PeerID())
	}
	if !bytes.Equal(restored.X25519Public(), id.X25519Public()) {
		t.Error("x25519 public key mismatch")
	}
	if !bytes.Equal(restored.BindingSignature(), id.BindingSignature()) {
		t.Error("binding signature mismatch")
	}
}

func TestBindingSignatureVerifies(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if _, err := FromPrivateKeysWithBinding(id.Ed25519Private(), id.X25519Private(), id.BindingSignature()); err != nil {
		t.Fatalf("FromPrivateKeysWithBinding with valid signature: %v", err)
	}
}

func TestBindingSignatureInvalidRejected(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	// Signature over a different message must not pass the binding check.
	forged := ed25519.Sign(id.Ed25519Private(), []byte("some other message"))
	_, err = FromPrivateKeysWithBinding(id.Ed25519Private(), id.X25519Private(), forged)
	if !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("got %v, want ErrInvalidBinding", err)
	}
}

func TestFromPrivateKeysWrongLengths(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	ed := id.Ed25519Private()
	x := id.X25519Private()

	if _, err := FromPrivateKeys(ed[:len(ed)-1], x); !errors.Is(err, ErrInvalidEd25519Private) {
		t.Errorf("short ed25519 key: got %v, want ErrInvalidEd25519Private", err)
	}
	if _, err := FromPrivateKeys(ed, x[:len(x)-1]); !errors.Is(err, ErrInvalidX25519Private) {
		t.Errorf("short x25519 key: got %v, want ErrInvalidX25519Private", err)
	}
	if _, err := FromPrivateKeys(nil, nil); !errors.Is(err, ErrInvalidEd25519Private) {
		t.Errorf("nil keys: got %v, want ErrInvalidEd25519Private", err)
	}
}

func TestPublicKeysValidate(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := id.PublicKeys().Validate(); err != nil {
		t.Errorf("valid public keys rejected: %v", err)
	}

	bad := PublicKeys{Ed25519: make([]byte, 31), X25519: make([]byte, 32)}
	if err := bad.Validate(); err == nil {
		t.Error("short ed25519 key accepted")
	}
	bad = PublicKeys{Ed25519: make([]byte, 32), X25519: make([]byte, 33)}
	if err := bad.Validate(); err == nil {
		t.Error("long x25519 key accepted")
	}
}

func TestGettersReturnCopies(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// If a getter returned the internal slice, mutating it would change the
	// identity; the checks below fail in that case.
	x := id.X25519Private()
	x[0] ^= 0xFF
	if bytes.Equal(id.X25519Private(), x) {
		t.Fatal("mutating the returned x25519 private key changed the identity")
	}
	ed := id.Ed25519Private()
	ed[0] ^= 0xFF
	if bytes.Equal(id.Ed25519Private(), ed) {
		t.Fatal("mutating the returned ed25519 private key changed the identity")
	}
	sig := id.BindingSignature()
	sig[0] ^= 0xFF
	if bytes.Equal(id.BindingSignature(), sig) {
		t.Fatal("mutating the returned binding signature changed the identity")
	}
	pub := id.X25519Public()
	pub[0] ^= 0xFF
	if bytes.Equal(id.X25519Public(), pub) {
		t.Fatal("mutating the returned x25519 public key changed the identity")
	}
}
