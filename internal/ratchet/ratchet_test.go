package ratchet

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"
)

var testCtx = []byte("test-context")

// newPair returns two parties with A guaranteed to be the initiator
// (lexicographically smaller static public key).
func newPair(t *testing.T) (aPriv, aPub, bPriv, bPub []byte) {
	t.Helper()
	kA, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key A: %v", err)
	}
	kB, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key B: %v", err)
	}
	if bytes.Compare(kA.PublicKey().Bytes(), kB.PublicKey().Bytes()) < 0 {
		return kA.Bytes(), kA.PublicKey().Bytes(), kB.Bytes(), kB.PublicKey().Bytes()
	}
	return kB.Bytes(), kB.PublicKey().Bytes(), kA.Bytes(), kA.PublicKey().Bytes()
}

func mustNew(t *testing.T, priv, pub, theirPub []byte) *State {
	t.Helper()
	s, err := New(priv, pub, theirPub)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func seal(t *testing.T, s *State, msg string) (Header, []byte) {
	t.Helper()
	hdr, payload, err := s.Seal(testCtx, []byte(msg))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return hdr, payload
}

func open(t *testing.T, s *State, priv []byte, hdr Header, payload []byte, sk SkippedKeys) string {
	t.Helper()
	pt, err := s.Open(priv, hdr, testCtx, payload, sk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return string(pt)
}

func TestRolesAndRootKeyAgreement(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)

	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)

	if a.Role() != RoleInitiator {
		t.Errorf("A should be the initiator")
	}
	if b.Role() != RoleResponder {
		t.Errorf("B should be the responder")
	}
	if !a.InitializedForSending() {
		t.Errorf("initiator must have a sending chain right after New")
	}
	if b.InitializedForSending() {
		t.Errorf("responder must not have a sending chain before the first message")
	}

	// The root keys must agree deterministically on both sides.
	rootA, err := InitRootKey(privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}
	rootB, err := InitRootKey(privB, pubB, pubA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rootA, rootB) {
		t.Errorf("initial root keys differ")
	}
}

func TestResponderCannotSealBeforeFirstMessage(t *testing.T) {
	_, pubA, privB, pubB := newPair(t)
	b := mustNew(t, privB, pubB, pubA)

	_, _, err := b.Seal(testCtx, []byte("too early"))
	if !errors.Is(err, ErrNotInitialized) {
		t.Errorf("expected ErrNotInitialized, got %v", err)
	}
}

func TestTwoWayExchange(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skA := NewInMemorySkippedKeys()
	skB := NewInMemorySkippedKeys()

	// A -> B (first message bootstraps B's session).
	h1, p1 := seal(t, a, "hello from A")
	if got := open(t, b, privB, h1, p1, skB); got != "hello from A" {
		t.Errorf("B got %q", got)
	}

	// B -> A (direction change: B's first ratchet step).
	h2, p2 := seal(t, b, "hi from B")
	if got := open(t, a, privA, h2, p2, skA); got != "hi from B" {
		t.Errorf("A got %q", got)
	}

	// More messages in both directions, alternating chains.
	for i := 0; i < 5; i++ {
		msg := "A" + string(rune('0'+i))
		h, p := seal(t, a, msg)
		if got := open(t, b, privB, h, p, skB); got != msg {
			t.Errorf("round %d: B got %q, want %q", i, got, msg)
		}
		msg = "B" + string(rune('0'+i))
		h, p = seal(t, b, msg)
		if got := open(t, a, privA, h, p, skA); got != msg {
			t.Errorf("round %d: A got %q, want %q", i, got, msg)
		}
	}
}

func TestOutOfOrderDelivery(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skB := NewInMemorySkippedKeys()

	// B ratchets on the first message so the receiving chain exists.
	h0, p0 := seal(t, a, "m0")
	open(t, b, privB, h0, p0, skB)

	// A sends three more messages; B receives them out of order.
	h1, p1 := seal(t, a, "m1")
	h2, p2 := seal(t, a, "m2")
	h3, p3 := seal(t, a, "m3")

	if got := open(t, b, privB, h3, p3, skB); got != "m3" {
		t.Errorf("B got %q, want m3", got)
	}
	if skB.Len() != 2 {
		t.Errorf("expected 2 skipped keys stored, got %d", skB.Len())
	}
	if got := open(t, b, privB, h1, p1, skB); got != "m1" {
		t.Errorf("B got %q, want m1", got)
	}
	if got := open(t, b, privB, h2, p2, skB); got != "m2" {
		t.Errorf("B got %q, want m2", got)
	}
	if skB.Len() != 0 {
		t.Errorf("skipped keys must be deleted after use, %d left", skB.Len())
	}
}

func TestOldChainMessageAfterRatchet(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skA := NewInMemorySkippedKeys()
	skB := NewInMemorySkippedKeys()

	// A sends m1 and m2 on its first chain; B only receives m1.
	h1, p1 := seal(t, a, "m1")
	h2, p2 := seal(t, a, "m2")
	open(t, b, privB, h1, p1, skB)

	// B replies; A receives the reply and ratchets to a new chain.
	hb, pb := seal(t, b, "reply")
	open(t, a, privA, hb, pb, skA)

	// A sends on the new chain; B ratchets again (old chain keys stored).
	h3, p3 := seal(t, a, "m3-new-chain")
	open(t, b, privB, h3, p3, skB)

	// The late m2 from the old chain must still open via its skipped key.
	if got := open(t, b, privB, h2, p2, skB); got != "m2" {
		t.Errorf("late old-chain message: got %q, want m2", got)
	}
}

func TestReplayRejected(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skB := NewInMemorySkippedKeys()

	h1, p1 := seal(t, a, "m1")
	open(t, b, privB, h1, p1, skB)

	// Replaying m1 must be rejected (number already consumed).
	if _, err := b.Open(privB, h1, testCtx, p1, skB); !errors.Is(err, ErrTooOld) {
		t.Errorf("expected ErrTooOld on replay, got %v", err)
	}
}

func TestMaxSkipEnforced(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skB := NewInMemorySkippedKeys()

	h0, p0 := seal(t, a, "m0")
	open(t, b, privB, h0, p0, skB)

	// Seal MaxSkip+2 more messages; delivering the last one first requires
	// skipping MaxSkip+1 keys, which exceeds the hard limit.
	var firstGap Header
	var firstGapPayload []byte
	var last Header
	var lastPayload []byte
	for i := 0; i <= MaxSkip+1; i++ {
		h, p := seal(t, a, "gap")
		if i == 0 {
			firstGap, firstGapPayload = h, p
		}
		last, lastPayload = h, p
	}
	if _, err := b.Open(privB, last, testCtx, lastPayload, skB); !errors.Is(err, ErrMaxSkipExceeded) {
		t.Errorf("expected ErrMaxSkipExceeded, got %v", err)
	}
	if skB.Len() != 0 {
		t.Errorf("rejected message must not store skipped keys, %d stored", skB.Len())
	}
	// The state must be untouched: the message right after m0 still opens.
	if got := open(t, b, privB, firstGap, firstGapPayload, skB); got != "gap" {
		t.Errorf("state was corrupted by the rejected message: got %q", got)
	}
}

func TestTamperedPayloadRejectedAndStateUnchanged(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skB := NewInMemorySkippedKeys()

	h1, p1 := seal(t, a, "m1")
	open(t, b, privB, h1, p1, skB)

	// Flip a ciphertext byte.
	tampered := append([]byte(nil), p1...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := b.Open(privB, h1, testCtx, tampered, skB); err == nil {
		t.Errorf("tampered payload must be rejected")
	}

	// The next in-order message must still open.
	h2, p2 := seal(t, a, "m2")
	if got := open(t, b, privB, h2, p2, skB); got != "m2" {
		t.Errorf("got %q, want m2", got)
	}
}

func TestForgedRatchetHeaderDoesNotAdvanceState(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skB := NewInMemorySkippedKeys()

	h1, p1 := seal(t, a, "m1")
	open(t, b, privB, h1, p1, skB)

	recvBefore := b.recvNumber
	rootBefore := append([]byte(nil), b.rootKey...)

	// A forged header with a brand-new ratchet public key must trigger a
	// speculative ratchet that fails authentication and leaves the state.
	forged := Header{
		RatchetPub: bytes.Repeat([]byte{0xAB}, KeySize),
		MsgNum:     1,
	}
	if _, err := b.Open(privB, forged, testCtx, p1, skB); err == nil {
		t.Errorf("forged header must be rejected")
	}
	if b.recvNumber != recvBefore || !bytes.Equal(b.rootKey, rootBefore) {
		t.Errorf("state advanced despite failed authentication")
	}
	if skB.Len() != 0 {
		t.Errorf("failed open must not persist skipped keys, %d stored", skB.Len())
	}
}

func TestSerializationRoundTripMidConversation(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skA := NewInMemorySkippedKeys()
	skB := NewInMemorySkippedKeys()

	h1, p1 := seal(t, a, "m1")
	open(t, b, privB, h1, p1, skB)
	h2, p2 := seal(t, b, "m2")
	open(t, a, privA, h2, p2, skA)

	// Serialize both states (as the node would on shutdown) and restore.
	a2, err := UnmarshalState(MarshalState(a))
	if err != nil {
		t.Fatalf("unmarshal A: %v", err)
	}
	b2, err := UnmarshalState(MarshalState(b))
	if err != nil {
		t.Fatalf("unmarshal B: %v", err)
	}

	// The conversation must continue seamlessly.
	h3, p3 := seal(t, a2, "m3-after-restart")
	if got := open(t, b2, privB, h3, p3, skB); got != "m3-after-restart" {
		t.Errorf("got %q", got)
	}
	h4, p4 := seal(t, b2, "m4-after-restart")
	if got := open(t, a2, privA, h4, p4, skA); got != "m4-after-restart" {
		t.Errorf("got %q", got)
	}
}

// TestPrevChainLenBoundsSkippedKeys is the regression test for the PN
// defect: ratchetStep used to store a speculative MaxSkip-wide window of
// keys of the old receiving chain at every DH ratchet step, bloating the
// skipped-key store with ~1000 rows per step even though only a handful of
// keys could ever arrive late. The header's PrevChainLen (PN) tells the
// receiver exactly how many old chain messages are still possible, and
// ratchetStep must store exactly those keys — no more, no less.
func TestPrevChainLenBoundsSkippedKeys(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skA := NewInMemorySkippedKeys()
	skB := NewInMemorySkippedKeys()

	// Bootstrap: A -> B.
	h, p := seal(t, a, "m0")
	open(t, b, privB, h, p, skB)

	// Ten strict alternations: every side receives the peer's message before
	// the next ratchet, so PN always equals the receiver's recvNumber and no
	// key may ever be skipped.
	for i := 0; i < 10; i++ {
		msg := "b" + string(rune('0'+i))
		hb, pb := seal(t, b, msg)
		if got := open(t, a, privA, hb, pb, skA); got != msg {
			t.Fatalf("round %d: A got %q, want %q", i, got, msg)
		}
		msg = "a" + string(rune('0'+i))
		ha, pa := seal(t, a, msg)
		if got := open(t, b, privB, ha, pa, skB); got != msg {
			t.Fatalf("round %d: B got %q, want %q", i, got, msg)
		}
	}
	if skA.Len() != 0 || skB.Len() != 0 {
		t.Errorf("strict alternation skipped keys: A=%d B=%d, want 0 and 0", skA.Len(), skB.Len())
	}

	// A genuine gap: A sends two messages and B receives only the first;
	// gap2 is still in flight when B ratchets below.
	hGap1, pGap1 := seal(t, a, "gap1")
	hGap2, pGap2 := seal(t, a, "gap2")
	if got := open(t, b, privB, hGap1, pGap1, skB); got != "gap1" {
		t.Fatalf("B got %q, want gap1", got)
	}

	// B replies; A receives the reply and ratchets. A has no in-flight
	// message on its old chain, so nothing may be stored.
	hb, pb := seal(t, b, "breply")
	if got := open(t, a, privA, hb, pb, skA); got != "breply" {
		t.Fatalf("A got %q, want breply", got)
	}
	if skA.Len() != 0 {
		t.Errorf("A stored %d skipped keys with no gap, want 0", skA.Len())
	}

	// A sends on the new chain; B ratchets past the old chain. PN must store
	// exactly the one key of gap2 — not a MaxSkip window.
	hn, pn := seal(t, a, "next")
	if got := open(t, b, privB, hn, pn, skB); got != "next" {
		t.Fatalf("B got %q, want next", got)
	}
	if skB.Len() != 1 {
		t.Errorf("B stored %d skipped keys for the one in-flight message, want 1", skB.Len())
	}

	// The late gap2 must still open through its stored key, and the store
	// must be empty afterwards.
	if got := open(t, b, privB, hGap2, pGap2, skB); got != "gap2" {
		t.Errorf("late old-chain message: got %q, want gap2", got)
	}
	if skB.Len() != 0 {
		t.Errorf("skipped keys must be deleted after use, %d left", skB.Len())
	}
}

func TestInitRootKeyIsSymmetricAndOrdered(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)

	// Both orderings of the same keys yield the same root key.
	r1, err := InitRootKey(privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := InitRootKey(privB, pubB, pubA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r1, r2) {
		t.Errorf("root keys differ for the same key pair")
	}

	// Wrong key sizes are rejected.
	if _, err := InitRootKey(privA[:31], pubA, pubB); !errors.Is(err, ErrInvalidKeySize) {
		t.Errorf("expected ErrInvalidKeySize, got %v", err)
	}
}
