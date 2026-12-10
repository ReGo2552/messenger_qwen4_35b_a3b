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
	// The symmetric bootstrap initializes BOTH sides for sending and
	// receiving right away: either side may seal the first message.
	for name, s := range map[string]*State{"A": a, "B": b} {
		if !s.InitializedForSending() {
			t.Errorf("%s must have a sending chain right after New", name)
		}
		if s.recvChainKey == nil {
			t.Errorf("%s must have a receiving chain right after New", name)
		}
		if s.receivedAny {
			t.Errorf("%s must not have received anything yet", name)
		}
	}

	// The root keys must agree deterministically on both sides, and the
	// role decides the direction of the pre-derived chains: the low side
	// sends on chainLowToHigh, the high side on chainHighToLow.
	rootA, lowA, highA, err := InitSessionKeys(privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}
	rootB, lowB, highB, err := InitSessionKeys(privB, pubB, pubA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rootA, rootB) {
		t.Errorf("initial root keys differ")
	}
	if !bytes.Equal(lowA, lowB) || !bytes.Equal(highA, highB) {
		t.Errorf("initial chain keys differ between the two derivations")
	}
	if !bytes.Equal(a.sendChainKey, lowA) || !bytes.Equal(a.recvChainKey, highA) {
		t.Errorf("initiator chains are on the wrong direction")
	}
	if !bytes.Equal(b.sendChainKey, highB) || !bytes.Equal(b.recvChainKey, lowB) {
		t.Errorf("responder chains are on the wrong direction")
	}
	// The local ratchet public key starts as our own static key, the
	// remote one as the peer's; no ephemeral exists yet.
	if !bytes.Equal(a.ratchetPublic, pubA) || !bytes.Equal(a.remoteRatchet, pubB) {
		t.Errorf("A ratchet endpoints wrong: pub=% x remote=% x", a.ratchetPublic, a.remoteRatchet)
	}
	if len(a.ratchetPrivate) != 0 || len(b.ratchetPrivate) != 0 {
		t.Errorf("no ephemeral ratchet key may exist before the first rotation")
	}
}

// TestEitherSideCanSealFirstMessage is the regression test for the
// RoleResponder first-message defect: before the symmetric bootstrap only
// the initiator could seal, and the responder failed with
// ErrNotInitialized before its first receive. Now BOTH directions may open
// the conversation, and the pre-rotation headers carry the sender's static
// key so the receiver needs no ratchet step to open them.
func TestEitherSideCanSealFirstMessage(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skA := NewInMemorySkippedKeys()
	skB := NewInMemorySkippedKeys()

	// The HIGH side (B) seals the first message.
	h1, p1 := seal(t, b, "first from B")
	if !bytes.Equal(h1.RatchetPub, pubB) {
		t.Errorf("pre-rotation header must carry B's static key, got % x", h1.RatchetPub)
	}
	if h1.PrevChainLen != 0 {
		t.Errorf("pre-rotation PN = %d, want 0", h1.PrevChainLen)
	}
	// The LOW side opens it on its current chain — no ratchet step.
	if got := open(t, a, privA, h1, p1, skA); got != "first from B" {
		t.Fatalf("A got %q, want %q", got, "first from B")
	}
	if !a.receivedAny {
		t.Errorf("A must record that it received a message")
	}

	// The LOW side replies on its own pre-derived chain; again no step.
	h2, p2 := seal(t, a, "reply from A")
	if !bytes.Equal(h2.RatchetPub, pubA) {
		t.Errorf("pre-rotation header must carry A's static key, got % x", h2.RatchetPub)
	}
	if got := open(t, b, privB, h2, p2, skB); got != "reply from A" {
		t.Fatalf("B got %q, want %q", got, "reply from A")
	}
}

// TestSimultaneousFirstSends covers the startup race the design must
// survive: both parties create their state and seal their first message
// before either has received anything. The messages travel on the two
// pre-derived chains and open on the peer's current chain without a step;
// the conversation then continues through the sender-initiated rotation.
func TestSimultaneousFirstSends(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skA := NewInMemorySkippedKeys()
	skB := NewInMemorySkippedKeys()

	// Both sides seal independently, offline from each other.
	hA, pA := seal(t, a, "A first")
	hB, pB := seal(t, b, "B first")

	// Delivery in either order must work.
	if got := open(t, b, privB, hA, pA, skB); got != "A first" {
		t.Fatalf("B got %q, want %q", got, "A first")
	}
	if got := open(t, a, privA, hB, pB, skA); got != "B first" {
		t.Fatalf("A got %q, want %q", got, "B first")
	}

	// The conversation continues: the low side's next send performs the
	// sender-initiated rotation; the high side mirrors it with its static
	// private key inside its ratchet step.
	if err := a.RotateRatchet(); err != nil {
		t.Fatalf("RotateRatchet: %v", err)
	}
	h3, p3 := seal(t, a, "A after rotation")
	if bytes.Equal(h3.RatchetPub, pubA) {
		t.Errorf("rotated header must carry a fresh ephemeral key, not the static one")
	}
	if h3.PrevChainLen != 1 {
		t.Errorf("PN = %d, want 1 (the one pre-rotation message)", h3.PrevChainLen)
	}
	if got := open(t, b, privB, h3, p3, skB); got != "A after rotation" {
		t.Fatalf("B got %q, want %q", got, "A after rotation")
	}
	h4, p4 := seal(t, b, "B reply")
	if got := open(t, a, privA, h4, p4, skA); got != "B reply" {
		t.Fatalf("A got %q, want %q", got, "B reply")
	}
}

// TestRotateRatchetGates verifies the conditions of the single
// sender-initiated rotation: it is a no-op before the first message was
// received (the chain switch waits until the session is confirmed
// bidirectional), and it is a no-op for the high side forever (exactly one
// side rotates explicitly).
func TestRotateRatchetGates(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)

	// Fresh initiator: rotation before any receive is a no-op.
	a := mustNew(t, privA, pubA, pubB)
	sendKeyBefore := append([]byte(nil), a.sendChainKey...)
	if err := a.RotateRatchet(); err != nil {
		t.Fatalf("RotateRatchet: %v", err)
	}
	if !bytes.Equal(a.sendChainKey, sendKeyBefore) || len(a.ratchetPrivate) != 0 {
		t.Errorf("RotateRatchet must be a no-op before the first receive")
	}

	// The high side never rotates explicitly, even after receiving.
	b := mustNew(t, privB, pubB, pubA)
	skA := NewInMemorySkippedKeys()
	skB := NewInMemorySkippedKeys()
	h, p := seal(t, a, "trigger")
	if _, err := b.Open(privB, h, testCtx, p, skB); err != nil {
		t.Fatalf("Open: %v", err)
	}
	sendKeyB := append([]byte(nil), b.sendChainKey...)
	if err := b.RotateRatchet(); err != nil {
		t.Fatalf("RotateRatchet: %v", err)
	}
	if !bytes.Equal(b.sendChainKey, sendKeyB) || len(b.ratchetPrivate) != 0 {
		t.Errorf("the high side must never rotate explicitly")
	}

	// After receiving, the low side's rotation takes effect exactly once:
	// a second call is a no-op (ratchetPrivate is set, later rotations go
	// through the standard receive-triggered ratchetStep).
	h2, p2 := seal(t, b, "from B to A")
	if _, err := a.Open(privA, h2, testCtx, p2, skA); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := a.RotateRatchet(); err != nil {
		t.Fatalf("RotateRatchet: %v", err)
	}
	if len(a.ratchetPrivate) == 0 || bytes.Equal(a.ratchetPublic, pubA) {
		t.Fatalf("rotation must install a fresh ephemeral key pair")
	}
	ephPub := append([]byte(nil), a.ratchetPublic...)
	if err := a.RotateRatchet(); err != nil {
		t.Fatalf("RotateRatchet (second): %v", err)
	}
	if !bytes.Equal(a.ratchetPublic, ephPub) {
		t.Errorf("a second RotateRatchet must be a no-op")
	}
}

func TestTwoWayExchange(t *testing.T) {
	privA, pubA, privB, pubB := newPair(t)
	a := mustNew(t, privA, pubA, pubB)
	b := mustNew(t, privB, pubB, pubA)
	skA := NewInMemorySkippedKeys()
	skB := NewInMemorySkippedKeys()

	// A -> B: the first message opens on B's pre-derived chain, no step.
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

	// First message on the initial chain: A -> B.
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

	// The full session derivation is symmetric too, and the three secrets
	// are domain-separated (distinct HKDF labels → distinct values).
	rootA, lowA, highA, err := InitSessionKeys(privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}
	rootB, lowB, highB, err := InitSessionKeys(privB, pubB, pubA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rootA, rootB) || !bytes.Equal(lowA, lowB) || !bytes.Equal(highA, highB) {
		t.Errorf("session keys differ for the same key pair")
	}
	if bytes.Equal(rootA, lowA) || bytes.Equal(rootA, highA) || bytes.Equal(lowA, highA) {
		t.Errorf("session keys must be domain-separated")
	}

	// Wrong key sizes are rejected.
	if _, err := InitRootKey(privA[:31], pubA, pubB); !errors.Is(err, ErrInvalidKeySize) {
		t.Errorf("expected ErrInvalidKeySize, got %v", err)
	}
	if _, _, _, err := InitSessionKeys(privA, pubA, pubB[:31]); !errors.Is(err, ErrInvalidKeySize) {
		t.Errorf("expected ErrInvalidKeySize, got %v", err)
	}
}
