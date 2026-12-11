package group

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

// testPeer generates a fresh identity and derives its peer id the same way
// the identity package does: hex of SHA-256 over the Ed25519 public key.
func testPeer(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:]), priv
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return k
}

func TestGroupIDHexRoundTrip(t *testing.T) {
	id, err := NewGroupID()
	if err != nil {
		t.Fatalf("NewGroupID: %v", err)
	}
	s := id.String()
	if len(s) != 2*GroupIDSize {
		t.Fatalf("hex length = %d, want %d", len(s), 2*GroupIDSize)
	}
	parsed, err := ParseGroupID(s)
	if err != nil {
		t.Fatalf("ParseGroupID: %v", err)
	}
	if parsed != id {
		t.Fatalf("round trip mismatch: %x != %x", parsed, id)
	}
	if _, err := ParseGroupID("deadbeef"); err == nil {
		t.Fatal("expected error for short group id")
	}
	if _, err := ParseGroupID("zz"); err == nil {
		t.Fatal("expected error for non-hex group id")
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	gid, _ := NewGroupID()
	key := randomKey(t)
	senderID, senderPriv := testPeer(t)
	msgID, _ := NewMsgID()
	plaintext := []byte("привет, группа!")

	env, err := Seal(key, gid, 0, senderID, msgID, plaintext, senderPriv)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	senderPubOf := func(peerID string) ([]byte, error) {
		if peerID != senderID {
			return nil, errors.New("unknown member")
		}
		return senderPriv.Public().(ed25519.PublicKey), nil
	}
	got, err := Open(env, gid, 0, key, senderPubOf)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: %q", got)
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	gid, _ := NewGroupID()
	key := randomKey(t)
	senderID, senderPriv := testPeer(t)
	msgID, _ := NewMsgID()
	plaintext := []byte("secret group body")

	env, err := Seal(key, gid, 0, senderID, msgID, plaintext, senderPriv)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	// Lenient lookup: every peer id resolves to the real author's key, so
	// tampering with the sender field is caught by the signature check
	// itself (the signature binds sender_peer_id through the context).
	senderPub := func(string) ([]byte, error) {
		return senderPriv.Public().(ed25519.PublicKey), nil
	}

	tamper := func(mutate func(e *Envelope)) []byte {
		e, err := Parse(env)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		mutate(e)
		return e.Marshal()
	}

	cases := []struct {
		name     string
		env      []byte
		expected GroupID
		epoch    uint64
		wantErr  error
	}{
		{
			name: "tampered sender_peer_id",
			env: tamper(func(e *Envelope) {
				e.SenderPeerID = "someone-else"
			}),
			expected: gid,
			wantErr:  ErrBadSignature,
		},
		{
			name: "tampered group_id",
			env: tamper(func(e *Envelope) {
				e.GroupID[0] ^= 0xff
			}),
			expected: gid,
			wantErr:  ErrGroupMismatch,
		},
		{
			name: "tampered epoch",
			env: tamper(func(e *Envelope) {
				e.Epoch = 7
			}),
			expected: gid,
			epoch:    0,
			wantErr:  ErrEpochMismatch,
		},
		{
			name: "tampered ciphertext",
			env: tamper(func(e *Envelope) {
				e.Ciphertext[0] ^= 0x01
			}),
			expected: gid,
			wantErr:  ErrBadSignature,
		},
		{
			name:     "tampered msg_id",
			env:      tamper(func(e *Envelope) { e.MsgID[0] ^= 0x01 }),
			expected: gid,
			wantErr:  ErrBadSignature,
		},
		{
			name:     "truncated below minimum",
			env:      env[:20],
			expected: gid,
			wantErr:  ErrBadEnvelope,
		},
		{
			name:     "truncated signature",
			env:      env[:len(env)-10],
			expected: gid,
			wantErr:  ErrBadSignature,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Open(tc.env, tc.expected, tc.epoch, key, senderPub)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Open err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Unknown sender: the membership lookup fails, message rejected.
	_, err = Open(env, gid, 0, key, func(string) ([]byte, error) {
		return nil, errors.New("not a member")
	})
	if err == nil {
		t.Fatal("expected error for unknown sender")
	}
}

func TestOpenRejectsForeignSignature(t *testing.T) {
	gid, _ := NewGroupID()
	key := randomKey(t)
	aliceID, alicePriv := testPeer(t)
	bobID, bobPriv := testPeer(t)
	msgID, _ := NewMsgID()
	plaintext := []byte("from alice")

	// Alice seals her message...
	env, err := Seal(key, gid, 0, aliceID, msgID, plaintext, alicePriv)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	// ...Bob rewraps it claiming authorship. The envelope context is part
	// of the signature, so Bob cannot simply reuse Alice's signature; the
	// meaningful attacks are re-signing under a different key and signing
	// with a key that is not a member at all, both checked below.

	// The membership list contains both members; the original envelope
	// verifies fine for the real author.
	members := map[string]ed25519.PublicKey{
		aliceID: alicePriv.Public().(ed25519.PublicKey),
		bobID:   bobPriv.Public().(ed25519.PublicKey),
	}
	pubOf := func(peerID string) ([]byte, error) {
		pub, ok := members[peerID]
		if !ok {
			return nil, errors.New("unknown member")
		}
		return pub, nil
	}
	if _, err := Open(env, gid, 0, key, pubOf); err != nil {
		t.Fatalf("Open original: %v", err)
	}

	// Attack 1: Bob signs the canonical bytes of Alice's envelope with
	// his own key while the envelope still claims Alice as author.
	e2, err := Parse(env)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	e2.Signature = ed25519.Sign(bobPriv, e2.CanonicalBytes())
	if _, err := Open(e2.Marshal(), gid, 0, key, pubOf); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Open forged (Bob signed, claims Alice): err = %v, want %v", err, ErrBadSignature)
	}

	// Attack 2: a signature by a key that is not a member at all.
	_, malloryPriv, _ := ed25519.GenerateKey(nil)
	e3, err := Parse(env)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	e3.Signature = ed25519.Sign(malloryPriv, e3.CanonicalBytes())
	if _, err := Open(e3.Marshal(), gid, 0, key, pubOf); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Open forged (mallory): err = %v, want %v", err, ErrBadSignature)
	}
}

func TestEpochRotationExclusion(t *testing.T) {
	gid, _ := NewGroupID()
	aliceID, alicePriv := testPeer(t)
	bobID, bobPriv := testPeer(t) // to be excluded
	carolID, carolPriv := testPeer(t)

	key1 := randomKey(t)
	epoch1 := uint64(1)

	pubOf := func(ids map[string]ed25519.PrivateKey) func(string) ([]byte, error) {
		return func(peerID string) ([]byte, error) {
			priv, ok := ids[peerID]
			if !ok {
				return nil, errors.New("unknown member")
			}
			return priv.Public().(ed25519.PublicKey), nil
		}
	}

	// Message of epoch 1 from Alice.
	msgID1, _ := NewMsgID()
	env1, err := Seal(key1, gid, epoch1, aliceID, msgID1, []byte("epoch one"), alicePriv)
	if err != nil {
		t.Fatalf("Seal epoch1: %v", err)
	}

	// Bob is excluded: rotate to epoch 2, distribute only to alice+carol.
	nextEpoch, key2, err := RotateKey(epoch1)
	if err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if nextEpoch != epoch1+1 {
		t.Fatalf("next epoch = %d, want %d", nextEpoch, epoch1+1)
	}
	if len(key2) != KeySize || bytes.Equal(key1, key2) {
		t.Fatal("rotated key must be fresh 32 bytes")
	}

	msgID2, _ := NewMsgID()
	env2, err := Seal(key2, gid, nextEpoch, carolID, msgID2, []byte("epoch two"), carolPriv)
	if err != nil {
		t.Fatalf("Seal epoch2: %v", err)
	}

	remaining := map[string]ed25519.PrivateKey{aliceID: alicePriv, carolID: carolPriv}
	// Remaining members hold both epoch keys: they decrypt both epochs.
	for _, tc := range []struct {
		env   []byte
		epoch uint64
		key   []byte
	}{
		{env1, epoch1, key1},
		{env2, nextEpoch, key2},
	} {
		if _, err := Open(tc.env, gid, tc.epoch, tc.key, pubOf(remaining)); err != nil {
			t.Fatalf("remaining member Open epoch %d: %v", tc.epoch, err)
		}
	}

	// Excluded Bob keeps only key1: he still decrypts late epoch-1
	// messages but NEVER the epoch-2 message.
	bobKeys := map[string]ed25519.PrivateKey{aliceID: alicePriv, bobID: bobPriv, carolID: carolPriv}
	if _, err := Open(env1, gid, epoch1, key1, pubOf(bobKeys)); err != nil {
		t.Fatalf("Bob Open epoch1 (late): %v", err)
	}
	if _, err := Open(env2, gid, nextEpoch, key1, pubOf(bobKeys)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Bob Open epoch2 with old key: err = %v, want %v", err, ErrDecrypt)
	}
	// Bob cannot even pretend the epoch-2 envelope belongs to epoch 1:
	// the envelope's own epoch field is checked first.
	if _, err := Open(env2, gid, epoch1, key1, pubOf(bobKeys)); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("Bob Open epoch2 as epoch1: err = %v, want %v", err, ErrEpochMismatch)
	}
}

func TestMsgKeyDerivationIsContextBound(t *testing.T) {
	gid, _ := NewGroupID()
	key := randomKey(t)
	msgID, _ := NewMsgID()

	k, err := MsgKey(key, gid, 1, msgID)
	if err != nil {
		t.Fatalf("MsgKey: %v", err)
	}
	same, _ := MsgKey(key, gid, 1, msgID)
	if !bytes.Equal(k, same) {
		t.Fatal("MsgKey not deterministic")
	}
	otherEpoch, _ := MsgKey(key, gid, 2, msgID)
	if bytes.Equal(k, otherEpoch) {
		t.Fatal("MsgKey must depend on epoch")
	}
	otherMsgID := make([]byte, MsgIDSize)
	copy(otherMsgID, msgID)
	otherMsgID[0] ^= 1
	otherMsg, err := MsgKey(key, gid, 1, otherMsgID)
	if err != nil {
		t.Fatalf("MsgKey other msg: %v", err)
	}
	if bytes.Equal(k, otherMsg) {
		t.Fatal("MsgKey must depend on msg_id")
	}
	otherGroup, _ := NewGroupID()
	otherGroupKey, _ := MsgKey(key, otherGroup, 1, msgID)
	if bytes.Equal(k, otherGroupKey) {
		t.Fatal("MsgKey must depend on group id")
	}
	if _, err := MsgKey(make([]byte, 16), gid, 1, msgID); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("MsgKey short key: err = %v, want %v", err, ErrInvalidKey)
	}
	if _, err := MsgKey(key, gid, 1, make([]byte, 8)); !errors.Is(err, ErrInvalidMsgID) {
		t.Fatalf("MsgKey short msg id: err = %v, want %v", err, ErrInvalidMsgID)
	}
}

func TestControlMessagesRoundTrip(t *testing.T) {
	gid, _ := NewGroupID()
	key := randomKey(t)
	// Member PeerIDs must be the identity binding of the Ed25519 keys
	// (Validate enforces PeerID == PeerIDFromEd25519(Ed25519Pub)).
	peerA, privA := testPeer(t)
	peerB, privB := testPeer(t)
	members := []Member{
		{PeerID: peerA, Ed25519Pub: testEdPub(t, privA), X25519Pub: make([]byte, 32), Addr: "10.0.0.1:8472"},
		{PeerID: peerB, Ed25519Pub: testEdPub(t, privB), X25519Pub: bytes.Repeat([]byte{3}, 32), Addr: ""},
	}

	inv := GroupInvite{GroupID: gid, Epoch: 3, Creator: peerA, Name: "команда", Members: members, GroupKey: key}
	data, err := inv.Marshal()
	if err != nil {
		t.Fatalf("invite Marshal: %v", err)
	}
	parsed, err := ParseInvite(data)
	if err != nil {
		t.Fatalf("ParseInvite: %v", err)
	}
	if parsed.GroupID != gid || parsed.Epoch != 3 || parsed.Name != "команда" ||
		parsed.Creator != peerA ||
		!bytes.Equal(parsed.GroupKey, key) || len(parsed.Members) != 2 ||
		parsed.Members[0].PeerID != peerA || parsed.Members[1].Addr != "" {
		t.Fatalf("invite round trip mismatch: %+v", parsed)
	}

	dist := GroupKeyDist{GroupID: gid, Epoch: 4, Members: members[:1], GroupKey: randomKey(t)}
	ddata, err := dist.Marshal()
	if err != nil {
		t.Fatalf("keydist Marshal: %v", err)
	}
	pdist, err := ParseKeyDist(ddata)
	if err != nil {
		t.Fatalf("ParseKeyDist: %v", err)
	}
	if pdist.GroupID != gid || pdist.Epoch != 4 || len(pdist.Members) != 1 {
		t.Fatalf("keydist round trip mismatch: %+v", pdist)
	}

	// Type confusion: an invite payload must not parse as key distribution
	// and vice versa.
	if _, err := ParseKeyDist(data); err == nil {
		t.Fatal("expected type mismatch error")
	}
	if _, err := ParseInvite(ddata); err == nil {
		t.Fatal("expected type mismatch error")
	}
	// Truncated and empty payloads.
	if _, err := ParseInvite(data[:len(data)-1]); err == nil {
		t.Fatal("expected error for truncated invite")
	}
	if _, err := ParseInvite(nil); err == nil {
		t.Fatal("expected error for empty payload")
	}
	// Invalid member (short ed25519 key) is rejected at marshal time.
	bad := GroupInvite{GroupID: gid, Epoch: 1, Members: []Member{{PeerID: "x"}}, GroupKey: key}
	if _, err := bad.Marshal(); err == nil {
		t.Fatal("expected error for invalid member")
	}
	// Wrong key size rejected.
	badKey := GroupKeyDist{GroupID: gid, Epoch: 1, Members: members, GroupKey: make([]byte, 16)}
	if _, err := badKey.Marshal(); err == nil {
		t.Fatal("expected error for short group key")
	}
}

// testEdPub returns the Ed25519 public key of a test identity as bytes.
func testEdPub(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	return priv.Public().(ed25519.PublicKey)
}

// TestMemberValidatePeerIDBinding checks that a member whose PeerID does
// not match the PeerID derived from its Ed25519 key is rejected, so control
// messages cannot smuggle a foreign key under another peer's id.
func TestMemberValidatePeerIDBinding(t *testing.T) {
	peerID, priv := testPeer(t)
	good := Member{
		PeerID:     peerID,
		Ed25519Pub: testEdPub(t, priv),
		X25519Pub:  make([]byte, 32),
		Addr:       "10.0.0.1:1",
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid member rejected: %v", err)
	}

	// Same key, foreign PeerID.
	mismatch := good
	mismatch.PeerID = "deadbeef"
	if err := mismatch.Validate(); !errors.Is(err, ErrPeerIDMismatch) {
		t.Fatalf("Validate mismatch err = %v, want %v", err, ErrPeerIDMismatch)
	}

	// Foreign key under a valid-looking PeerID: the derived id no longer
	// matches, so it must be rejected too.
	_, otherPriv := testPeer(t)
	swapped := good
	swapped.Ed25519Pub = testEdPub(t, otherPriv)
	if err := swapped.Validate(); !errors.Is(err, ErrPeerIDMismatch) {
		t.Fatalf("Validate swapped key err = %v, want %v", err, ErrPeerIDMismatch)
	}

	// The binding is enforced on the wire as well: an invite carrying the
	// mismatched member fails to marshal.
	badInv := GroupInvite{GroupID: [GroupIDSize]byte{}, Epoch: 0, Members: []Member{mismatch}, GroupKey: randomKey(t)}
	if _, err := badInv.Marshal(); !errors.Is(err, ErrPeerIDMismatch) {
		t.Fatalf("Marshal mismatched member err = %v, want %v", err, ErrPeerIDMismatch)
	}
}