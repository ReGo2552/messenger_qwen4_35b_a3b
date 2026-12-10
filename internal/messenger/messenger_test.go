package messenger

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"testing"

	"p2pchat/internal/identity"
	"p2pchat/internal/ratchet"
	"p2pchat/internal/store"
)

// testNet is a deterministic in-memory wire: Senders enqueue envelopes for
// the recipient; tests decide when (and whether) they are delivered. This
// models online delivery, offline queuing and re-delivery explicitly.
//
// Queue naming follows the recipient: envelopes mA sends to B land in qB.
type testNet struct {
	mu sync.Mutex
	qA [][]byte // envelopes queued for node A
	qB [][]byte // envelopes queued for node B
}

func (n *testNet) enqueue(dst string, env []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if dst == "A" {
		n.qA = append(n.qA, env)
	} else {
		n.qB = append(n.qB, env)
	}
}

func (n *testNet) take(dst string) [][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	if dst == "A" {
		out := n.qA
		n.qA = nil
		return out
	}
	out := n.qB
	n.qB = nil
	return out
}

func (n *testNet) pending(dst string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	if dst == "A" {
		return len(n.qA)
	}
	return len(n.qB)
}

func senderFor(n *testNet, dst string) Sender {
	return senderFunc(func(peerID string, env []byte) error {
		n.enqueue(dst, env)
		return nil
	})
}

type senderFunc func(peerID string, env []byte) error

func (f senderFunc) Send(peerID string, env []byte) error { return f(peerID, env) }

// deliverAll hands every queued envelope of dst to the recipient's
// messenger, in arrival order. senderPeerID is the peer id of the envelope's
// author, which the recipient looks up as a contact.
func deliverAll(t *testing.T, ctx context.Context, n *testNet, dst string, senderPeerID string, m *Messenger) {
	t.Helper()
	for _, env := range n.take(dst) {
		if err := m.HandleEnvelope(ctx, senderPeerID, env); err != nil {
			t.Fatalf("deliver to %s: %v", dst, err)
		}
	}
}

func newIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	return id
}

// newDBAt opens (creating if needed) the database at path.
func newDBAt(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func newDB(t *testing.T) *sql.DB {
	t.Helper()
	return newDBAt(t, filepath.Join(t.TempDir(), "p2pchat.db"))
}

// addContact inserts a contact row directly (the transport layer normally
// guarantees this after a verified invite import).
func addContact(t *testing.T, db *sql.DB, id *identity.Identity, alias string) {
	t.Helper()
	_, err := db.ExecContext(context.Background(),
		`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified)
		 VALUES (?, ?, '127.0.0.1:0', ?, ?, 1)`,
		id.PeerID(), alias, id.Ed25519Public(), id.X25519Public())
	if err != nil {
		t.Fatalf("insert contact: %v", err)
	}
}

// setup builds two messengers (A and B) with mutual contacts, connected
// through a deterministic in-memory wire. The database paths are returned so
// restart scenarios can close and reopen the same files.
func setup(t *testing.T) (ctx context.Context, idA, idB *identity.Identity, dbA, dbB *sql.DB, pathA, pathB string, mA, mB *Messenger, net *testNet) {
	t.Helper()
	ctx = context.Background()
	idA, idB = newIdentity(t), newIdentity(t)
	dirA, dirB := t.TempDir(), t.TempDir()
	pathA, pathB = filepath.Join(dirA, "p2pchat.db"), filepath.Join(dirB, "p2pchat.db")
	dbA, dbB = newDBAt(t, pathA), newDBAt(t, pathB)
	addContact(t, dbA, idB, "bob")
	addContact(t, dbB, idA, "alice")

	net = &testNet{}
	// mA's sender delivers to B (queue "B"); mB's sender delivers to A.
	mA, err := New(dbA, idA, senderFor(net, "B"), nil)
	if err != nil {
		t.Fatalf("New A: %v", err)
	}
	mB, err = New(dbB, idB, senderFor(net, "A"), nil)
	if err != nil {
		t.Fatalf("New B: %v", err)
	}
	return ctx, idA, idB, dbA, dbB, pathA, pathB, mA, mB, net
}

// aInitiates reports whether A owns the lexicographically smaller static
// X25519 key and is therefore the ratchet initiator: the side that performs
// the single sender-initiated ratchet rotation. Either side may seal the
// first message; the role only fixes the direction of the pre-derived
// chains.
func aInitiates(idA, idB *identity.Identity) bool {
	return ratchet.RoleForKeys(idA.X25519Public(), idB.X25519Public()) == ratchet.RoleInitiator
}

// endpoints bundles one side of a conversation with everything a test needs
// to drive it: messenger, the side's own peer id, and the wire queues.
type endpoints struct {
	initM     *Messenger // ratchet initiator
	initID    string     // initiator's own peer id
	initQueue string     // queue the initiator's sender writes to
	respM     *Messenger // ratchet responder
	respID    string     // responder's own peer id
	respQueue string     // queue the responder's sender writes to
}

// split assigns the initiator/responder roles to the two messengers.
func split(t *testing.T, idA, idB *identity.Identity, mA, mB *Messenger, net *testNet) endpoints {
	t.Helper()
	var e endpoints
	if aInitiates(idA, idB) {
		e.initM, e.initID, e.initQueue = mA, idA.PeerID(), "B"
		e.respM, e.respID, e.respQueue = mB, idB.PeerID(), "A"
	} else {
		e.initM, e.initID, e.initQueue = mB, idB.PeerID(), "A"
		e.respM, e.respID, e.respQueue = mA, idA.PeerID(), "B"
	}
	return e
}

func historyBodies(t *testing.T, m *Messenger, peerID string) []string {
	t.Helper()
	msgs, err := m.History(context.Background(), peerID)
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	var out []string
	for _, msg := range msgs {
		out = append(out, msg.Body)
	}
	return out
}

func statuses(t *testing.T, m *Messenger, peerID string) []string {
	t.Helper()
	msgs, err := m.History(context.Background(), peerID)
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	var out []string
	for _, msg := range msgs {
		out = append(out, msg.Status)
	}
	return out
}

func TestTwoWayExchange(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// Either side may seal the first message; here the initiator does.
	if _, err := e.initM.Send(ctx, e.respID, "hello"); err != nil {
		t.Fatalf("initiator send: %v", err)
	}
	deliverAll(t, ctx, net, e.initQueue, e.initID, e.respM)

	// The responder replies on its own pre-derived chain.
	if _, err := e.respM.Send(ctx, e.initID, "hi"); err != nil {
		t.Fatalf("responder send: %v", err)
	}
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	// History shows the whole conversation (both directions): the responder
	// received "hello" and sent "hi"; the initiator mirrors that.
	if got := historyBodies(t, e.respM, e.initID); len(got) != 2 || got[0] != "hello" || got[1] != "hi" {
		t.Errorf("responder history = %v, want [hello hi]", got)
	}
	if got := historyBodies(t, e.initM, e.respID); len(got) != 2 || got[0] != "hello" || got[1] != "hi" {
		t.Errorf("initiator history = %v, want [hello hi]", got)
	}

	// Several more alternating rounds, delivered in order. Both sides have
	// sending chains now, so the order no longer matters.
	for i := 0; i < 5; i++ {
		if _, err := mA.Send(ctx, idB.PeerID(), "A-round"); err != nil {
			t.Fatalf("A send round %d: %v", i, err)
		}
		deliverAll(t, ctx, net, "B", idA.PeerID(), mB)
		if _, err := mB.Send(ctx, idA.PeerID(), "B-round"); err != nil {
			t.Fatalf("B send round %d: %v", i, err)
		}
		deliverAll(t, ctx, net, "A", idB.PeerID(), mA)
	}

	// Each side holds the full conversation: hello + hi + 5×(A-round +
	// B-round) = 12 rows.
	if got := historyBodies(t, mB, idA.PeerID()); len(got) != 12 {
		t.Errorf("B has %d messages, want 12", len(got))
	}
	if got := historyBodies(t, mA, idB.PeerID()); len(got) != 12 {
		t.Errorf("A has %d messages, want 12", len(got))
	}
}

// TestReadReceiptMarksWholeConversationUpToTarget is the regression test for
// the bulk-read-receipt defect: a read receipt acknowledges everything the
// peer received up to the message it references, but handleReadReceipt used
// to flip only that one outbound row, leaving earlier sent messages stuck at
// "delivered" forever. One receipt after a three-message conversation must
// mark all three as read.
func TestReadReceiptMarksWholeConversationUpToTarget(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// The initiator sends three messages in a row; the responder receives
	// them all and answers with delivery ACKs.
	for _, body := range []string{"one", "two", "three"} {
		if _, err := e.initM.Send(ctx, e.respID, body); err != nil {
			t.Fatalf("send %q: %v", body, err)
		}
	}
	deliverAll(t, ctx, net, e.initQueue, e.initID, e.respM)

	// The conversation is open on screen: the responder marks it read,
	// which sends ONE receipt referencing its latest inbound message. The
	// ACKs and the receipt travel back together.
	if err := e.respM.SendReadReceipt(ctx, e.initID); err != nil {
		t.Fatalf("SendReadReceipt: %v", err)
	}
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	// All three outbound messages are read — not just the referenced one.
	got := statuses(t, e.initM, e.respID)
	if len(got) != 3 {
		t.Fatalf("initiator history has %d messages, want 3", len(got))
	}
	for i, st := range got {
		if st != "read" {
			t.Errorf("message %d status = %q, want %q (all: %v)", i+1, st, "read", got)
		}
	}

	// The handler stays idempotent: a further receipt for the same
	// conversation changes nothing and must not error.
	if err := e.respM.SendReadReceipt(ctx, e.initID); err != nil {
		t.Fatalf("SendReadReceipt (second): %v", err)
	}
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)
	if got = statuses(t, e.initM, e.respID); len(got) != 3 {
		t.Fatalf("initiator history has %d messages, want 3", len(got))
	}
	for i, st := range got {
		if st != "read" {
			t.Errorf("after the second receipt, message %d status = %q, want %q", i+1, st, "read")
		}
	}
}

// TestEitherSideCanSendFirst is the regression test for the RoleResponder
// first-message defect: before the symmetric bootstrap only the ratchet
// initiator had a sending chain, and the responder failed until it received
// a message. With both chains derived from the static keys at session
// creation, the HIGH side may seal the very first message — even while the
// initiator is offline — and the conversation continues in both directions.
func TestEitherSideCanSendFirst(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// The responder (larger static key) seals the first message while the
	// initiator is offline.
	if _, err := e.respM.Send(ctx, e.initID, "responder first"); err != nil {
		t.Fatalf("responder send: %v", err)
	}
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	// The initiator received it and keeps talking; the responder keeps
	// talking too — no side is ever blocked.
	if _, err := e.initM.Send(ctx, e.respID, "initiator reply"); err != nil {
		t.Fatalf("initiator send: %v", err)
	}
	deliverAll(t, ctx, net, e.initQueue, e.initID, e.respM)
	if _, err := e.respM.Send(ctx, e.initID, "responder again"); err != nil {
		t.Fatalf("responder send 2: %v", err)
	}
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	want := []string{"responder first", "initiator reply", "responder again"}
	if got := historyBodies(t, e.initM, e.respID); !sameStrings(got, want) {
		t.Errorf("initiator history = %v, want %v", got, want)
	}
	if got := historyBodies(t, e.respM, e.initID); !sameStrings(got, want) {
		t.Errorf("responder history = %v, want %v", got, want)
	}
}

// TestSimultaneousFirstSend covers the startup race the design must
// survive: both nodes create their session and seal their first message
// before either has received anything (both offline). The messages travel
// on the two pre-derived chains, open without a ratchet step, and the
// conversation continues through the sender-initiated rotation.
func TestSimultaneousFirstSend(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)

	// Both sides send first, with the peer unreachable.
	if _, err := mA.Send(ctx, idB.PeerID(), "A first"); err != nil {
		t.Fatalf("A send: %v", err)
	}
	if _, err := mB.Send(ctx, idA.PeerID(), "B first"); err != nil {
		t.Fatalf("B send: %v", err)
	}

	// Now both come online; delivery order must not matter.
	deliverAll(t, ctx, net, "B", idA.PeerID(), mB)
	deliverAll(t, ctx, net, "A", idB.PeerID(), mA)

	// A few alternating rounds exercise the post-rotation flow.
	for i := 0; i < 3; i++ {
		if _, err := mA.Send(ctx, idB.PeerID(), "A-round"); err != nil {
			t.Fatalf("A send round %d: %v", i, err)
		}
		deliverAll(t, ctx, net, "B", idA.PeerID(), mB)
		if _, err := mB.Send(ctx, idA.PeerID(), "B-round"); err != nil {
			t.Fatalf("B send round %d: %v", i, err)
		}
		deliverAll(t, ctx, net, "A", idB.PeerID(), mA)
	}

	// Each side holds the whole conversation: 2 first messages + 3×2.
	if got := historyBodies(t, mA, idB.PeerID()); len(got) != 8 {
		t.Errorf("A has %d messages, want 8: %v", len(got), got)
	}
	if got := historyBodies(t, mB, idA.PeerID()); len(got) != 8 {
		t.Errorf("B has %d messages, want 8: %v", len(got), got)
	}
}

// TestRotatedChainWithCrossedOldMessages is the regression test for the
// rotation mirror under crossing traffic: the initiator sends two messages
// on its initial chain, the responder sends one (answered with a delivery
// ACK on the same initial chain), and the initiator's next send performs
// the sender-initiated rotation with PN=3. If the rotated message arrives
// BEFORE the three old-chain messages (crossed in flight), the receiver
// must store exactly the old-chain keys its PN promises, open the late
// messages through them, and keep the conversation going.
func TestRotatedChainWithCrossedOldMessages(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// The initiator sends two messages on its initial chain while the
	// responder is offline; the responder sends its own first message.
	if _, err := e.initM.Send(ctx, e.respID, "m0"); err != nil {
		t.Fatalf("send m0: %v", err)
	}
	if _, err := e.initM.Send(ctx, e.respID, "m1"); err != nil {
		t.Fatalf("send m1: %v", err)
	}
	if _, err := e.respM.Send(ctx, e.initID, "b0"); err != nil {
		t.Fatalf("responder send: %v", err)
	}

	// The initiator receives the responder's message — the session is now
	// confirmed bidirectional — and answers it with a delivery ACK on its
	// initial chain (one more old-chain key in flight).
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	// The next send rotates: PN=3 covers m0, m1 and the ACK.
	if _, err := e.initM.Send(ctx, e.respID, "m2"); err != nil {
		t.Fatalf("send m2: %v", err)
	}

	// Crossed delivery: the responder takes the initiator's queue but
	// delivers the ROTATED message first, then the three old-chain ones.
	queued := net.take(e.initQueue)
	if len(queued) != 4 {
		t.Fatalf("queued %d envelopes, want 4 (m0, m1, ACK, m2)", len(queued))
	}
	for i := len(queued) - 1; i >= 0; i-- {
		if err := e.respM.HandleEnvelope(ctx, e.initID, queued[i]); err != nil {
			t.Fatalf("deliver crossed envelope %d: %v", i, err)
		}
	}

	// The responder holds all three messages; the conversation continues.
	if got := historyBodies(t, e.respM, e.initID); len(got) != 4 {
		t.Fatalf("responder history = %v, want 4 messages", got)
	}
	if _, err := e.respM.Send(ctx, e.initID, "b1"); err != nil {
		t.Fatalf("responder send b1: %v", err)
	}
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)
	// The initiator holds its own m0, m1, m2 plus b0 and b1.
	if got := historyBodies(t, e.initM, e.respID); len(got) != 5 {
		t.Fatalf("initiator history = %v, want 5 messages", got)
	}
}

func TestOutOfOrderDeliveryWithinChain(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// The initiator seals three messages on its first sending chain.
	for i := 0; i < 3; i++ {
		if _, err := e.initM.Send(ctx, e.respID, "m"); err != nil {
			t.Fatalf("initiator send %d: %v", i, err)
		}
	}
	queued := net.take(e.initQueue)
	if len(queued) != 3 {
		t.Fatalf("queued %d envelopes, want 3", len(queued))
	}

	// The responder DB holds the skipped keys.
	respDB := e.respM.DB()

	// Deliver the LAST one first: the responder must skip keys 0 and 1
	// (stored in skipped_keys) and open message 2.
	if err := e.respM.HandleEnvelope(ctx, e.initID, queued[2]); err != nil {
		t.Fatalf("deliver m2: %v", err)
	}
	var skipped int
	if err := respDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM skipped_keys`).Scan(&skipped); err != nil {
		t.Fatalf("count skipped: %v", err)
	}
	if skipped != 2 {
		t.Errorf("skipped_keys = %d, want 2", skipped)
	}

	// Now deliver the skipped ones; the stored keys open them and are
	// deleted immediately after use.
	if err := e.respM.HandleEnvelope(ctx, e.initID, queued[0]); err != nil {
		t.Fatalf("deliver m0: %v", err)
	}
	if err := e.respM.HandleEnvelope(ctx, e.initID, queued[1]); err != nil {
		t.Fatalf("deliver m1: %v", err)
	}
	if err := respDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM skipped_keys`).Scan(&skipped); err != nil {
		t.Fatalf("count skipped: %v", err)
	}
	if skipped != 0 {
		t.Errorf("skipped_keys after use = %d, want 0", skipped)
	}

	if got := historyBodies(t, e.respM, e.initID); len(got) != 3 {
		t.Fatalf("responder has %d messages, want 3", len(got))
	}
}

func TestOldChainMessageAfterRatchet(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// The initiator sends two messages on chain C1; the responder receives
	// only the first.
	if _, err := e.initM.Send(ctx, e.respID, "c1-m0"); err != nil {
		t.Fatalf("initiator send: %v", err)
	}
	if _, err := e.initM.Send(ctx, e.respID, "c1-m1"); err != nil {
		t.Fatalf("initiator send: %v", err)
	}
	queued := net.take(e.initQueue)
	if err := e.respM.HandleEnvelope(ctx, e.initID, queued[0]); err != nil {
		t.Fatalf("deliver c1-m0: %v", err)
	}

	// The responder replies; the initiator receives the reply and
	// ratchets onto a new chain.
	if _, err := e.respM.Send(ctx, e.initID, "reply"); err != nil {
		t.Fatalf("responder send: %v", err)
	}
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	// The initiator sends on the NEW chain; the responder ratchets again,
	// storing the keys of the chain it leaves behind (which still holds the
	// undelivered c1-m1).
	if _, err := e.initM.Send(ctx, e.respID, "c2-m0"); err != nil {
		t.Fatalf("initiator send: %v", err)
	}
	deliverAll(t, ctx, net, e.initQueue, e.initID, e.respM)

	// The late message from the OLD chain must still open via its stored
	// skipped key.
	if err := e.respM.HandleEnvelope(ctx, e.initID, queued[1]); err != nil {
		t.Fatalf("deliver late c1-m1: %v", err)
	}

	got := historyBodies(t, e.respM, e.initID)
	// Arrival order, including the responder's own "reply" (the history is
	// the whole conversation, both directions).
	want := []string{"c1-m0", "reply", "c2-m0", "c1-m1"}
	if len(got) != len(want) {
		t.Fatalf("responder history = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("history[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestOfflineDeliveryAfterPeerComesOnline(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// The initiator sends while the responder is offline: the message
	// stays pending in the outbox.
	if _, err := e.initM.Send(ctx, e.respID, "offline message"); err != nil {
		t.Fatalf("initiator send: %v", err)
	}
	st := statuses(t, e.initM, e.respID)
	if len(st) != 1 || st[0] != "pending" {
		t.Errorf("status = %v, want [pending]", st)
	}
	pending, err := e.initM.PendingOutbox(ctx, e.respID)
	if err != nil || pending != 1 {
		t.Fatalf("outbox = %d (err %v), want 1", pending, err)
	}

	// The responder comes online: the initiator flushes the outbox, the
	// responder receives and ACKs.
	if err := e.initM.Flush(ctx, e.respID); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	deliverAll(t, ctx, net, e.initQueue, e.initID, e.respM)
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	st = statuses(t, e.initM, e.respID)
	if len(st) != 1 || st[0] != "delivered" {
		t.Errorf("status after ACK = %v, want [delivered]", st)
	}
	pending, err = e.initM.PendingOutbox(ctx, e.respID)
	if err != nil || pending != 0 {
		t.Errorf("outbox after ACK = %d (err %v), want 0", pending, err)
	}
	got := historyBodies(t, e.respM, e.initID)
	if len(got) != 1 || got[0] != "offline message" {
		t.Errorf("responder history = %v, want [offline message]", got)
	}
}

func TestDuplicateRedeliveryNoDuplicates(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)
	respDB := e.respM.DB()

	if _, err := e.initM.Send(ctx, e.respID, "dedup me"); err != nil {
		t.Fatalf("initiator send: %v", err)
	}
	env := net.take(e.initQueue)[0]

	// First delivery: stored and ACKed.
	if err := e.respM.HandleEnvelope(ctx, e.initID, env); err != nil {
		t.Fatalf("first deliver: %v", err)
	}
	// The ACK is lost (never delivered to the initiator); the initiator
	// re-sends the SAME envelope from the outbox.
	if err := e.respM.HandleEnvelope(ctx, e.initID, env); err != nil {
		t.Fatalf("duplicate deliver: %v", err)
	}

	// The responder must have exactly one copy, and must have re-ACKed
	// (an ACK envelope queued for the initiator, correlating with the
	// same message).
	got := historyBodies(t, e.respM, e.initID)
	if len(got) != 1 || got[0] != "dedup me" {
		t.Errorf("responder history = %v, want exactly one copy", got)
	}
	var count int
	if err := respDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Errorf("messages rows = %d, want 1", count)
	}
	if net.pending(e.respQueue) < 1 {
		t.Errorf("expected a re-sent ACK for the initiator, queue is empty")
	}

	// Delivering the ACK must mark the message delivered on the
	// initiator's side.
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)
	st := statuses(t, e.initM, e.respID)
	if len(st) != 1 || st[0] != "delivered" {
		t.Errorf("status = %v, want [delivered]", st)
	}
}

func TestRestartMidConversation(t *testing.T) {
	ctx, idA, idB, dbA, dbB, pathA, pathB, _, _, net := setup(t)

	// Establish the session with one round trip.
	mA, err := New(dbA, idA, senderFor(net, "B"), nil)
	if err != nil {
		t.Fatalf("New A: %v", err)
	}
	mB, err := New(dbB, idB, senderFor(net, "A"), nil)
	if err != nil {
		t.Fatalf("New B: %v", err)
	}
	initM, respM := mA, mB
	initID, respID := idA.PeerID(), idB.PeerID()
	initQueue, respQueue := "B", "A"
	if !aInitiates(idA, idB) {
		initM, respM = mB, mA
		initID, respID = idB.PeerID(), idA.PeerID()
		initQueue, respQueue = "A", "B"
	}

	if _, err := initM.Send(ctx, respID, "before restart"); err != nil {
		t.Fatalf("initiator send: %v", err)
	}
	deliverAll(t, ctx, net, initQueue, initID, respM)
	if _, err := respM.Send(ctx, initID, "ack round"); err != nil {
		t.Fatalf("responder send: %v", err)
	}
	deliverAll(t, ctx, net, respQueue, respID, initM)

	// Both nodes restart: the databases are closed and reopened at the
	// same paths; fresh messengers load the persisted ratchet state.
	if err := dbA.Close(); err != nil {
		t.Fatalf("close A: %v", err)
	}
	if err := dbB.Close(); err != nil {
		t.Fatalf("close B: %v", err)
	}
	dbA = newDBAt(t, pathA)
	dbB = newDBAt(t, pathB)

	net2 := &testNet{}
	mA2, err := New(dbA, idA, senderFor(net2, "B"), nil)
	if err != nil {
		t.Fatalf("New A2: %v", err)
	}
	mB2, err := New(dbB, idB, senderFor(net2, "A"), nil)
	if err != nil {
		t.Fatalf("New B2: %v", err)
	}

	// The conversation continues on the reloaded state in both directions.
	initM2, respM2 := mA2, mB2
	if !aInitiates(idA, idB) {
		initM2, respM2 = mB2, mA2
	}
	if _, err := initM2.Send(ctx, respID, "after restart"); err != nil {
		t.Fatalf("initiator send after restart: %v", err)
	}
	deliverAll(t, ctx, net2, initQueue, initID, respM2)
	if _, err := respM2.Send(ctx, initID, "reply after restart"); err != nil {
		t.Fatalf("responder send after restart: %v", err)
	}
	deliverAll(t, ctx, net2, respQueue, respID, initM2)

	// Full conversations, both directions, in arrival order.
	gotResp := historyBodies(t, respM2, initID)
	wantResp := []string{"before restart", "ack round", "after restart", "reply after restart"}
	if len(gotResp) != len(wantResp) {
		t.Fatalf("responder history = %v, want %v", gotResp, wantResp)
	}
	for i := range wantResp {
		if gotResp[i] != wantResp[i] {
			t.Errorf("responder history[%d] = %q, want %q", i, gotResp[i], wantResp[i])
		}
	}
	gotInit := historyBodies(t, initM2, respID)
	if len(gotInit) != len(wantResp) {
		t.Fatalf("initiator history = %v, want %v", gotInit, wantResp)
	}
	for i := range wantResp {
		if gotInit[i] != wantResp[i] {
			t.Errorf("initiator history[%d] = %q, want %q", i, gotInit[i], wantResp[i])
		}
	}
}

// ratchetStateBlobs returns the serialized ratchet state rows of a database
// (one row per conversation), used to prove that an operation left the
// ratchet state untouched.
func ratchetStateBlobs(t *testing.T, db *sql.DB) [][]byte {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT state FROM ratchet_states ORDER BY conversation_id`)
	if err != nil {
		t.Fatalf("query ratchet_states: %v", err)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			t.Fatalf("scan ratchet_states: %v", err)
		}
		out = append(out, append([]byte(nil), blob...))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("ratchet_states rows: %v", err)
	}
	return out
}

func sameBlobs(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func countRows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestDeliveryAckLeavesNoSkippedKeyPollution is the regression test for the
// skipped-key pollution that accompanied the unauthenticated-ACK defect:
// every ratchet step used to store a speculative MaxSkip window of old chain
// keys. In an m0/r0/m1 exchange with ACKs, two of those steps run with an
// established receiving chain (the responder opening m1 on its new chain,
// the initiator opening the ACK on its new chain) — where the old code
// stored 1000 rows each — while PN bounds them to zero. The exchange must
// leave both skipped-key stores empty and still mark the messages delivered.
func TestDeliveryAckLeavesNoSkippedKeyPollution(t *testing.T) {
	ctx, idA, idB, dbA, dbB, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// m0: initiator -> responder. The responder ratchets and seals ACK0.
	if _, err := e.initM.Send(ctx, e.respID, "m0"); err != nil {
		t.Fatalf("send m0: %v", err)
	}
	deliverAll(t, ctx, net, e.initQueue, e.initID, e.respM)

	// r0: responder -> initiator, queued after ACK0. The initiator opens
	// ACK0 first (its first ratchet step) and then r0.
	if _, err := e.respM.Send(ctx, e.initID, "r0"); err != nil {
		t.Fatalf("send r0: %v", err)
	}
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	// m1: initiator -> responder on the initiator's NEW chain (the ratchet
	// triggered by ACK0). The responder ratchets with an established
	// receiving chain — the old code stored 1000 skipped keys here.
	if _, err := e.initM.Send(ctx, e.respID, "m1"); err != nil {
		t.Fatalf("send m1: %v", err)
	}
	deliverAll(t, ctx, net, e.initQueue, e.initID, e.respM)

	// ACK1 (sealed on the responder's new chain) reaches the initiator,
	// which ratchets with an established receiving chain — another 1000
	// skipped keys under the old code.
	deliverAll(t, ctx, net, e.respQueue, e.respID, e.initM)

	// Both sent messages are delivered and the outbox is drained (the
	// initiator's history also holds the received r0).
	st := statuses(t, e.initM, e.respID)
	wantSt := []string{"delivered", "received", "delivered"}
	if len(st) != 3 || st[0] != wantSt[0] || st[1] != wantSt[1] || st[2] != wantSt[2] {
		t.Errorf("initiator statuses = %v, want %v", st, wantSt)
	}
	if pending, err := e.initM.PendingOutbox(ctx, e.respID); err != nil || pending != 0 {
		t.Errorf("outbox = %d (err %v), want 0", pending, err)
	}

	// No speculative skipped keys anywhere.
	if n := countRows(t, dbA, "skipped_keys"); n != 0 {
		t.Errorf("A skipped_keys = %d, want 0", n)
	}
	if n := countRows(t, dbB, "skipped_keys"); n != 0 {
		t.Errorf("B skipped_keys = %d, want 0", n)
	}

	// Histories are intact on both sides.
	want := []string{"m0", "r0", "m1"}
	if got := historyBodies(t, e.respM, e.initID); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("responder history = %v, want %v", got, want)
	}
	if got := historyBodies(t, e.initM, e.respID); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("initiator history = %v, want %v", got, want)
	}
}

// TestForgedDeliveryAckRejected is the security half of the ACK defect
// regression: the wire msg id of an ACK travels in the clear, so an attacker
// who learns it knows the correlation key. The old handleDeliveryAck
// accepted any envelope with a matching plaintext id — a forged ACK flipped
// the message to delivered without any cryptography. The ACK must now be
// opened under the ratchet session: a forged envelope fails authentication
// and leaves the status and the outbox untouched.
func TestForgedDeliveryAckRejected(t *testing.T) {
	ctx, idA, idB, _, _, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	wire0, err := e.initM.Send(ctx, e.respID, "forge target")
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	// The real envelope stays undelivered: the message must stay pending.

	// The attacker forges an ACK for the known wire id.
	forged := BuildEnvelope(TypeDeliveryAck, wire0,
		ratchet.Header{RatchetPub: bytes.Repeat([]byte{0xAB}, ratchet.KeySize)},
		bytes.Repeat([]byte{0xCD}, 48))
	if err := e.initM.HandleEnvelope(ctx, e.respID, forged); err == nil {
		t.Errorf("forged ACK must be rejected")
	}

	st := statuses(t, e.initM, e.respID)
	if len(st) != 1 || st[0] != "pending" {
		t.Errorf("status after forged ACK = %v, want [pending]", st)
	}
	if pending, err := e.initM.PendingOutbox(ctx, e.respID); err != nil || pending != 1 {
		t.Errorf("outbox after forged ACK = %d (err %v), want 1", pending, err)
	}
}

// TestTypingSignalDoesNotBurnRatchet is the regression test for the typing
// defect: SendTyping used to seal the indicator under the ratchet session
// and persist the advanced state, so every typing burst consumed a message
// key and wrote to the database, and the received signal ran a full Open
// (and possibly a ratchet step). Typing is ephemeral: repeated SendTyping
// calls must leave both ratchet states byte-identical, create no skipped
// keys and no message rows, and delivering the signals must not open
// anything either.
func TestTypingSignalDoesNotBurnRatchet(t *testing.T) {
	ctx, idA, idB, dbA, dbB, _, _, mA, mB, net := setup(t)
	e := split(t, idA, idB, mA, mB, net)

	// Establish a conversation so the responder has a sending chain — the
	// exact state the old code sealed typing on.
	if _, err := e.initM.Send(ctx, e.respID, "hello"); err != nil {
		t.Fatalf("send: %v", err)
	}
	deliverAll(t, ctx, net, e.initQueue, e.initID, e.respM)
	// Drop the pending ACK: it is irrelevant here and must not mix with
	// the typing envelopes below.
	net.take(e.respQueue)

	beforeA := ratchetStateBlobs(t, dbA)
	beforeB := ratchetStateBlobs(t, dbB)

	// Five typing bursts from the responder.
	for i := 0; i < 5; i++ {
		if err := e.respM.SendTyping(ctx, e.initID); err != nil {
			t.Fatalf("SendTyping %d: %v", i, err)
		}
	}

	// No ratchet state moved and nothing was stored on either side.
	if !sameBlobs(beforeA, ratchetStateBlobs(t, dbA)) {
		t.Errorf("A ratchet state changed after SendTyping")
	}
	if !sameBlobs(beforeB, ratchetStateBlobs(t, dbB)) {
		t.Errorf("B ratchet state changed after SendTyping")
	}
	if n := countRows(t, dbA, "skipped_keys"); n != 0 {
		t.Errorf("A skipped_keys = %d, want 0", n)
	}
	if n := countRows(t, dbB, "skipped_keys"); n != 0 {
		t.Errorf("B skipped_keys = %d, want 0", n)
	}
	if n := countRows(t, dbA, "messages"); n != 1 {
		t.Errorf("A messages = %d, want 1", n)
	}
	if n := countRows(t, dbB, "messages"); n != 1 {
		t.Errorf("B messages = %d, want 1", n)
	}

	// The wire carries exactly five typing envelopes; delivering them must
	// not open anything on the initiator either.
	typing := net.take(e.respQueue)
	if len(typing) != 5 {
		t.Fatalf("typing envelopes = %d, want 5", len(typing))
	}
	for i, env := range typing {
		if err := e.initM.HandleEnvelope(ctx, e.respID, env); err != nil {
			t.Fatalf("deliver typing %d: %v", i, err)
		}
	}
	if !sameBlobs(beforeA, ratchetStateBlobs(t, dbA)) {
		t.Errorf("A ratchet state changed after receiving typing")
	}
	if n := countRows(t, dbA, "skipped_keys"); n != 0 {
		t.Errorf("A skipped_keys after receiving typing = %d, want 0", n)
	}
	if n := countRows(t, dbA, "messages"); n != 1 {
		t.Errorf("A messages after receiving typing = %d, want 1", n)
	}
}
