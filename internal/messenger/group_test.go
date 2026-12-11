package messenger

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"p2pchat/internal/contacts"
	"p2pchat/internal/group"
	"p2pchat/internal/identity"
	"p2pchat/internal/store"
)

// net3 is a three-node in-memory wire with explicit online flags. Sending
// to an offline peer fails (the envelope stays in the sender's outbox),
// which models the real node behavior: delivery happens on reconnect via
// the outbox flush or gossip synchronization.
type net3 struct {
	mu       sync.Mutex
	online   map[string]bool
	queue    map[string][]delivered
	log      []deliveryRecord
	peerName map[string]string // peer id -> node name
}

type deliveryRecord struct {
	src string
	dst string
	env []byte
}

type delivered struct {
	srcPeerID string
	env       []byte
}

func newNet3(ids map[string]string) *net3 {
	n := &net3{
		online:   map[string]bool{},
		queue:    map[string][]delivered{},
		peerName: map[string]string{},
	}
	for name, peerID := range ids {
		n.online[name] = true
		n.queue[name] = nil
		n.peerName[peerID] = name
	}
	return n
}

func (n *net3) setOnline(name string, online bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.online[name] = online
}

func (n *net3) send(srcPeerID string, dstPeerID string, env []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	src, ok := n.peerName[srcPeerID]
	if !ok {
		return errors.New("unknown source peer")
	}
	dst, ok := n.peerName[dstPeerID]
	if !ok {
		return errors.New("unknown peer")
	}
	if !n.online[dst] {
		return errors.New("peer offline")
	}
	n.log = append(n.log, deliveryRecord{src: src, dst: dst, env: env})
	n.queue[dst] = append(n.queue[dst], delivered{srcPeerID: srcPeerID, env: env})
	return nil
}

// take hands over (and clears) the queue of one node.
func (n *net3) take(dst string) []delivered {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := n.queue[dst]
	n.queue[dst] = nil
	return out
}

// deliveredFrom reports whether any envelope from src was ever delivered to
// dst since log index fromIdx (used to prove gossip paths: the invite at
// group creation is a legitimate earlier direct delivery).
func (n *net3) deliveredFrom(src, dst string, fromIdx int) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, r := range n.log[fromIdx:] {
		if r.src == src && r.dst == dst {
			return true
		}
	}
	return false
}

// mark returns the current delivery log length (a watermark).
func (n *net3) mark() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.log)
}

// node3 bundles one test node: identity, database and messenger.
type node3 struct {
	name string
	id   *identity.Identity
	db   *sql.DB
	m    *Messenger
}

// setup3 builds three mutually-contacted nodes (alice, bob, charlie) with
// separate databases connected through net3.
func setup3(t *testing.T) (ctx context.Context, net *net3, alice, bob, charlie *node3) {
	t.Helper()
	ctx = context.Background()
	names := []string{"alice", "bob", "charlie"}
	ids := map[string]*identity.Identity{}
	nodes := map[string]*node3{}
	peerIDs := map[string]string{}
	for _, name := range names {
		id := newIdentity(t)
		ids[name] = id
		peerIDs[name] = id.PeerID()
	}
	net = newNet3(peerIDs)
	dir := t.TempDir()
	for _, name := range names {
		dbPath := filepath.Join(dir, name+".db")
		db, err := store.Open(dbPath)
		if err != nil {
			t.Fatalf("open %s db: %v", name, err)
		}
		t.Cleanup(func() { db.Close() })
		// Mutual contacts.
		for _, other := range names {
			if other == name {
				continue
			}
			addContact(t, db, ids[other], other)
		}
		srcID := ids[name].PeerID()
		m, err := New(db, ids[name], senderFunc(func(dstPeerID string, env []byte) error {
			return net.send(srcID, dstPeerID, env)
		}), nil)
		if err != nil {
			t.Fatalf("new messenger %s: %v", name, err)
		}
		nodes[name] = &node3{name: name, id: ids[name], db: db, m: m}
	}
	return ctx, net, nodes["alice"], nodes["bob"], nodes["charlie"]
}

// deliver hands every queued envelope of one node to its messenger.
func deliver(t *testing.T, ctx context.Context, net *net3, name string, n *node3) {
	t.Helper()
	for _, d := range net.take(name) {
		if err := n.m.HandleEnvelope(ctx, d.srcPeerID, d.env); err != nil {
			t.Fatalf("deliver to %s: %v", name, err)
		}
	}
}

// connect simulates a freshly established session between two online nodes:
// both flush their outboxes and exchange group sync announcements.
func connect(t *testing.T, ctx context.Context, net *net3, a, b *node3) {
	t.Helper()
	if err := a.m.Flush(ctx, b.id.PeerID()); err != nil {
		t.Fatalf("flush %s->%s: %v", a.name, b.name, err)
	}
	deliver(t, ctx, net, b.name, b)
	if err := b.m.Flush(ctx, a.id.PeerID()); err != nil {
		t.Fatalf("flush %s->%s: %v", b.name, a.name, err)
	}
	deliver(t, ctx, net, a.name, a)
	if err := a.m.SyncWithPeer(ctx, b.id.PeerID()); err != nil {
		t.Fatalf("sync %s->%s: %v", a.name, b.name, err)
	}
	deliver(t, ctx, net, b.name, b)
	deliver(t, ctx, net, a.name, a)
	if err := b.m.SyncWithPeer(ctx, a.id.PeerID()); err != nil {
		t.Fatalf("sync %s->%s: %v", b.name, a.name, err)
	}
	deliver(t, ctx, net, a.name, a)
	deliver(t, ctx, net, b.name, b)
}

func groupMessages(t *testing.T, m *Messenger, gid string) []Message {
	t.Helper()
	msgs, err := m.GroupHistory(context.Background(), gid)
	if err != nil {
		t.Fatalf("GroupHistory: %v", err)
	}
	return msgs
}

func findGroup(t *testing.T, m *Messenger) GroupInfo {
	t.Helper()
	groups, err := m.ListGroups(context.Background())
	if err != nil {
		t.Fatalf("ListGroups: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("ListGroups returned %d groups, want 1", len(groups))
	}
	return groups[0]
}

func memberSet(members []string) map[string]bool {
	out := make(map[string]bool, len(members))
	for _, m := range members {
		out[m] = true
	}
	return out
}

// TestGroupCreateAndExchange verifies group creation, invite distribution
// and three-way message exchange.
func TestGroupCreateAndExchange(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "команда", []string{bob.id.PeerID(), charlie.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	deliver(t, ctx, net, "charlie", charlie)

	// Both invitees see the group with all three members.
	for _, n := range []*node3{bob, charlie} {
		g := findGroup(t, n.m)
		if g.Name != "команда" || g.Epoch != 0 {
			t.Fatalf("%s: group = %+v", n.name, g)
		}
		set := memberSet(g.Members)
		for _, want := range []string{alice.id.PeerID(), bob.id.PeerID(), charlie.id.PeerID()} {
			if !set[want] {
				t.Fatalf("%s: member %s missing from %v", n.name, want, g.Members)
			}
		}
	}

	// Three-way exchange.
	if _, err := alice.m.SendGroupMessage(ctx, gid, "привет всем"); err != nil {
		t.Fatalf("SendGroupMessage alice: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	deliver(t, ctx, net, "charlie", charlie)
	if _, err := bob.m.SendGroupMessage(ctx, gid, "привет-привет"); err != nil {
		t.Fatalf("SendGroupMessage bob: %v", err)
	}
	deliver(t, ctx, net, "alice", alice)
	deliver(t, ctx, net, "charlie", charlie)
	if _, err := charlie.m.SendGroupMessage(ctx, gid, "и мне привет"); err != nil {
		t.Fatalf("SendGroupMessage charlie: %v", err)
	}
	deliver(t, ctx, net, "alice", alice)
	// Charlie's message stays queued for Bob on purpose: the replay below
	// delivers it twice.

	// Redelivery must not duplicate anything: deliver everything queued for
	// Bob once, then replay only the GROUP MESSAGE envelope a second time
	// (the protocol never re-sends delivery ACKs, so replaying those would
	// not happen in reality either).
	last := net.take("bob")
	if len(last) == 0 {
		t.Fatal("expected queued envelopes for bob")
	}
	for _, d := range last {
		if err := bob.m.HandleEnvelope(ctx, d.srcPeerID, d.env); err != nil {
			t.Fatalf("bob delivery: %v", err)
		}
	}
	for _, d := range last {
		if len(d.env) < 2 || d.env[1] != TypeGroupMessage {
			continue
		}
		if err := bob.m.HandleEnvelope(ctx, d.srcPeerID, d.env); err != nil {
			t.Fatalf("bob replay of group message: %v", err)
		}
	}

	want := []string{"привет всем", "привет-привет", "и мне привет"}
	senders := []string{alice.id.PeerID(), bob.id.PeerID(), charlie.id.PeerID()}
	for _, n := range []*node3{alice, bob, charlie} {
		msgs := groupMessages(t, n.m, gid)
		if len(msgs) != len(want) {
			t.Fatalf("%s: history has %d messages, want %d", n.name, len(msgs), len(want))
		}
		for i, msg := range msgs {
			if msg.Body != want[i] || msg.Sender != senders[i] {
				t.Fatalf("%s: message %d = %+v, want %q from %s", n.name, i, msg, want[i], senders[i])
			}
		}
	}
}

// TestGroupOfflineInvite verifies that a member who is offline at group
// creation receives the invite (and the epoch key) through the outbox as
// soon as it reconnects.
func TestGroupOfflineInvite(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	net.setOnline("charlie", false)
	gid, err := alice.m.CreateGroup(ctx, "поздний вход", []string{bob.id.PeerID(), charlie.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	if groups, _ := bob.m.ListGroups(ctx); len(groups) != 1 {
		t.Fatalf("bob should have the group, got %d", len(groups))
	}
	if groups, _ := charlie.m.ListGroups(ctx); len(groups) != 0 {
		t.Fatalf("charlie must not have the group while offline")
	}

	// Charlie reconnects: Alice's outbox flush delivers the invite.
	net.setOnline("charlie", true)
	connect(t, ctx, net, alice, charlie)
	g := findGroup(t, charlie.m)
	if g.Name != "поздний вход" || g.Epoch != 0 {
		t.Fatalf("charlie: group = %+v", g)
	}
	// And can participate immediately.
	if _, err := charlie.m.SendGroupMessage(ctx, gid, "я здесь"); err != nil {
		t.Fatalf("charlie SendGroupMessage: %v", err)
	}
	deliver(t, ctx, net, "alice", alice)
	deliver(t, ctx, net, "bob", bob)
	if msgs := groupMessages(t, alice.m, gid); len(msgs) != 1 || msgs[0].Body != "я здесь" {
		t.Fatalf("alice: history = %+v", msgs)
	}
}

// TestGroupGossipWithoutServer is the key stage-7B scenario: Charlie is
// offline while Alice writes; Alice then goes offline too; when Charlie
// returns it obtains Alice's message through Bob via gossip sync — with
// Alice's Ed25519 signature verified, never having received anything from
// Alice directly.
func TestGroupGossipWithoutServer(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "группа", []string{bob.id.PeerID(), charlie.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	deliver(t, ctx, net, "charlie", charlie)
	// Process the invite ACKs so Alice's outbox no longer holds them.
	deliver(t, ctx, net, "alice", alice)

	// Charlie goes offline, then Alice writes and also goes offline.
	net.setOnline("charlie", false)
	watermark := net.mark()
	if _, err := alice.m.SendGroupMessage(ctx, gid, "сообщение от alice"); err != nil {
		t.Fatalf("SendGroupMessage: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	// Bob's ACK clears his outbox copy; only Charlie's copy must remain.
	deliver(t, ctx, net, "alice", alice)
	net.setOnline("alice", false)

	// Bob has the message; Charlie does not and never heard from Alice.
	if msgs := groupMessages(t, bob.m, gid); len(msgs) != 1 {
		t.Fatalf("bob: history = %+v", msgs)
	}
	if msgs := groupMessages(t, charlie.m, gid); len(msgs) != 0 {
		t.Fatalf("charlie: history = %+v, want empty", msgs)
	}

	// Charlie comes back and reconnects through Bob: gossip sync.
	net.setOnline("charlie", true)
	connect(t, ctx, net, charlie, bob)

	msgs := groupMessages(t, charlie.m, gid)
	if len(msgs) != 1 {
		t.Fatalf("charlie: gossip failed, history = %+v", msgs)
	}
	if msgs[0].Body != "сообщение от alice" || msgs[0].Sender != alice.id.PeerID() {
		t.Fatalf("charlie: message = %+v, want alice's message attributed to alice", msgs[0])
	}
	// The message must be attributed to Alice and verified under HER key:
	// after Charlie went offline, no envelope from Alice ever reached him
	// directly (the invite at creation time is a legitimate earlier one).
	if net.deliveredFrom("alice", "charlie", watermark) {
		t.Fatal("charlie received something directly from alice; gossip path not proven")
	}
	// The raw envelope is stored for further gossip.
	var envCount int
	if err := charlie.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM group_envelopes`).Scan(&envCount); err != nil {
		t.Fatalf("count envelopes: %v", err)
	}
	if envCount != 1 {
		t.Fatalf("charlie: group_envelopes = %d, want 1", envCount)
	}

	// Alice returns: her outbox copy finally delivers, dedup keeps one row.
	net.setOnline("alice", true)
	connect(t, ctx, net, alice, charlie)
	if msgs := groupMessages(t, charlie.m, gid); len(msgs) != 1 {
		t.Fatalf("charlie: after alice returned, history = %+v", msgs)
	}
}

// TestGroupKickRotation verifies that removing a member rotates the epoch
// key: the remaining member decrypts the new-epoch message, while the
// excluded member cannot decrypt it even when it receives the raw envelope
// through gossip.
func TestGroupKickRotation(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "исключения", []string{bob.id.PeerID(), charlie.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	deliver(t, ctx, net, "charlie", charlie)

	// An epoch-0 message everyone can read.
	if _, err := alice.m.SendGroupMessage(ctx, gid, "старое сообщение"); err != nil {
		t.Fatalf("SendGroupMessage epoch0: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	deliver(t, ctx, net, "charlie", charlie)

	// A non-creator cannot remove members.
	if err := bob.m.RemoveGroupMember(ctx, gid, charlie.id.PeerID()); !errors.Is(err, ErrNotGroupCreator) {
		t.Fatalf("bob RemoveGroupMember err = %v, want %v", err, ErrNotGroupCreator)
	}

	// Alice (creator) excludes Charlie: epoch rotates to 1, key goes only
	// to the remaining members.
	if err := alice.m.RemoveGroupMember(ctx, gid, charlie.id.PeerID()); err != nil {
		t.Fatalf("RemoveGroupMember: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)

	g := findGroup(t, bob.m)
	if g.Epoch != 1 {
		t.Fatalf("bob: epoch = %d, want 1", g.Epoch)
	}
	if set := memberSet(g.Members); len(set) != 2 || !set[alice.id.PeerID()] || !set[bob.id.PeerID()] {
		t.Fatalf("bob: members after kick = %v", g.Members)
	}
	// Charlie received nothing about the rotation.
	if pend, _ := net.pendingFor("charlie"); pend != 0 {
		t.Fatalf("charlie got %d envelopes after the kick, want 0", pend)
	}

	// New-epoch message: Bob decrypts it.
	if _, err := alice.m.SendGroupMessage(ctx, gid, "новое сообщение эпохи 1"); err != nil {
		t.Fatalf("SendGroupMessage epoch1: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	msgs := groupMessages(t, bob.m, gid)
	if len(msgs) != 2 || msgs[1].Body != "новое сообщение эпохи 1" {
		t.Fatalf("bob: history = %+v", msgs)
	}

	// Charlie learns about the new envelope through gossip with Bob but
	// CANNOT decrypt it (no epoch-1 key); the old history stays intact.
	connect(t, ctx, net, charlie, bob)
	msgs = groupMessages(t, charlie.m, gid)
	if len(msgs) != 1 || msgs[0].Body != "старое сообщение" {
		t.Fatalf("charlie: history = %+v, want only the epoch-0 message", msgs)
	}
	// Charlie still legitimately holds the epoch-0 envelope (delivered
	// directly before the kick) but NEVER the epoch-1 one.
	var envCount int
	if err := charlie.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM group_envelopes WHERE epoch = 1`).Scan(&envCount); err != nil {
		t.Fatalf("count envelopes: %v", err)
	}
	if envCount != 0 {
		t.Fatalf("charlie: stored %d epoch-1 envelopes, want 0 (epoch-1 key missing)", envCount)
	}
}

// pendingFor counts queued (undelivered) envelopes for a node.
func (n *net3) pendingFor(dst string) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.queue[dst]), nil
}

// TestGroupAddMember verifies adding a member distributes the current key
// and membership list to everyone.
func TestGroupAddMember(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "расширение", []string{bob.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	if g := findGroup(t, bob.m); len(g.Members) != 2 {
		t.Fatalf("bob: members = %v", g.Members)
	}

	if err := alice.m.AddGroupMember(ctx, gid, charlie.id.PeerID()); err != nil {
		t.Fatalf("AddGroupMember: %v", err)
	}
	deliver(t, ctx, net, "charlie", charlie)
	deliver(t, ctx, net, "bob", bob)

	g := findGroup(t, charlie.m)
	if g.Epoch != 0 || len(g.Members) != 3 {
		t.Fatalf("charlie: group = %+v", g)
	}
	// The new member automatically imported the other members as contacts.
	if _, err := contacts.GetByPeerID(ctx, charlie.db, bob.id.PeerID()); err != nil {
		t.Fatalf("charlie did not import bob as contact: %v", err)
	}
	// Bob learned about the new member too.
	if g := findGroup(t, bob.m); len(g.Members) != 3 {
		t.Fatalf("bob: members = %v", g.Members)
	}

	// The new member can write and everyone reads it.
	if _, err := charlie.m.SendGroupMessage(ctx, gid, "присоединяюсь"); err != nil {
		t.Fatalf("charlie SendGroupMessage: %v", err)
	}
	deliver(t, ctx, net, "alice", alice)
	deliver(t, ctx, net, "bob", bob)
	if msgs := groupMessages(t, alice.m, gid); len(msgs) != 1 || msgs[0].Sender != charlie.id.PeerID() {
		t.Fatalf("alice: history = %+v", msgs)
	}
}
// --- review fixes (stage 7 code review) ----------------------------------------

// memberOf builds a wire member from a real test identity (the PeerID must
// match the Ed25519 key binding enforced by group.Member.Validate).
func memberOf(id *identity.Identity) group.Member {
	return group.Member{
		PeerID:     id.PeerID(),
		Ed25519Pub: id.Ed25519Public(),
		X25519Pub:  id.X25519Public(),
		Addr:       "127.0.0.1:0",
	}
}

// sealControl seals a control payload under the 1-1 ratchet session between
// from and to and returns the raw wire envelope (undelivered). It injects
// adversarial control messages in the same cryptographic form a real peer
// would produce, so only the receiver-side authorization can reject them.
func sealControl(t *testing.T, ctx context.Context, from, to *node3, typ uint8, payload []byte) []byte {
	t.Helper()
	tx, err := from.m.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	convID, err := from.m.resolveConversation(ctx, tx, to.id.PeerID())
	if err != nil {
		t.Fatalf("resolve conversation: %v", err)
	}
	state, err := from.m.loadState(ctx, tx, convID, to.id.X25519Public())
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	wireID, err := randomMsgID()
	if err != nil {
		t.Fatalf("wire id: %v", err)
	}
	hdr, sealed, err := state.Seal(envelopeContext(typ, wireID), payload)
	if err != nil {
		t.Fatalf("seal control: %v", err)
	}
	if err := from.m.saveState(ctx, tx, convID, state); err != nil {
		t.Fatalf("save state: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	return BuildEnvelope(typ, wireID, hdr, sealed)
}

func randomGroupKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return k
}

// TestGroupKeyDistFromNonCreatorRejected: a GroupKeyDist announcing an
// epoch+1 key with a membership list that drops the creator must be
// rejected unless it comes from the creator; otherwise any member could
// take the group over. The epoch and the membership must not change.
func TestGroupKeyDistFromNonCreatorRejected(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "создатель", []string{bob.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	if g := findGroup(t, bob.m); g.Epoch != 0 || len(g.Members) != 2 {
		t.Fatalf("bob: group = %+v", g)
	}

	// Bob (a member, not the creator) announces epoch 1 with a membership
	// list that excludes the creator.
	g, err := group.ParseGroupID(gid)
	if err != nil {
		t.Fatalf("ParseGroupID: %v", err)
	}
	kd := group.GroupKeyDist{
		GroupID:  g,
		Epoch:    1,
		Members:  []group.Member{memberOf(bob.id), memberOf(charlie.id)},
		GroupKey: randomGroupKey(t),
	}
	data, err := kd.Marshal()
	if err != nil {
		t.Fatalf("Marshal keydist: %v", err)
	}
	env := sealControl(t, ctx, bob, alice, TypeGroupControl, data)
	err = alice.m.HandleEnvelope(ctx, bob.id.PeerID(), env)
	if !errors.Is(err, ErrNotGroupCreator) {
		t.Fatalf("HandleEnvelope(keydist from non-creator) err = %v, want %v", err, ErrNotGroupCreator)
	}

	// Epoch and membership are untouched, and the original epoch key still
	// works: a fresh message from the creator is readable by Bob.
	gw := findGroup(t, alice.m)
	if gw.Epoch != 0 || len(gw.Members) != 2 {
		t.Fatalf("alice after rejection: group = %+v", gw)
	}
	if _, err := alice.m.SendGroupMessage(ctx, gid, "старый ключ работает"); err != nil {
		t.Fatalf("SendGroupMessage: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	msgs := groupMessages(t, bob.m, gid)
	if len(msgs) != 1 || msgs[0].Body != "старый ключ работает" {
		t.Fatalf("bob: history = %+v", msgs)
	}
}

// TestGroupKeyDistFromKickedMemberRejected: an excluded member that kept
// its local state must not be able to push a key distribution either — it
// is no longer a member anywhere, so its distribution is rejected.
func TestGroupKeyDistFromKickedMemberRejected(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "кик", []string{bob.id.PeerID(), charlie.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	deliver(t, ctx, net, "charlie", charlie)

	// The creator excludes Charlie: epoch rotates to 1, the membership of
	// everybody else prunes to [alice, bob].
	if err := alice.m.RemoveGroupMember(ctx, gid, charlie.id.PeerID()); err != nil {
		t.Fatalf("RemoveGroupMember: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)
	gb := findGroup(t, bob.m)
	if gb.Epoch != 1 || len(gb.Members) != 2 {
		t.Fatalf("bob after kick: group = %+v", gb)
	}

	g, err := group.ParseGroupID(gid)
	if err != nil {
		t.Fatalf("ParseGroupID: %v", err)
	}
	kd := group.GroupKeyDist{
		GroupID:  g,
		Epoch:    2,
		Members:  []group.Member{memberOf(charlie.id)},
		GroupKey: randomGroupKey(t),
	}
	data, err := kd.Marshal()
	if err != nil {
		t.Fatalf("Marshal keydist: %v", err)
	}

	// Against the creator: Charlie is not a member anymore.
	env := sealControl(t, ctx, charlie, alice, TypeGroupControl, data)
	if err := alice.m.HandleEnvelope(ctx, charlie.id.PeerID(), env); !errors.Is(err, ErrNotGroupMember) {
		t.Fatalf("alice err = %v, want %v", err, ErrNotGroupMember)
	}
	// Against Bob: his membership was pruned to [alice, bob] as well.
	env = sealControl(t, ctx, charlie, bob, TypeGroupControl, data)
	if err := bob.m.HandleEnvelope(ctx, charlie.id.PeerID(), env); !errors.Is(err, ErrNotGroupMember) {
		t.Fatalf("bob err = %v, want %v", err, ErrNotGroupMember)
	}

	ga := findGroup(t, alice.m)
	if ga.Epoch != 1 || len(ga.Members) != 2 {
		t.Fatalf("alice after rejection: group = %+v", ga)
	}
}

// TestGroupInviteFromNonMemberRejected: an invite for an already known
// group may only be sent by a current member of it, and an epoch advance
// inside such an invite may only come from the creator.
func TestGroupInviteFromNonMemberRejected(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "приглашение", []string{bob.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)

	g, err := group.ParseGroupID(gid)
	if err != nil {
		t.Fatalf("ParseGroupID: %v", err)
	}

	// Phase 1: Charlie (not a member at all) invites Alice into the
	// existing group with his own key.
	inv := group.GroupInvite{
		GroupID:  g,
		Epoch:    0,
		Creator:  charlie.id.PeerID(),
		Name:     "перехват",
		Members:  []group.Member{memberOf(alice.id), memberOf(charlie.id)},
		GroupKey: randomGroupKey(t),
	}
	data, err := inv.Marshal()
	if err != nil {
		t.Fatalf("Marshal invite: %v", err)
	}
	env := sealControl(t, ctx, charlie, alice, TypeGroupControl, data)
	if err := alice.m.HandleEnvelope(ctx, charlie.id.PeerID(), env); !errors.Is(err, ErrNotGroupMember) {
		t.Fatalf("invite from non-member err = %v, want %v", err, ErrNotGroupMember)
	}

	// The group is untouched: epoch 0, members [alice, bob].
	gw := findGroup(t, alice.m)
	if gw.Epoch != 0 || len(gw.Members) != 2 {
		t.Fatalf("alice after rejection: group = %+v", gw)
	}

	// Phase 2: Bob (a member, not the creator) sends an invite that
	// advances the epoch — re-keys must come from the creator only.
	inv2 := group.GroupInvite{
		GroupID:  g,
		Epoch:    1,
		Creator:  bob.id.PeerID(),
		Name:     "эпоха",
		Members:  []group.Member{memberOf(alice.id), memberOf(bob.id)},
		GroupKey: randomGroupKey(t),
	}
	data2, err := inv2.Marshal()
	if err != nil {
		t.Fatalf("Marshal invite2: %v", err)
	}
	env = sealControl(t, ctx, bob, alice, TypeGroupControl, data2)
	if err := alice.m.HandleEnvelope(ctx, bob.id.PeerID(), env); !errors.Is(err, ErrNotGroupCreator) {
		t.Fatalf("epoch-advance invite from non-creator err = %v, want %v", err, ErrNotGroupCreator)
	}

	gw = findGroup(t, alice.m)
	if gw.Epoch != 0 || len(gw.Members) != 2 {
		t.Fatalf("alice after epoch-advance rejection: group = %+v", gw)
	}
}

// TestIdleSyncDoesNotBurnRatchet: an empty gossip sync (both sides know the
// same message ids) must not seal a response: the old code advanced the
// responder's ratchet and dropped the envelope, burning a message number
// per idle reconnect and accumulating skipped keys on the peer. After
// repeated idle syncs the 1-1 channel must still deliver cleanly, with zero
// skipped keys on both sides.
func TestIdleSyncDoesNotBurnRatchet(t *testing.T) {
	ctx, net, alice, bob, _ := setup3(t)

	if _, err := alice.m.CreateGroup(ctx, "тихий синк", []string{bob.id.PeerID()}); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)

	// Three idle sync rounds between the two members: nothing is missing,
	// so no response envelope may be produced.
	for i := 0; i < 3; i++ {
		if err := alice.m.SyncWithPeer(ctx, bob.id.PeerID()); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
		deliver(t, ctx, net, "bob", bob)
		deliver(t, ctx, net, "alice", alice)
	}
	if n := countRows(t, bob.db, "skipped_keys"); n != 0 {
		t.Errorf("bob skipped_keys after idle syncs = %d, want 0", n)
	}

	// The 1-1 channel still works: Bob's first direct message arrives at
	// Alice with no skipped keys (the old code would have burned a message
	// number on the responder side and forced Alice to skip).
	if _, err := bob.m.Send(ctx, alice.id.PeerID(), "проверка канала"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	deliver(t, ctx, net, "alice", alice)
	if n := countRows(t, alice.db, "skipped_keys"); n != 0 {
		t.Errorf("alice skipped_keys after direct message = %d, want 0", n)
	}
	history, err := alice.m.History(ctx, bob.id.PeerID())
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(history) != 1 || history[0].Body != "проверка канала" {
		t.Fatalf("alice history = %+v", history)
	}
}

// TestGroupControlRedeliveryIdempotent: re-delivering the same group
// control envelope (a lost ACK makes the sender retry) must be answered
// with an ACK, not with a ratchet error: the dedup runs on the wire id in
// inbound_envelopes before the ratchet Open.
func TestGroupControlRedeliveryIdempotent(t *testing.T) {
	ctx, net, alice, bob, _ := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "повтор", []string{bob.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	invited := net.take("bob")
	if len(invited) != 1 {
		t.Fatalf("bob queue = %d envelopes, want 1", len(invited))
	}
	inviteEnv := invited[0].env

	// First delivery: the group appears and Bob acknowledges.
	if err := bob.m.HandleEnvelope(ctx, alice.id.PeerID(), inviteEnv); err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	acks := net.take("alice")
	if len(acks) != 1 || acks[0].env[1] != TypeDeliveryAck {
		t.Fatalf("alice acks after first delivery = %+v", acks)
	}

	// Second delivery of the SAME envelope (lost ACK simulation): it must
	// succeed idempotently and produce exactly one more ACK.
	if err := bob.m.HandleEnvelope(ctx, alice.id.PeerID(), inviteEnv); err != nil {
		t.Fatalf("re-delivery must be idempotent, got: %v", err)
	}
	acks = net.take("alice")
	if len(acks) != 1 || acks[0].env[1] != TypeDeliveryAck {
		t.Fatalf("alice acks after re-delivery = %+v", acks)
	}

	g := findGroup(t, bob.m)
	if g.Epoch != 0 || len(g.Members) != 2 {
		t.Fatalf("bob: group after re-delivery = %+v", g)
	}
	_ = gid
}

// TestGroupSyncChunkingLargeHistory: a sync response carrying more than
// ~70 KB of missing envelopes must be split into several sealed envelopes,
// each within the Noise frame budget, and the receiver must assemble the
// whole history from the chunks.
func TestGroupSyncChunkingLargeHistory(t *testing.T) {
	ctx, net, alice, bob, charlie := setup3(t)

	gid, err := alice.m.CreateGroup(ctx, "большая история", []string{bob.id.PeerID()})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	deliver(t, ctx, net, "bob", bob)

	// Five ~15 KB messages: more than 70 KB of history in total.
	const bodySize = 15 * 1024
	bodies := make([]string, 5)
	for i := range bodies {
		bodies[i] = strings.Repeat(string(rune('a'+i)), bodySize)
	}
	for _, b := range bodies {
		if _, err := alice.m.SendGroupMessage(ctx, gid, b); err != nil {
			t.Fatalf("SendGroupMessage: %v", err)
		}
	}
	deliver(t, ctx, net, "bob", bob)

	// Charlie joins (creator-only membership change): he gets the epoch key
	// but none of the history.
	if err := alice.m.AddGroupMember(ctx, gid, charlie.id.PeerID()); err != nil {
		t.Fatalf("AddGroupMember: %v", err)
	}
	deliver(t, ctx, net, "charlie", charlie)
	deliver(t, ctx, net, "bob", bob)
	if msgs := groupMessages(t, charlie.m, gid); len(msgs) != 0 {
		t.Fatalf("charlie history before sync = %d messages", len(msgs))
	}

	mark := net.mark()
	if err := charlie.m.SyncWithPeer(ctx, alice.id.PeerID()); err != nil {
		t.Fatalf("SyncWithPeer: %v", err)
	}
	// Alice processes the request and answers with the missing history.
	deliver(t, ctx, net, "alice", alice)
	deliver(t, ctx, net, "charlie", charlie)

	// Inspect the wire: Alice's answer to Charlie must arrive as several
	// TypeGroupSyncResp envelopes, each comfortably below the Noise frame
	// budget, together carrying the full history.
	net.mu.Lock()
	var respEnvelopes [][]byte
	for _, r := range net.log[mark:] {
		if r.src == "alice" && r.dst == "charlie" && len(r.env) > 1 && r.env[1] == TypeGroupSyncResp {
			respEnvelopes = append(respEnvelopes, r.env)
		}
	}
	net.mu.Unlock()
	if len(respEnvelopes) < 2 {
		t.Fatalf("sync responses = %d envelopes, want >= 2 (chunked)", len(respEnvelopes))
	}
	var total int
	for _, env := range respEnvelopes {
		if len(env) > 49*1024 {
			t.Errorf("sync response envelope = %d bytes, want <= 49 KiB (frame budget)", len(env))
		}
		total += len(env)
	}
	if total <= 70*1024 {
		t.Errorf("total sync response volume = %d bytes, want > 70 KiB", total)
	}

	// Charlie assembled the complete history from the chunks. The store
	// orders messages by creation time (second granularity), so compare as
	// a set: every distinct body must be present exactly once.
	msgs := groupMessages(t, charlie.m, gid)
	if len(msgs) != len(bodies) {
		t.Fatalf("charlie history = %d messages, want %d", len(msgs), len(bodies))
	}
	seen := make(map[string]bool, len(bodies))
	for _, m := range msgs {
		if m.Sender != alice.id.PeerID() {
			t.Fatalf("charlie message sender = %s, want %s", m.Sender, alice.id.PeerID())
		}
		if seen[m.Body] {
			t.Fatalf("charlie history contains duplicate body (len %d)", len(m.Body))
		}
		seen[m.Body] = true
	}
	for _, b := range bodies {
		if !seen[b] {
			t.Fatalf("charlie history is missing a message body (len %d)", len(b))
		}
	}
}
