package messenger

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"p2pchat/internal/contacts"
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