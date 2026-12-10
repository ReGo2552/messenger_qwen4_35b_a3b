package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/messenger"
	"p2pchat/internal/node"
	"p2pchat/internal/store"
)

// This file holds the full end-to-end suite required by the spec's final
// stage: two nodes exchanging messages over the API, offline delivery, a
// restart of both nodes mid-conversation, typing/read signals across the
// wire, and rejection of a substituted peer key.

// --- helpers -------------------------------------------------------------------

// e2eLog collects node log lines safely from multiple goroutines.
type e2eLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *e2eLog) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.buf, format+"\n", args...)
}

func (l *e2eLog) contains(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.buf.String(), substr)
}

func (l *e2eLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// waitCond polls cond until it returns true or the timeout expires.
func waitCond(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

// startNode builds and starts a bare P2P node (no API server) over the given
// identity and database. node.New wires the messenger's Sender to the node,
// so restarting a node over the same database resumes delivery.
func startNode(t *testing.T, id *identity.Identity, db *sql.DB, msg *messenger.Messenger,
	addr string, logs func(string, ...any), onPresence func(string, bool)) *node.Node {
	t.Helper()
	n, err := node.New(node.Config{
		Identity:        id,
		DB:              db,
		ListenAddr:      addr,
		Messenger:       msg,
		Logger:          logs,
		PresenceChanged: onPresence,
		RescanInterval:  500 * time.Millisecond,
		FlushInterval:   500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("node new: %v", err)
	}
	if err := n.Start(); err != nil {
		t.Fatalf("node start: %v", err)
	}
	t.Cleanup(func() { _ = n.Stop() })
	return n
}

// e2ePeer bundles everything one test node owns: identity, storage, engine,
// P2P node, API server and its WS event subscription.
type e2ePeer struct {
	name   string
	id     *identity.Identity
	db     *sql.DB
	msg    *messenger.Messenger
	node   *node.Node
	srv    *Server
	events *wsEvents
}

func (p *e2ePeer) peerID() string { return p.id.PeerID() }

// startE2EPair starts alice and bob with full API servers and WS
// subscriptions, then returns them ordered so that the FIRST peer is the
// ratchet initiator (the side with the smaller static X25519 public key).
// Either side may seal the first message; the ordering is for determinism.
func startE2EPair(t *testing.T) (sender, receiver *e2ePeer) {
	t.Helper()
	aliceID, aliceDB, aliceMsg, aliceNode, aliceSrv := startPeer(t, "alice")
	bobID, bobDB, bobMsg, bobNode, bobSrv := startPeer(t, "bob")
	alice := &e2ePeer{name: "alice", id: aliceID, db: aliceDB, msg: aliceMsg,
		node: aliceNode, srv: aliceSrv, events: subscribeEvents(t, aliceSrv)}
	bob := &e2ePeer{name: "bob", id: bobID, db: bobDB, msg: bobMsg,
		node: bobNode, srv: bobSrv, events: subscribeEvents(t, bobSrv)}
	if bytes.Compare(aliceID.X25519Public(), bobID.X25519Public()) <= 0 {
		return alice, bob
	}
	return bob, alice
}

// addEachOther exchanges invite strings through both APIs so the two daemons
// trust each other.
func addEachOther(t *testing.T, a, b *e2ePeer) {
	t.Helper()
	invA, err := invite.Generate(a.id, a.node.Addr())
	if err != nil {
		t.Fatal(err)
	}
	resp := apiPost(t, b.srv, "/api/v1/contacts", map[string]string{
		"invite": invA, "alias": a.name,
	}, contactJSON{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%s add %s: status %d", b.name, a.name, resp.StatusCode)
	}
	resp.Body.Close()

	invB, err := invite.Generate(b.id, b.node.Addr())
	if err != nil {
		t.Fatal(err)
	}
	resp = apiPost(t, a.srv, "/api/v1/contacts", map[string]string{
		"invite": invB, "alias": b.name,
	}, contactJSON{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%s add %s: status %d", a.name, b.name, resp.StatusCode)
	}
	resp.Body.Close()
}

// waitSessionOnline waits until both nodes report each other online.
func waitSessionOnline(t *testing.T, a, b *e2ePeer) {
	t.Helper()
	waitCond(t, 15*time.Second, "P2P session up", func() bool {
		return a.node.IsOnline(b.peerID()) && b.node.IsOnline(a.peerID())
	})
}

type sendOut struct {
	MsgID string `json:"msg_id"`
}

type readOut struct {
	Marked int `json:"marked"`
}

type histOut struct {
	Messages []messageJSON `json:"messages"`
}

// --- typing and read receipts ---------------------------------------------------

func TestEndToEndTypingAndRead(t *testing.T) {
	sender, receiver := startE2EPair(t)
	addEachOther(t, sender, receiver)
	waitSessionOnline(t, sender, receiver)

	// The initiator sends the bootstrapping message.
	sresp := apiPost(t, sender.srv, "/api/v1/messages", map[string]string{
		"to": receiver.name, "body": "bootstrap",
	}, sendOut{})
	if sresp.StatusCode != http.StatusAccepted {
		t.Fatalf("send: status %d", sresp.StatusCode)
	}
	sent := decode[sendOut](t, sresp)
	if sent.MsgID == "" {
		t.Fatal("empty msg_id in send response")
	}

	// The receiver gets the message; the sender gets the delivery ACK.
	ev := waitForEvent(t, receiver.events, EventMessage, 15*time.Second)
	if ev.Body != "bootstrap" {
		t.Fatalf("event body = %q, want %q", ev.Body, "bootstrap")
	}
	waitForEvent(t, sender.events, EventDelivered, 15*time.Second)

	// Typing: after receiving, the responder has a ratchet sending chain, so
	// its typing signal is sealed and authenticated. The initiator's WS
	// stream must show it as a typing event for the responder.
	tr := apiPost(t, receiver.srv, "/api/v1/typing", map[string]string{"peer": sender.name}, map[string]string{})
	if tr.StatusCode != http.StatusAccepted {
		t.Fatalf("typing: status %d", tr.StatusCode)
	}
	tr.Body.Close()
	tev := waitForEvent(t, sender.events, EventTyping, 15*time.Second)
	if tev.PeerID != receiver.peerID() {
		t.Fatalf("typing event peer = %q, want %q", tev.PeerID, receiver.peerID())
	}

	// Read receipt: the responder marks the conversation read, which must
	// flip the initiator's outbound message to read.
	rresp := apiPost(t, receiver.srv, "/api/v1/read", map[string]string{"peer": sender.name}, readOut{})
	if rresp.StatusCode != http.StatusOK {
		t.Fatalf("read: status %d", rresp.StatusCode)
	}
	if ro := decode[readOut](t, rresp); ro.Marked != 1 {
		t.Fatalf("marked = %d, want 1", ro.Marked)
	}
	rev := waitForEvent(t, sender.events, EventRead, 15*time.Second)
	if rev.MsgID != sent.MsgID {
		t.Fatalf("read event msg_id = %q, want %q", rev.MsgID, sent.MsgID)
	}

	// The initiator's stored history now reports the message as read.
	h := decode[histOut](t, apiGet(t, sender.srv, "/api/v1/history?peer="+receiver.name, nil))
	if len(h.Messages) != 1 || h.Messages[0].Status != "read" {
		t.Fatalf("sender history: %+v", h.Messages)
	}

	// A second typing burst still works after the receipt advanced the
	// chains (sequential signal numbers on the same sending chain).
	tr2 := apiPost(t, receiver.srv, "/api/v1/typing", map[string]string{"peer": sender.name}, map[string]string{})
	if tr2.StatusCode != http.StatusAccepted {
		t.Fatalf("typing 2: status %d", tr2.StatusCode)
	}
	tr2.Body.Close()
	waitForEvent(t, sender.events, EventTyping, 15*time.Second)
}

// --- offline delivery and restart of both nodes -----------------------------------

func TestEndToEndOfflineDeliveryAndRestart(t *testing.T) {
	sender, receiver := startE2EPair(t)
	addEachOther(t, sender, receiver)
	waitSessionOnline(t, sender, receiver)

	// Take the receiver down: the sender's next message must stay pending.
	receiverAddr := receiver.node.Addr()
	if err := receiver.node.Stop(); err != nil {
		t.Fatalf("stop receiver node: %v", err)
	}
	waitCond(t, 15*time.Second, "sender sees receiver offline", func() bool {
		return !sender.node.IsOnline(receiver.peerID())
	})

	sresp := apiPost(t, sender.srv, "/api/v1/messages", map[string]string{
		"to": receiver.name, "body": "while offline",
	}, sendOut{})
	if sresp.StatusCode != http.StatusAccepted {
		t.Fatalf("send: status %d", sresp.StatusCode)
	}
	sent := decode[sendOut](t, sresp)

	h := decode[histOut](t, apiGet(t, sender.srv, "/api/v1/history?peer="+receiver.name, nil))
	if len(h.Messages) != 1 || h.Messages[0].Status != "pending" || h.Messages[0].MsgID != sent.MsgID {
		t.Fatalf("history while receiver offline: %+v", h.Messages)
	}

	// Restart the receiver on the same address. The sender must reconnect
	// and flush the outbox; the message arrives and the ACK flips it to
	// delivered on the sender side.
	receiver.node = startNode(t, receiver.id, receiver.db, receiver.msg, receiverAddr,
		func(string, ...any) {}, receiver.srv.OnPresence)
	receiver.srv.SetNode(receiver.node)

	waitForEvent(t, sender.events, EventDelivered, 20*time.Second)

	h = decode[histOut](t, apiGet(t, sender.srv, "/api/v1/history?peer="+receiver.name, nil))
	if len(h.Messages) != 1 || h.Messages[0].Status != "delivered" {
		t.Fatalf("sender history after restart: %+v", h.Messages)
	}
	hb := decode[histOut](t, apiGet(t, receiver.srv, "/api/v1/history?peer="+sender.name, nil))
	if len(hb.Messages) != 1 || hb.Messages[0].Body != "while offline" {
		t.Fatalf("receiver history after restart: %+v", hb.Messages)
	}

	// The receiver's WS stream shows the offline message that was just
	// delivered. It was broadcast before the ACK reached the sender, so it
	// is already queued ahead of any later event on the same connection.
	evOff := waitForEvent(t, receiver.events, EventMessage, 20*time.Second)
	if evOff.Body != "while offline" {
		t.Fatalf("event body = %q, want %q", evOff.Body, "while offline")
	}

	// Restart BOTH nodes on their original addresses and keep talking: the
	// ratchet state must survive the restart on both sides.
	senderAddr := sender.node.Addr()
	sender.node.Stop()
	receiver.node.Stop()
	sender.node = startNode(t, sender.id, sender.db, sender.msg, senderAddr,
		func(string, ...any) {}, sender.srv.OnPresence)
	receiver.node = startNode(t, receiver.id, receiver.db, receiver.msg, receiverAddr,
		func(string, ...any) {}, receiver.srv.OnPresence)
	sender.srv.SetNode(sender.node)
	receiver.srv.SetNode(receiver.node)

	waitSessionOnline(t, sender, receiver)

	sresp2 := apiPost(t, sender.srv, "/api/v1/messages", map[string]string{
		"to": receiver.name, "body": "after full restart",
	}, sendOut{})
	if sresp2.StatusCode != http.StatusAccepted {
		t.Fatalf("send after restart: status %d", sresp2.StatusCode)
	}
	sresp2.Body.Close()

	ev2 := waitForEvent(t, receiver.events, EventMessage, 20*time.Second)
	if ev2.Body != "after full restart" {
		t.Fatalf("event body = %q, want %q", ev2.Body, "after full restart")
	}
	waitForEvent(t, sender.events, EventDelivered, 20*time.Second)
}

// --- key substitution rejection ---------------------------------------------------

func TestEndToEndKeySubstitutionRejected(t *testing.T) {
	// The supervisor only dials contacts whose PeerID is greater than its
	// own, so generate identities until the victim is the lower PeerID and
	// therefore the initiator of the (doomed) connection.
	var idBob, idVictim *identity.Identity
	for {
		b, v := newTestIdentity(t), newTestIdentity(t)
		if v.PeerID() < b.PeerID() {
			idBob, idVictim = b, v
			break
		}
	}
	idAttacker := newTestIdentity(t)

	dbBob, err := store.Open(filepath.Join(t.TempDir(), "bob.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dbBob.Close() })
	msgBob, err := messenger.New(dbBob, idBob, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	logsBob := &e2eLog{}
	nodeBob := startNode(t, idBob, dbBob, msgBob, "127.0.0.1:0", logsBob.logf, nil)

	// The victim's contact for bob is poisoned with the attacker's keys
	// (simulating local storage tampering; the invite signature check is
	// bypassed on purpose). The victim's daemon API is attached so the test
	// can assert the rejection is visible through the API as well.
	dbVictim, err := store.Open(filepath.Join(t.TempDir(), "victim.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dbVictim.Close() })
	msgVictim, err := messenger.New(dbVictim, idVictim, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dbVictim.ExecContext(context.Background(),
		`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified)
		 VALUES (?, ?, ?, ?, ?, 0)`,
		idBob.PeerID(), "bob", nodeBob.Addr(),
		idAttacker.Ed25519Public(), idAttacker.X25519Public()); err != nil {
		t.Fatalf("insert tampered contact: %v", err)
	}
	logsVictim := &e2eLog{}
	nodeVictim := startNode(t, idVictim, dbVictim, msgVictim, "127.0.0.1:0", logsVictim.logf, nil)

	srvVictim, err := New(Options{
		Identity:  idVictim,
		DB:        dbVictim,
		Messenger: msgVictim,
		UIAddr:    "127.0.0.1:0",
		Token:     testToken,
	})
	if err != nil {
		t.Fatalf("daemon new: %v", err)
	}
	srvVictim.SetNode(nodeVictim)
	if err := srvVictim.Start(); err != nil {
		t.Fatalf("daemon start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srvVictim.Stop(ctx)
	})

	// Give the supervisor time to fail the handshake repeatedly.
	time.Sleep(2 * time.Second)

	if nodeVictim.IsOnline(idBob.PeerID()) {
		t.Fatal("victim connected despite key substitution (MITM not detected)")
	}
	if !logsVictim.contains("connect failed") || !logsVictim.contains("possible key substitution") {
		t.Errorf("expected a key-mismatch log, got:\n%s", logsVictim.String())
	}

	// Through the API the tampered contact stays offline and nobody is
	// listed as present.
	type presenceEntry struct {
		PeerID string `json:"peer_id"`
		Online bool   `json:"online"`
	}
	p := decode[struct {
		Presence []presenceEntry `json:"presence"`
	}](t, apiGet(t, srvVictim, "/api/v1/presence", nil))
	if len(p.Presence) != 0 {
		t.Fatalf("presence after key substitution: %+v", p.Presence)
	}
}
