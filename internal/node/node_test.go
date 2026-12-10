package node

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"p2pchat/internal/contacts"
	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/messenger"
	"p2pchat/internal/store"
	"p2pchat/internal/transport"

	"github.com/flynn/noise"
)

func noiseDHKey(id *identity.Identity) noise.DHKey {
	return noise.DHKey{Private: id.X25519Private(), Public: id.X25519Public()}
}

// logCapture collects node log lines safely from multiple goroutines.
type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCapture) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logCapture) contains(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

func (l *logCapture) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// count returns how many lines have been logged so far; it lets a test mark
// a position and only inspect lines logged after it.
func (l *logCapture) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.lines)
}

// firstSince returns the first line logged from position idx on that
// contains substr, or "" if there is none.
func (l *logCapture) firstSince(idx int, substr string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines[idx:] {
		if strings.Contains(line, substr) {
			return line
		}
	}
	return ""
}

// countSince returns how many lines logged from position idx on contain
// substr.
func (l *logCapture) countSince(idx int, substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines[idx:] {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

func newTestIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	return id
}

func newTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "p2pchat.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func testNodeConfig(t *testing.T, id *identity.Identity, db *sql.DB, listenAddr string, logs *logCapture) Config {
	t.Helper()
	msg, err := messenger.New(db, id, nil, logs.logf)
	if err != nil {
		t.Fatalf("messenger.New: %v", err)
	}
	return Config{
		Identity:          id,
		DB:                db,
		ListenAddr:        listenAddr,
		Messenger:         msg,
		DialTimeout:       2 * time.Second,
		HandshakeTimeout:  2 * time.Second,
		KeepaliveInterval: 200 * time.Millisecond,
		InitialBackoff:    50 * time.Millisecond,
		MaxBackoff:        200 * time.Millisecond,
		RescanInterval:    50 * time.Millisecond,
		Logger:            logs.logf,
	}
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

// addCrossInvites exchanges invite strings between two databases so each side
// trusts the other.
func addCrossInvites(t *testing.T, dbA *sql.DB, idA *identity.Identity, addrA string,
	dbB *sql.DB, idB *identity.Identity, addrB string) {
	t.Helper()
	ctx := context.Background()

	sA, err := invite.Generate(idA, addrA)
	if err != nil {
		t.Fatalf("invite.Generate A: %v", err)
	}
	invA, err := invite.Parse(sA)
	if err != nil {
		t.Fatalf("invite.Parse A: %v", err)
	}
	if err := contacts.Add(ctx, dbB, invA, "alice"); err != nil {
		t.Fatalf("contacts.Add on B: %v", err)
	}

	sB, err := invite.Generate(idB, addrB)
	if err != nil {
		t.Fatalf("invite.Generate B: %v", err)
	}
	invB, err := invite.Parse(sB)
	if err != nil {
		t.Fatalf("invite.Parse B: %v", err)
	}
	if err := contacts.Add(ctx, dbA, invB, "bob"); err != nil {
		t.Fatalf("contacts.Add on A: %v", err)
	}
}

func TestPresenceOnlineOfflineReconnect(t *testing.T) {
	idA := newTestIdentity(t)
	idB := newTestIdentity(t)
	dbA := newTestDB(t)
	dbB := newTestDB(t)
	logsA := &logCapture{}
	logsB := &logCapture{}

	nodeA, err := New(testNodeConfig(t, idA, dbA, "127.0.0.1:0", logsA))
	if err != nil {
		t.Fatalf("New A: %v", err)
	}
	if err := nodeA.Start(); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Stop()

	nodeB, err := New(testNodeConfig(t, idB, dbB, "127.0.0.1:0", logsB))
	if err != nil {
		t.Fatalf("New B: %v", err)
	}
	if err := nodeB.Start(); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	addrB := nodeB.Addr()

	addCrossInvites(t, dbA, idA, nodeA.Addr(), dbB, idB, addrB)

	// Both sides must observe each other as online (one dials, the other
	// accepts inbound).
	waitFor(t, 10*time.Second, "A sees B online", func() bool { return nodeA.IsOnline(idB.PeerID()) })
	waitFor(t, 10*time.Second, "B sees A online", func() bool { return nodeB.IsOnline(idA.PeerID()) })

	// Keepalive must be exercised without killing the session: with a
	// 200ms ping interval, 600ms covers several ping/pong rounds.
	time.Sleep(600 * time.Millisecond)
	if !nodeA.IsOnline(idB.PeerID()) || !nodeB.IsOnline(idA.PeerID()) {
		t.Fatal("session dropped despite keepalive")
	}

	// Stop B: A must notice and go offline.
	if err := nodeB.Stop(); err != nil {
		t.Fatalf("Stop B: %v", err)
	}
	waitFor(t, 10*time.Second, "A sees B offline", func() bool { return !nodeA.IsOnline(idB.PeerID()) })

	// Restart B on the same address: A must reconnect automatically.
	nodeB2, err := New(testNodeConfig(t, idB, dbB, addrB, logsB))
	if err != nil {
		t.Fatalf("New B2: %v", err)
	}
	if err := nodeB2.Start(); err != nil {
		t.Fatalf("Start B2: %v", err)
	}
	defer nodeB2.Stop()

	waitFor(t, 15*time.Second, "A reconnects to B", func() bool { return nodeA.IsOnline(idB.PeerID()) })
	waitFor(t, 15*time.Second, "B sees A online again", func() bool { return nodeB2.IsOnline(idA.PeerID()) })
}

func TestMITMKeySubstitutionRejected(t *testing.T) {
	// The supervisor only dials contacts whose PeerID is greater than its
	// own, so generate identities until the victim is the lower PeerID and
	// therefore the initiator of the (doomed) connection.
	var idVictim, idBob *identity.Identity
	for {
		v, b := newTestIdentity(t), newTestIdentity(t)
		if v.PeerID() < b.PeerID() {
			idVictim, idBob = v, b
			break
		}
	}
	idAttacker := newTestIdentity(t)
	dbVictim := newTestDB(t)
	dbBob := newTestDB(t)
	logsVictim := &logCapture{}
	logsBob := &logCapture{}

	// Bob runs a node on a fixed loopback address.
	nodeBob, err := New(testNodeConfig(t, idBob, dbBob, "127.0.0.1:0", logsBob))
	if err != nil {
		t.Fatalf("New Bob: %v", err)
	}
	if err := nodeBob.Start(); err != nil {
		t.Fatalf("Start Bob: %v", err)
	}
	defer nodeBob.Stop()
	bobAddr := nodeBob.Addr()

	// The victim's contact for Bob is tampered with the attacker's keys
	// (as if the local DB was poisoned); the invite signature check at
	// import time is bypassed here on purpose to simulate storage tampering.
	tampered := contacts.Contact{
		PeerID:     idBob.PeerID(),
		Alias:      "bob",
		Addr:       bobAddr,
		Ed25519Pub: idAttacker.Ed25519Public(),
		X25519Pub:  idAttacker.X25519Public(),
	}
	if _, err := dbVictim.ExecContext(context.Background(),
		`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified)
		 VALUES (?, ?, ?, ?, ?, 0)`,
		tampered.PeerID, tampered.Alias, tampered.Addr, tampered.Ed25519Pub, tampered.X25519Pub); err != nil {
		t.Fatalf("insert tampered contact: %v", err)
	}

	nodeVictim, err := New(testNodeConfig(t, idVictim, dbVictim, "127.0.0.1:0", logsVictim))
	if err != nil {
		t.Fatalf("New victim: %v", err)
	}
	if err := nodeVictim.Start(); err != nil {
		t.Fatalf("Start victim: %v", err)
	}
	defer nodeVictim.Stop()

	// The victim must NEVER come online against Bob's real node, because the
	// handshake presents Bob's real key while the contact expects the
	// attacker's key.
	time.Sleep(2 * time.Second)
	if nodeVictim.IsOnline(idBob.PeerID()) {
		t.Fatal("victim connected despite key substitution (MITM not detected)")
	}
	if !logsVictim.contains("connect failed") || !logsVictim.contains("possible key substitution") {
		t.Errorf("expected a key-mismatch log, got:\n%s", logsVictim.String())
	}
}

// TestSupervisorStopsReconnectingOnKeyMismatch is the regression test for the
// endless-retry defect: a key mismatch is a security event, not a transient
// failure, so the supervisor must log it and STOP reconnecting instead of
// retrying forever with backoff.
func TestSupervisorStopsReconnectingOnKeyMismatch(t *testing.T) {
	// The supervisor only dials contacts whose PeerID is greater than its
	// own, so generate identities until the victim is the lower PeerID and
	// therefore the initiator of the (doomed) connection.
	var idVictim, idBob *identity.Identity
	for {
		v, b := newTestIdentity(t), newTestIdentity(t)
		if v.PeerID() < b.PeerID() {
			idVictim, idBob = v, b
			break
		}
	}
	idAttacker := newTestIdentity(t)
	dbVictim := newTestDB(t)
	dbBob := newTestDB(t)
	logsVictim := &logCapture{}
	logsBob := &logCapture{}

	nodeBob, err := New(testNodeConfig(t, idBob, dbBob, "127.0.0.1:0", logsBob))
	if err != nil {
		t.Fatalf("New Bob: %v", err)
	}
	if err := nodeBob.Start(); err != nil {
		t.Fatalf("Start Bob: %v", err)
	}
	defer nodeBob.Stop()

	// The victim's contact for Bob carries the attacker's keys (simulated
	// storage tampering; the invite signature check is bypassed on purpose).
	if _, err := dbVictim.ExecContext(context.Background(),
		`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified)
		 VALUES (?, ?, ?, ?, ?, 0)`,
		idBob.PeerID(), "bob", nodeBob.Addr(),
		idAttacker.Ed25519Public(), idAttacker.X25519Public()); err != nil {
		t.Fatalf("insert tampered contact: %v", err)
	}

	nodeVictim, err := New(testNodeConfig(t, idVictim, dbVictim, "127.0.0.1:0", logsVictim))
	if err != nil {
		t.Fatalf("New victim: %v", err)
	}
	if err := nodeVictim.Start(); err != nil {
		t.Fatalf("Start victim: %v", err)
	}
	defer nodeVictim.Stop()

	// The failed handshake must be logged as an explicit security event.
	waitFor(t, 10*time.Second, "key-mismatch security log", func() bool {
		return logsVictim.contains("SECURITY") &&
			logsVictim.contains("connect failed") &&
			logsVictim.contains("possible key substitution")
	})
	if nodeVictim.IsOnline(idBob.PeerID()) {
		t.Fatal("victim connected despite key substitution (MITM not detected)")
	}

	// With the old bug the supervisor kept dialing every backoff interval
	// (50-200ms in this config), so more failures would pile up. After the
	// fix exactly one failure is logged and the supervisor exits.
	mark := logsVictim.count()
	time.Sleep(750 * time.Millisecond)
	if n := logsVictim.countSince(mark, "connect failed"); n != 0 {
		t.Fatalf("supervisor kept reconnecting after key mismatch (%d more failures):\n%s",
			n, logsVictim.String())
	}
}

// TestSupervisorBackoffResetsAfterSuccess is the regression test for the
// backoff defect: the reconnect backoff grew monotonically and was never
// reset after a successful connection, so a failure streak after a long
// healthy session resumed at the stale (capped) delay instead of the base
// backoff.
func TestSupervisorBackoffResetsAfterSuccess(t *testing.T) {
	// The supervisor only dials contacts whose PeerID is greater than its
	// own, so generate identities until A is the dialer.
	var idA, idB *identity.Identity
	for {
		a, b := newTestIdentity(t), newTestIdentity(t)
		if a.PeerID() < b.PeerID() {
			idA, idB = a, b
			break
		}
	}
	dbA := newTestDB(t)
	dbB := newTestDB(t)
	logsA := &logCapture{}
	logsB := &logCapture{}

	// Reserve an address for Bob and release it again: the supervisor's
	// first dial attempts hit a dead port, so the backoff grows to its cap.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve addr: %v", err)
	}
	bobAddr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release addr: %v", err)
	}

	// Bob's contact in A's DB points at the reserved (dead) address with
	// Bob's real keys.
	if _, err := dbA.ExecContext(context.Background(),
		`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified)
		 VALUES (?, ?, ?, ?, ?, 1)`,
		idB.PeerID(), "bob", bobAddr, idB.Ed25519Public(), idB.X25519Public()); err != nil {
		t.Fatalf("insert contact: %v", err)
	}

	nodeA, err := New(testNodeConfig(t, idA, dbA, "127.0.0.1:0", logsA))
	if err != nil {
		t.Fatalf("New A: %v", err)
	}
	if err := nodeA.Start(); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Stop()

	// Bob must know A as well, or he would reject A's inbound session at
	// the key lookup. (Bob never dials A: A owns the lower PeerID.)
	if _, err := dbB.ExecContext(context.Background(),
		`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified)
		 VALUES (?, ?, ?, ?, ?, 1)`,
		idA.PeerID(), "alice", nodeA.Addr(), idA.Ed25519Public(), idA.X25519Public()); err != nil {
		t.Fatalf("insert contact on B: %v", err)
	}

	// With InitialBackoff=50ms and MaxBackoff=200ms the third failed dial
	// logs the capped delay; that proves the backoff grew past the base.
	waitFor(t, 10*time.Second, "backoff reaches the cap", func() bool {
		return logsA.contains("retrying in 200ms")
	})

	// Bob comes up on the reserved address: the supervisor connects, so the
	// next failure streak must start from the base backoff again.
	nodeB, err := New(testNodeConfig(t, idB, dbB, bobAddr, logsB))
	if err != nil {
		t.Fatalf("New B: %v", err)
	}
	if err := nodeB.Start(); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Stop()
	waitFor(t, 10*time.Second, "A connects to B", func() bool {
		return nodeA.IsOnline(idB.PeerID())
	})

	// Take Bob down again. The supervisor reconnects InitialBackoff after
	// the drop; the FIRST failed dial must log the reset base backoff
	// (50ms), not the stale capped value (200ms) from the earlier streak.
	mark := logsA.count()
	if err := nodeB.Stop(); err != nil {
		t.Fatalf("Stop B: %v", err)
	}
	waitFor(t, 10*time.Second, "reconnect attempt after the drop", func() bool {
		return logsA.countSince(mark, "connect failed") > 0
	})
	if line := logsA.firstSince(mark, "connect failed"); !strings.Contains(line, "retrying in 50ms") {
		t.Errorf("first reconnect after a successful session used a stale backoff: %q", line)
	}
}

func TestInboundFromUnknownPeerRejected(t *testing.T) {
	idLocal := newTestIdentity(t)
	idStranger := newTestIdentity(t)
	dbLocal := newTestDB(t)
	logs := &logCapture{}

	nodeLocal, err := New(testNodeConfig(t, idLocal, dbLocal, "127.0.0.1:0", logs))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := nodeLocal.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer nodeLocal.Stop()

	// A stranger that is not in the contact list performs a full handshake.
	// The node must reject it at the lookup stage and mark nobody online.
	strangerKey := transport.RemoteContact{
		PeerID:  idLocal.PeerID(),
		Ed25519: idLocal.Ed25519Public(),
		X25519:  idLocal.X25519Public(),
	}
	sess, err := transport.Dial(context.Background(), nodeLocal.Addr(),
		noiseDHKey(idStranger), strangerKey,
		transport.Options{DialTimeout: 2 * time.Second, HandshakeTimeout: 2 * time.Second})
	if err != nil {
		// The node may close the connection before Dial even returns; that
		// is an acceptable rejection too.
		t.Logf("stranger dial rejected immediately: %v", err)
	} else {
		// Even if the handshake completed locally, the session is dead:
		// the node closed it after the failed lookup.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := sess.Recv(); err != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		sess.Close()
	}

	waitFor(t, 5*time.Second, "stranger rejected in logs", func() bool {
		return logs.contains("rejected inbound connection")
	})
	if len(nodeLocal.OnlinePeers()) != 0 {
		t.Errorf("online peers after stranger connection: %v", nodeLocal.OnlinePeers())
	}
}
