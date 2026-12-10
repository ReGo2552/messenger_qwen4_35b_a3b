package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"p2pchat/internal/contacts"
	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/messenger"
	"p2pchat/internal/node"
	"p2pchat/internal/store"

	"github.com/coder/websocket"
)

const testToken = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func newTestIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return id
}

// startPeer builds identity + DB + messenger + node + API server for one
// test node, all on loopback with ephemeral ports.
func startPeer(t *testing.T, name string) (*identity.Identity, *sql.DB, *messenger.Messenger, *node.Node, *Server) {
	t.Helper()
	dir := t.TempDir()
	id := newTestIdentity(t)
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	msg, err := messenger.New(db, id, nil, func(string, ...any) {})
	if err != nil {
		t.Fatalf("messenger: %v", err)
	}

	srv, err := New(Options{
		Identity:  id,
		DB:        db,
		Messenger: msg,
		UIAddr:    "127.0.0.1:0",
		Token:     testToken,
	})
	if err != nil {
		t.Fatalf("daemon new: %v", err)
	}

	n, err := node.New(node.Config{
		Identity:        id,
		DB:              db,
		ListenAddr:      "127.0.0.1:0",
		Messenger:       msg,
		Logger:          func(string, ...any) {},
		PresenceChanged: srv.OnPresence,
		RescanInterval:  500 * time.Millisecond,
		FlushInterval:   500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("node new: %v", err)
	}
	srv.SetNode(n)
	if err := n.Start(); err != nil {
		t.Fatalf("node start: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("daemon start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
		_ = n.Stop()
	})
	t.Logf("peer %s: peerID=%s p2p=%s api=%s", name, id.PeerID(), n.Addr(), srv.Addr())
	return id, db, msg, n, srv
}

func apiURL(srv *Server, path string) string {
	return "http://" + srv.Addr() + path
}

func apiGet(t *testing.T, srv *Server, path string, out any) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, apiURL(srv, path), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

func apiPost(t *testing.T, srv *Server, path string, body any, out any) *http.Response {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, apiURL(srv, path), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func decode[T any](t *testing.T, resp *http.Response) T {
	t.Helper()
	defer resp.Body.Close()
	var v T
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return v
}

func TestTokenPersistedAndReused(t *testing.T) {
	dir := t.TempDir()
	id := newTestIdentity(t)
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	msg, err := messenger.New(db, id, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	srv1, err := New(Options{Identity: id, DB: db, Messenger: msg, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(dir, TokenFileName)
	data, err := os.ReadFile(tokPath)
	if err != nil {
		t.Fatalf("token file not written: %v", err)
	}
	if string(data) != srv1.Token() {
		t.Fatalf("token file %q != server token %q", data, srv1.Token())
	}
	if fi, err := os.Stat(tokPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %v, want 0600", fi.Mode().Perm())
	}

	srv2, err := New(Options{Identity: id, DB: db, Messenger: msg, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if srv2.Token() != srv1.Token() {
		t.Fatal("token changed between restarts")
	}
}

func TestNonLoopbackUIAddrRejected(t *testing.T) {
	id := newTestIdentity(t)
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	msg, _ := messenger.New(db, id, nil, nil)

	for _, addr := range []string{"0.0.0.0:9999", "192.168.1.10:9999", "localhost:9999"} {
		_, err := New(Options{Identity: id, DB: db, Messenger: msg, UIAddr: addr, Token: testToken})
		if err == nil {
			t.Fatalf("UIAddr %q accepted, want rejection", addr)
		}
	}
}

func TestAuthRequired(t *testing.T) {
	_, _, _, _, srv := startPeer(t, "alice")

	// No token: 401 on REST and WS.
	resp, err := http.Get(apiURL(srv, "/api/v1/contacts"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("contacts without token: status %d, want 401", resp.StatusCode)
	}

	wsURL := "ws://" + srv.Addr() + "/api/v1/events"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, err = websocket.Dial(ctx, wsURL, nil)
	if err == nil {
		t.Fatal("WS without token connected, want rejection")
	}

	// Wrong token: 401.
	req, _ := http.NewRequest(http.MethodGet, apiURL(srv, "/api/v1/contacts"), nil)
	req.Header.Set("Authorization", "Bearer deadbeef")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("contacts with wrong token: status %d, want 401", resp.StatusCode)
	}
}

func TestContactsAddSafetyVerify(t *testing.T) {
	_, aliceDB, _, _, aliceSrv := startPeer(t, "alice")
	bobID, bobDB, _, _, _ := startPeer(t, "bob")

	// Build Bob's invite and add him through Alice's API.
	inv, err := invite.Generate(bobID, "127.0.0.1:9999")
	if err != nil {
		t.Fatal(err)
	}
	_ = bobDB

	resp := apiPost(t, aliceSrv, "/api/v1/contacts", map[string]string{
		"invite": inv,
		"alias":  "bob",
	}, contactJSON{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("add contact: status %d", resp.StatusCode)
	}
	added := decode[contactJSON](t, resp)
	if added.PeerID != bobID.PeerID() || added.Alias != "bob" || added.Verified {
		t.Fatalf("unexpected contact: %+v", added)
	}

	// The contact list shows Bob.
	type listOut struct {
		Contacts []contactJSON `json:"contacts"`
	}
	lout := decode[listOut](t, apiGet(t, aliceSrv, "/api/v1/contacts", nil))
	if len(lout.Contacts) != 1 || lout.Contacts[0].PeerID != bobID.PeerID() {
		t.Fatalf("unexpected list: %+v", lout.Contacts)
	}

	// Safety number is deterministic and visible via the API.
	var raw map[string]any
	sresp := apiGet(t, aliceSrv, "/api/v1/safety?peer=bob", nil)
	if sresp.StatusCode != 200 {
		t.Fatalf("safety: status %d", sresp.StatusCode)
	}
	mustDecodeJSON(t, sresp, &raw)
	sresp.Body.Close()
	if raw["safety_number"] == nil || raw["safety_number"] == "" {
		t.Fatal("empty safety number")
	}

	// Confirm verification: the flag must land in the database.
	vresp := apiPost(t, aliceSrv, "/api/v1/verify", map[string]any{
		"peer": "bob", "verified": true,
	}, contactJSON{})
	if vresp.StatusCode != 200 {
		t.Fatalf("verify: status %d", vresp.StatusCode)
	}
	vresp.Body.Close()

	c, err := contacts.GetByPeerID(context.Background(), aliceDB, bobID.PeerID())
	if err != nil {
		t.Fatal(err)
	}
	if !c.Verified {
		t.Fatal("verified flag not persisted")
	}
}

func mustDecodeJSON(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("decode: %v", err)
	}
}

// wsEvents is a test WebSocket subscription that collects events in order.
type wsEvents struct {
	t    *testing.T
	conn *websocket.Conn
}

func (w *wsEvents) next(ctx context.Context) Event {
	w.t.Helper()
	for {
		_, data, err := w.conn.Read(ctx)
		if err != nil {
			w.t.Fatalf("ws read: %v", err)
		}
		var ev Event
		if err := json.Unmarshal(data, &ev); err != nil {
			w.t.Fatalf("ws decode: %v", err)
		}
		return ev
	}
}

// subscribeEvents opens an authenticated WS subscription to a daemon.
func subscribeEvents(t *testing.T, srv *Server) *wsEvents {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	u := "ws://" + srv.Addr() + "/api/v1/events?token=" + testToken
	conn, _, err := websocket.Dial(ctx, u, nil)
	cancel()
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	t.Cleanup(func() { conn.Close(websocket.StatusNormalClosure, "test done") })
	return &wsEvents{t: t, conn: conn}
}

// waitForEvent reads events until one of the given type arrives or the
// timeout expires; other event types (presence, contact) are skipped.
func waitForEvent(t *testing.T, w *wsEvents, typ string, timeout time.Duration) Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ev := w.next(ctx)
		if ev.Type == typ {
			return ev
		}
	}
	t.Fatalf("timeout waiting for %q event", typ)
	return Event{}
}

// TestEndToEndViaAPI runs two full nodes with API servers, exchanges a
// message over the API, and checks the WS event streams on both sides
// (inbound message, delivery confirmation) plus the stored history.
func TestEndToEndViaAPI(t *testing.T) {
	aliceID, _, _, aliceNode, aliceSrv := startPeer(t, "alice")
	bobID, _, _, bobNode, bobSrv := startPeer(t, "bob")

	// Both sides add each other through their APIs.
	invA, err := invite.Generate(aliceID, aliceNode.Addr())
	if err != nil {
		t.Fatal(err)
	}
	resp := apiPost(t, bobSrv, "/api/v1/contacts", map[string]string{
		"invite": invA, "alias": "alice",
	}, contactJSON{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bob add alice: status %d", resp.StatusCode)
	}
	resp.Body.Close()

	invB, err := invite.Generate(bobID, bobNode.Addr())
	if err != nil {
		t.Fatal(err)
	}
	resp = apiPost(t, aliceSrv, "/api/v1/contacts", map[string]string{
		"invite": invB, "alias": "bob",
	}, contactJSON{})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("alice add bob: status %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Subscribe WS clients before any traffic.
	aliceEvents := subscribeEvents(t, aliceSrv)
	bobEvents := subscribeEvents(t, bobSrv)

	// The ratchet initiator is the side with the smaller static X25519
	// public key; only that side can seal the first message.
	senderSrv, senderName, senderEvents := aliceSrv, "alice", aliceEvents
	receiverSrv, receiverName, receiverEvents := bobSrv, "bob", bobEvents
	if bytes.Compare(aliceID.X25519Public(), bobID.X25519Public()) > 0 {
		senderSrv, senderName, senderEvents = bobSrv, "bob", bobEvents
		receiverSrv, receiverName, receiverEvents = aliceSrv, "alice", aliceEvents
	}

	// Sender sends through the API to the receiver.
	sresp := apiPost(t, senderSrv, "/api/v1/messages", map[string]string{
		"to": receiverName, "body": "hello over the API",
	}, map[string]string{})
	if sresp.StatusCode != http.StatusAccepted {
		t.Fatalf("send: status %d", sresp.StatusCode)
	}
	sresp.Body.Close()

	// Receiver's WS stream gets the message event.
	ev := waitForEvent(t, receiverEvents, EventMessage, 10*time.Second)
	if ev.Body != "hello over the API" {
		t.Fatalf("event body = %q", ev.Body)
	}

	// Sender's WS stream gets the delivery confirmation.
	waitForEvent(t, senderEvents, EventDelivered, 10*time.Second)

	// History over the API shows the conversation on both sides.
	type histOut struct {
		Messages []messageJSON `json:"messages"`
	}
	h := decode[histOut](t, apiGet(t, receiverSrv, "/api/v1/history?peer="+senderName, nil))
	if len(h.Messages) != 1 || h.Messages[0].Body != "hello over the API" {
		t.Fatalf("receiver history: %+v", h.Messages)
	}
	h2 := decode[histOut](t, apiGet(t, senderSrv, "/api/v1/history?peer="+receiverName, nil))
	if len(h2.Messages) != 1 || h2.Messages[0].Status != "delivered" {
		t.Fatalf("sender history: %+v", h2.Messages)
	}
}
