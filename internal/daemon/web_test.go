package daemon

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/node"
)

// TestEmbeddedUIAssetsServed checks that the go:embed web UI is reachable
// at "/" without a token (the assets carry no secret), carries the security
// headers, and that all three assets resolve.
func TestEmbeddedUIAssetsServed(t *testing.T) {
	_, _, _, _, srv := startPeer(t, "alice")

	for _, path := range []string{"/", "/style.css", "/app.js"} {
		resp, err := http.Get(apiURL(srv, path))
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("GET %s: status %d, want 200", path, resp.StatusCode)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") {
			t.Errorf("GET %s: CSP missing script-src self restriction: %q", path, csp)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s: missing nosniff header", path)
		}
		resp.Body.Close()
	}

	resp, err := http.Get(apiURL(srv, "/"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("content type = %q, want text/html", ct)
	}
}

// TestInviteEndpoint checks that GET /api/v1/invite returns a valid invite
// for this node carrying its live listen address.
func TestInviteEndpoint(t *testing.T) {
	id, _, _, n, srv := startPeer(t, "alice")

	resp := apiGet(t, srv, "/api/v1/invite", nil)
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("invite: status %d", resp.StatusCode)
	}
	out := decode[map[string]string](t, resp)
	inv, err := invite.Parse(out["invite"])
	if err != nil {
		t.Fatalf("parse invite: %v", err)
	}
	if inv.PeerID != id.PeerID() {
		t.Fatalf("invite peer = %s, want %s", inv.PeerID, id.PeerID())
	}
	if inv.Addr != n.Addr() {
		t.Fatalf("invite addr = %s, want node addr %s", inv.Addr, n.Addr())
	}
}

// TestSendMessageMsgIDAndEchoes verifies the wire-level plumbing the web UI
// relies on: the send response carries the hex msg id, the receiver's WS
// stream carries the same id, and the delivery event references it too.
func TestSendMessageMsgIDAndEchoes(t *testing.T) {
	aliceID, _, _, aliceNode, aliceSrv := startPeer(t, "alice")
	bobID, _, _, bobNode, bobSrv := startPeer(t, "bob")

	addContactViaAPI(t, bobSrv, aliceID, aliceNode, "alice")
	addContactViaAPI(t, aliceSrv, bobID, bobNode, "bob")

	aliceEvents := subscribeEvents(t, aliceSrv)
	bobEvents := subscribeEvents(t, bobSrv)

	// Either side may seal the first message; the sender is the side with
	// the smaller X25519 pub (the ratchet initiator), for determinism.
	senderSrv, senderName := aliceSrv, "alice"
	receiverSrv, receiverName := bobSrv, "bob"
	receiverEvents := bobEvents
	senderEvents := aliceEvents
	if bytes.Compare(bobID.X25519Public(), aliceID.X25519Public()) < 0 {
		senderSrv, senderName = bobSrv, "bob"
		receiverSrv, receiverName = aliceSrv, "alice"
		receiverEvents = aliceEvents
		senderEvents = bobEvents
	}

	sresp := apiPost(t, senderSrv, "/api/v1/messages", map[string]string{
		"to": receiverName, "body": "msg id plumbing",
	}, map[string]string{})
	if sresp.StatusCode != http.StatusAccepted {
		sresp.Body.Close()
		t.Fatalf("send: status %d", sresp.StatusCode)
	}
	sendOut := decode[map[string]string](t, sresp)
	sentID := sendOut["msg_id"]
	if len(sentID) != 32 {
		t.Fatalf("send response msg_id = %q, want 32 hex chars", sentID)
	}
	if _, err := hex.DecodeString(sentID); err != nil {
		t.Fatalf("msg_id not hex: %v", err)
	}

	// Receiver WS stream: message event with the same wire id.
	ev := waitForEvent(t, receiverEvents, EventMessage, 10*time.Second)
	if ev.MsgID != sentID {
		t.Fatalf("receiver event msg_id = %q, want %q", ev.MsgID, sentID)
	}
	if ev.Body != "msg id plumbing" {
		t.Fatalf("receiver event body = %q", ev.Body)
	}

	// Sender WS stream: delivered event referencing the same message.
	dev := waitForEvent(t, senderEvents, EventDelivered, 10*time.Second)
	if dev.MsgID != sentID {
		t.Fatalf("delivered event msg_id = %q, want %q", dev.MsgID, sentID)
	}

	// History carries the msg id on the receiver side.
	type histOut struct {
		Messages []messageJSON `json:"messages"`
	}
	h := decode[histOut](t, apiGet(t, receiverSrv, "/api/v1/history?peer="+senderName, nil))
	if len(h.Messages) != 1 || h.Messages[0].MsgID != sentID {
		t.Fatalf("receiver history: %+v", h.Messages)
	}
}

// TestUnreadCountsAndMarkRead verifies the unread counter lifecycle used by
// the web UI: inbound messages count as unread, POST /read clears them.
func TestUnreadCountsAndMarkRead(t *testing.T) {
	aliceID, _, _, aliceNode, aliceSrv := startPeer(t, "alice")
	bobID, _, _, bobNode, bobSrv := startPeer(t, "bob")

	addContactViaAPI(t, bobSrv, aliceID, aliceNode, "alice")
	addContactViaAPI(t, aliceSrv, bobID, bobNode, "bob")

	// Sender is the ratchet initiator (smaller X25519 pub), for
	// determinism; either side could send first.
	senderSrv, senderName := aliceSrv, "alice"
	receiverSrv, receiverName := bobSrv, "bob"
	if bytes.Compare(bobID.X25519Public(), aliceID.X25519Public()) < 0 {
		senderSrv, senderName = bobSrv, "bob"
		receiverSrv, receiverName = aliceSrv, "alice"
	}

	type listOut struct {
		Contacts []contactJSON `json:"contacts"`
	}
	unreadOf := func(srv *Server, peer string) int {
		t.Helper()
		l := decode[listOut](t, apiGet(t, srv, "/api/v1/contacts", nil))
		for _, c := range l.Contacts {
			if c.PeerID == peer {
				return c.Unread
			}
		}
		t.Fatalf("contact %s not in list %+v", peer, l.Contacts)
		return -1
	}

	senderPeer := aliceID.PeerID()
	receiverPeer := bobID.PeerID()
	if senderName == "bob" {
		senderPeer, receiverPeer = bobID.PeerID(), aliceID.PeerID()
	}

	if got := unreadOf(receiverSrv, senderPeer); got != 0 {
		t.Fatalf("unread before messages = %d, want 0", got)
	}

	// Wait for both messages to actually land on the receiver before
	// checking counters; delivery may go through the outbox flush.
	receiverEvents := subscribeEvents(t, receiverSrv)
	for i := 0; i < 2; i++ {
		resp := apiPost(t, senderSrv, "/api/v1/messages", map[string]string{
			"to": receiverName, "body": "unread probe",
		}, map[string]string{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("send %d: status %d", i, resp.StatusCode)
		}
		waitForEvent(t, receiverEvents, EventMessage, 10*time.Second)
	}

	if got := unreadOf(receiverSrv, senderPeer); got != 2 {
		t.Fatalf("unread after 2 messages = %d, want 2", got)
	}
	// The sender never accumulates unread for its own outbound messages.
	if got := unreadOf(senderSrv, receiverPeer); got != 0 {
		t.Fatalf("sender unread = %d, want 0", got)
	}

	rresp := apiPost(t, receiverSrv, "/api/v1/read", map[string]string{
		"peer": senderName,
	}, map[string]any{})
	if rresp.StatusCode != http.StatusOK {
		rresp.Body.Close()
		t.Fatalf("read: status %d", rresp.StatusCode)
	}
	rout := decode[map[string]any](t, rresp)
	if n, ok := rout["marked"].(float64); !ok || n != 2 {
		t.Fatalf("marked = %v, want 2", rout["marked"])
	}

	if got := unreadOf(receiverSrv, senderPeer); got != 0 {
		t.Fatalf("unread after mark read = %d, want 0", got)
	}
}

// addContactViaAPI adds peerID's invite (generated from its live node
// address) to srv's contact list under the given alias.
func addContactViaAPI(t *testing.T, srv *Server, peerID *identity.Identity, n *node.Node, alias string) {
	t.Helper()
	inv, err := invite.Generate(peerID, n.Addr())
	if err != nil {
		t.Fatalf("generate invite: %v", err)
	}
	resp := apiPost(t, srv, "/api/v1/contacts", map[string]string{
		"invite": inv, "alias": alias,
	}, contactJSON{})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("add contact: status %d", resp.StatusCode)
	}
}
