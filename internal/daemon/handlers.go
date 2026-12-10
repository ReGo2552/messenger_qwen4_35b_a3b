package daemon

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"p2pchat/internal/contacts"
	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/safety"
)

// routes wires the local API. Everything except the token check itself is
// loopback-only by construction (the listener binds 127.0.0.1). The
// embedded web UI is served at "/" without a token (it carries no secret;
// every API call still requires the local token).
func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/whoami", s.authed(s.handleWhoami))
	mux.HandleFunc("GET /api/v1/contacts", s.authed(s.handleListContacts))
	mux.HandleFunc("POST /api/v1/contacts", s.authed(s.handleAddContact))
	mux.HandleFunc("GET /api/v1/history", s.authed(s.handleHistory))
	mux.HandleFunc("POST /api/v1/messages", s.authed(s.handleSendMessage))
	mux.HandleFunc("POST /api/v1/read", s.authed(s.handleMarkRead))
	mux.HandleFunc("POST /api/v1/typing", s.authed(s.handleSendTyping))
	mux.HandleFunc("GET /api/v1/safety", s.authed(s.handleSafety))
	mux.HandleFunc("POST /api/v1/verify", s.authed(s.handleVerify))
	mux.HandleFunc("GET /api/v1/invite", s.authed(s.handleInvite))
	mux.HandleFunc("GET /api/v1/events", s.authed(s.handleEvents))
	mux.HandleFunc("GET /api/v1/presence", s.authed(s.handlePresence))

	webFS, err := fs.Sub(webAssets, "web")
	if err != nil {
		// Unreachable: "web" is a plain directory inside the module.
		panic(err)
	}
	mux.Handle("GET /", securityHeaders(http.FileServerFS(webFS)))
	return mux
}

// securityHeaders hardens the embedded UI responses. The CSP allows only
// same-origin scripts, styles and connections (the local WS API), which
// together with textContent-only rendering is the XSS defense required by
// the spec.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; "+
				"img-src 'self' data:; connect-src 'self'; "+
				"frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// authed wraps a handler with local-token authentication. REST clients
// send "Authorization: Bearer <token>"; WebSocket clients (which cannot
// set headers in all environments) may also pass ?token=<token>.
func (s *Server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == r.Header.Get("Authorization") || tok == "" {
			tok = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) != 1 {
			writeErr(w, http.StatusUnauthorized, "invalid or missing local token")
			return
		}
		next(w, r)
	}
}

// --- request/response shapes ---------------------------------------------

type contactJSON struct {
	PeerID   string `json:"peer_id"`
	Alias    string `json:"alias"`
	Addr     string `json:"addr"`
	Verified bool   `json:"verified"`
	Online   bool   `json:"online"`
	Unread   int    `json:"unread"`
}

type messageJSON struct {
	Body      string `json:"body"`
	Status    string `json:"status"`
	FromMe    bool   `json:"from_me"`
	MsgID     string `json:"msg_id,omitempty"`
	CreatedAt string `json:"created_at"`
}

type addContactReq struct {
	Invite string `json:"invite"`
	Alias  string `json:"alias"`
}

type sendMessageReq struct {
	To   string `json:"to"`
	Body string `json:"body"`
}

// peerReq names a conversation partner (PeerID or alias). It backs the
// endpoints whose only input is the peer: /read and /typing.
type peerReq struct {
	Peer string `json:"peer"`
}

type verifyReq struct {
	Peer     string `json:"peer"`
	Verified bool   `json:"verified"`
}

// --- handlers --------------------------------------------------------------

func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"peer_id": s.id.PeerID()})
}

func (s *Server) handleListContacts(w http.ResponseWriter, r *http.Request) {
	list, err := contacts.List(r.Context(), s.db)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	unread, err := s.msg.UnreadCounts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]contactJSON, 0, len(list))
	for _, c := range list {
		cj := s.contactJSON(c)
		cj.Unread = unread[c.PeerID]
		out = append(out, cj)
	}
	writeJSON(w, http.StatusOK, map[string]any{"contacts": out})
}

func (s *Server) contactJSON(c contacts.Contact) contactJSON {
	return contactJSON{
		PeerID:   c.PeerID,
		Alias:    c.Alias,
		Addr:     c.Addr,
		Verified: c.Verified,
		Online:   s.n != nil && s.n.IsOnline(c.PeerID),
	}
}

func (s *Server) handleAddContact(w http.ResponseWriter, r *http.Request) {
	var req addContactReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	inv, err := invite.Parse(req.Invite)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid invite: "+err.Error())
		return
	}
	alias := req.Alias
	if alias == "" {
		alias = inv.PeerID[:12]
	}
	if err := contacts.Add(r.Context(), s.db, inv, alias); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	c, err := contacts.GetByPeerID(r.Context(), s.db, inv.PeerID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.hub.broadcast(Event{
		Type:   EventContact,
		PeerID: c.PeerID,
		Alias:  c.Alias,
		Time:   time.Now().UTC().Format(time.RFC3339),
	})
	writeJSON(w, http.StatusCreated, s.contactJSON(c))
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	peer, err := s.resolvePeer(r, r.URL.Query().Get("peer"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	msgs, err := s.msg.History(r.Context(), peer)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]messageJSON, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, messageJSON{
			Body:      m.Body,
			Status:    m.Status,
			FromMe:    m.FromMe,
			MsgID:     m.MsgID,
			CreatedAt: m.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"peer_id": peer, "messages": out})
}

func (s *Server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	var req sendMessageReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	peer, err := s.resolvePeer(r, req.To)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	msgID, err := s.msg.Send(r.Context(), peer, req.Body)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	hexID := hex.EncodeToString(msgID)
	// Echo the send to every other local WS client (browser tabs, CLI
	// sessions) so all UIs stay in sync. The sending client deduplicates
	// against its optimistic copy by msg id.
	s.hub.broadcast(Event{
		Type:   EventMessage,
		PeerID: peer,
		Alias:  s.aliasOf(peer),
		Body:   req.Body,
		MsgID:  hexID,
		FromMe: true,
		Time:   time.Now().UTC().Format(time.RFC3339),
	})
	writeJSON(w, http.StatusAccepted, map[string]string{
		"peer_id": peer,
		"msg_id":  hexID,
		"status":  "pending",
	})
}

// handleMarkRead clears the unread counter of one conversation. When new
// inbound messages were actually marked, a read receipt is sent back over
// the ratchet session (best effort) so the peer can flip their outbound
// messages to read.
func (s *Server) handleMarkRead(w http.ResponseWriter, r *http.Request) {
	var req peerReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	peer, err := s.resolvePeer(r, req.Peer)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	n, err := s.msg.MarkRead(r.Context(), peer)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n > 0 {
		if err := s.msg.SendReadReceipt(r.Context(), peer); err != nil {
			s.logger("read receipt to %s not sent: %v", peer, err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"peer_id": peer, "marked": n})
}

// handleSendTyping forwards an ephemeral typing indicator to a peer. The
// request body names the peer; nothing is stored or queued on this node.
func (s *Server) handleSendTyping(w http.ResponseWriter, r *http.Request) {
	var req peerReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	peer, err := s.resolvePeer(r, req.Peer)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err := s.msg.SendTyping(r.Context(), peer); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"peer_id": peer})
}

// handleInvite returns a fresh invite string for this node, signed with the
// node identity and carrying the node's current listen address.
func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request) {
	if s.n == nil {
		writeErr(w, http.StatusConflict, "node is not running; cannot generate invite")
		return
	}
	addr := s.n.Addr()
	if addr == "" {
		writeErr(w, http.StatusConflict, "node has no listen address yet")
		return
	}
	inv, err := invite.Generate(s.id, addr)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"invite": inv})
}

func (s *Server) handleSafety(w http.ResponseWriter, r *http.Request) {
	peer, err := s.resolvePeer(r, r.URL.Query().Get("peer"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	c, err := contacts.GetByPeerID(r.Context(), s.db, peer)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	num, err := safety.Number(s.id.PublicKeys(), identity.PublicKeys{
		Ed25519: c.Ed25519Pub,
		X25519:  c.X25519Pub,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"peer_id":       peer,
		"safety_number": num,
		"verified":      c.Verified,
	})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req verifyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	peer, err := s.resolvePeer(r, req.Peer)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err := contacts.SetVerified(r.Context(), s.db, peer, req.Verified); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	c, err := contacts.GetByPeerID(r.Context(), s.db, peer)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.hub.broadcast(Event{
		Type:     EventContact,
		PeerID:   c.PeerID,
		Alias:    c.Alias,
		Verified: c.Verified,
		Time:     time.Now().UTC().Format(time.RFC3339),
	})
	writeJSON(w, http.StatusOK, s.contactJSON(c))
}

// handleEvents upgrades to WebSocket and streams events to the client.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	s.hub.serveWS(w, r)
}

func (s *Server) handlePresence(w http.ResponseWriter, r *http.Request) {
	type presenceJSON struct {
		PeerID string `json:"peer_id"`
		Online bool   `json:"online"`
	}
	out := []presenceJSON{}
	if s.n != nil {
		for _, p := range s.n.OnlinePeers() {
			out = append(out, presenceJSON{PeerID: p, Online: true})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"presence": out})
}

// --- helpers ----------------------------------------------------------------

// resolvePeer maps a PeerID or a unique alias to the exact PeerID.
func (s *Server) resolvePeer(r *http.Request, ref string) (string, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if ref == "" {
		return "", errors.New("peer is required (PeerID or alias)")
	}
	if _, err := contacts.GetByPeerID(ctx, s.db, ref); err == nil {
		return ref, nil
	} else if !errors.Is(err, contacts.ErrNotFound) {
		return "", err
	}
	list, err := contacts.List(ctx, s.db)
	if err != nil {
		return "", err
	}
	var match string
	count := 0
	for _, c := range list {
		if c.Alias == ref {
			match, count = c.PeerID, count+1
		}
	}
	switch count {
	case 1:
		return match, nil
	case 0:
		return "", fmt.Errorf("%w: %s", contacts.ErrNotFound, ref)
	default:
		return "", fmt.Errorf("alias %q matches %d contacts; use the PeerID instead", ref, count)
	}
}
