// Package daemon runs the local HTTP+WebSocket API of a p2pchat node on
// top of the P2P node, the messenger and the shared SQLite database.
//
// The API is bound strictly to 127.0.0.1 and every request must carry the
// node-local token (Authorization: Bearer <token> on REST, ?token= on the
// WebSocket upgrade). The token is generated on first start and persisted
// in the data directory as daemon.token (mode 0600) so that local clients
// (the interactive CLI, later the embedded web UI) can authenticate.
package daemon

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"p2pchat/internal/config"
	"p2pchat/internal/contacts"
	"p2pchat/internal/identity"
	"p2pchat/internal/messenger"
	"p2pchat/internal/node"
)

// webAssets carries the embedded single-page web UI (pure HTML/CSS/JS, no
// build step). It is served strictly through the loopback listener.
//
//go:embed web
var webAssets embed.FS

const (
	// TokenFileName is the name of the persisted API token inside the
	// data directory (owned by internal/config).
	TokenFileName = config.TokenFileName
	// DefaultUIAddr is the default local API address. It is intentionally
	// loopback-only: the API must never be reachable from the network.
	DefaultUIAddr = "127.0.0.1:8765"
	// tokenBytes is the entropy of a generated API token.
	tokenBytes = 32
)

// ErrUnauthenticated marks requests without a valid local token.
var ErrUnauthenticated = errors.New("daemon: unauthenticated")

// Options configures a Server. Identity, DB and Messenger are required;
// Node is optional (presence and online state are then reported as
// offline/unknown) and UIAddr defaults to DefaultUIAddr.
type Options struct {
	Identity  *identity.Identity
	DB        *sql.DB
	Messenger *messenger.Messenger
	Node      *node.Node

	// UIAddr is the local address to bind (must stay on 127.0.0.1).
	// An empty value selects DefaultUIAddr; port 0 selects a free port.
	UIAddr string

	// DataDir is where the token file is persisted. Required when Token
	// is empty.
	DataDir string

	// Token overrides token load/generation (used by tests). When set,
	// no token file is written.
	Token string

	// Logger receives human-readable daemon events; nil disables logging.
	Logger func(format string, args ...any)
}

// Server is the local API server of one node.
type Server struct {
	id        *identity.Identity
	db        *sql.DB
	msg       *messenger.Messenger
	n         *node.Node
	uiAddr    string
	logger    func(string, ...any)
	token     string
	httpSrv   *http.Server
	listener  net.Listener
	hub       *hub
	started   bool
	mu        sync.Mutex
	closeOnce sync.Once
	done      chan struct{}
}

// New validates the options, resolves the API token and prepares the
// server. Call Start to bind the listener.
func New(opts Options) (*Server, error) {
	if opts.Identity == nil {
		return nil, errors.New("daemon: identity is required")
	}
	if opts.DB == nil {
		return nil, errors.New("daemon: database is required")
	}
	if opts.Messenger == nil {
		return nil, errors.New("daemon: messenger is required")
	}
	uiAddr := opts.UIAddr
	if uiAddr == "" {
		uiAddr = DefaultUIAddr
	}
	if !loopbackOnly(uiAddr) {
		return nil, fmt.Errorf("daemon: UI address must be on 127.0.0.1, got %q", uiAddr)
	}
	logger := opts.Logger
	if logger == nil {
		logger = func(string, ...any) {}
	}

	token := opts.Token
	if token == "" {
		if opts.DataDir == "" {
			return nil, errors.New("daemon: data dir is required when no token is given")
		}
		tok, err := loadOrCreateToken(filepath.Join(opts.DataDir, TokenFileName))
		if err != nil {
			return nil, err
		}
		token = tok
	}

	s := &Server{
		id:     opts.Identity,
		db:     opts.DB,
		msg:    opts.Messenger,
		n:      opts.Node,
		uiAddr: uiAddr,
		logger: logger,
		token:  token,
		hub:    newHub(logger),
		done:   make(chan struct{}),
	}
	s.httpSrv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	// Inbound messages and delivery confirmations become WS events.
	opts.Messenger.SetObserver(s)
	return s, nil
}

// Start binds the loopback listener and starts serving in the background.
// It returns after the listener is bound; Addr reports the actual address
// (useful when UIAddr uses port 0).
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("daemon: already started")
	}
	ln, err := net.Listen("tcp", s.uiAddr)
	if err != nil {
		return fmt.Errorf("daemon: listen %s: %w", s.uiAddr, err)
	}
	s.listener = ln
	s.uiAddr = ln.Addr().String()
	s.started = true
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger("http server: %v", err)
		}
	}()
	go s.hub.run()
	s.logger("API listening on %s (token: %s)", s.uiAddr, TokenFileName)
	return nil
}

// Addr returns the bound loopback address, or "" before Start.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Token returns the API token clients must authenticate with.
func (s *Server) Token() string { return s.token }

// SetNode attaches the P2P node after construction (the node needs the
// server's presence callback, so the wiring is split in two steps).
func (s *Server) SetNode(n *node.Node) { s.n = n }

// Stop shuts the HTTP server and the event hub down.
func (s *Server) Stop(ctx context.Context) error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		s.hub.stop()
		err = s.httpSrv.Shutdown(ctx)
	})
	return err
}

// messenger.Observer implementation: forward events to connected clients.
func (s *Server) OnMessageReceived(peerID string, msg messenger.Message) {
	s.hub.broadcast(Event{
		Type:   EventMessage,
		PeerID: peerID,
		Alias:  s.aliasOf(peerID),
		Body:   msg.Body,
		MsgID:  msg.MsgID,
		FromMe: msg.FromMe,
		Time:   msg.CreatedAt,
	})
}

func (s *Server) OnMessageDelivered(peerID string, msgID []byte) {
	s.hub.broadcast(Event{
		Type:   EventDelivered,
		PeerID: peerID,
		Alias:  s.aliasOf(peerID),
		MsgID:  hex.EncodeToString(msgID),
		Time:   time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) OnTyping(peerID string) {
	s.hub.broadcast(Event{
		Type:   EventTyping,
		PeerID: peerID,
		Alias:  s.aliasOf(peerID),
		Time:   time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) OnRead(peerID string, msgID []byte) {
	s.hub.broadcast(Event{
		Type:   EventRead,
		PeerID: peerID,
		Alias:  s.aliasOf(peerID),
		MsgID:  hex.EncodeToString(msgID),
		Time:   time.Now().UTC().Format(time.RFC3339),
	})
}

// OnGroupMessage implements messenger.Observer: group chat messages (direct
// or gossip-synced) are pushed to connected clients. The author is carried
// in PeerID/Alias so group bubbles can attribute the message.
func (s *Server) OnGroupMessage(groupID string, msg messenger.Message) {
	s.hub.broadcast(Event{
		Type:    EventGroupMessage,
		GroupID: groupID,
		PeerID:  msg.Sender,
		Alias:   s.aliasOf(msg.Sender),
		Body:    msg.Body,
		MsgID:   msg.MsgID,
		FromMe:  msg.FromMe,
		Time:    msg.CreatedAt,
	})
}

// OnGroupMembersChanged implements messenger.Observer: membership and epoch
// changes are pushed so clients can refresh their group lists.
func (s *Server) OnGroupMembersChanged(groupID string, members []string) {
	s.hub.broadcast(Event{
		Type:    EventGroupUpdated,
		GroupID: groupID,
		Members: members,
		Time:    time.Now().UTC().Format(time.RFC3339),
	})
}

// OnPresence is wired into node.Config.PresenceChanged so contact
// online/offline flips are pushed to connected clients.
func (s *Server) OnPresence(peerID string, online bool) {
	s.hub.broadcast(Event{
		Type:   EventPresence,
		PeerID: peerID,
		Alias:  s.aliasOf(peerID),
		Online: online,
		Time:   time.Now().UTC().Format(time.RFC3339),
	})
}

// aliasOf returns a contact's alias, or "" when unknown.
func (s *Server) aliasOf(peerID string) string {
	if c, err := contacts.GetByPeerID(context.Background(), s.db, peerID); err == nil {
		return c.Alias
	}
	return ""
}

// loopbackOnly reports whether addr binds strictly to the loopback
// interface (127.0.0.0/8 or ::1), optionally with a port.
func loopbackOnly(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// loadOrCreateToken reads the token from path or generates a fresh one
// (32 random bytes, hex-encoded) and persists it with mode 0600.
func loadOrCreateToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		tok := string(data)
		if raw, decErr := hex.DecodeString(tok); decErr != nil || len(raw) != tokenBytes {
			return "", fmt.Errorf("daemon: token file %s is malformed", path)
		}
		return tok, nil
	case !errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("daemon: read token file: %w", err)
	}

	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("daemon: generate token: %w", err)
	}
	tok := hex.EncodeToString(raw)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("daemon: create data dir: %w", err)
	}
	if err := os.WriteFile(path, []byte(tok), 0o600); err != nil {
		return "", fmt.Errorf("daemon: write token file: %w", err)
	}
	return tok, nil
}

// writeJSON sends v as an indented JSON object with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr sends a JSON error object.
func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
