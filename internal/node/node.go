// Package node runs the peer-to-peer node: a TCP listener that accepts
// inbound Noise_XX sessions from known contacts, outbound supervisors that
// keep connections to contacts alive with exponential-backoff reconnects,
// keepalive pings and in-memory presence (online/offline) tracking.
//
// To avoid both sides dialing each other simultaneously, a node only
// initiates outbound connections to contacts whose PeerID is lexicographically
// greater than its own; the other side is reached via an inbound session.
package node

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/flynn/noise"

	"p2pchat/internal/contacts"
	"p2pchat/internal/identity"
	"p2pchat/internal/messenger"
	"p2pchat/internal/transport"
)

// Config holds everything a Node needs. Zero tuning values select defaults.
type Config struct {
	Identity   *identity.Identity
	DB         *sql.DB
	ListenAddr string

	// Messenger processes inbound envelopes and provides the session-based
	// Sender used for immediate delivery and outbox flushes. Required.
	Messenger *messenger.Messenger

	DialTimeout       time.Duration // default 10s
	HandshakeTimeout  time.Duration // default 10s
	KeepaliveInterval time.Duration // default 30s
	InitialBackoff    time.Duration // default 1s
	MaxBackoff        time.Duration // default 30s
	RescanInterval    time.Duration // default 5s
	FlushInterval     time.Duration // default 5s

	// Logger receives human-readable node events. Defaults to a no-op.
	Logger func(format string, args ...any)

	// PresenceChanged is called whenever a contact's presence flips.
	// It is invoked outside internal locks.
	PresenceChanged func(peerID string, online bool)
}

func (c *Config) withDefaults() {
	if c.DialTimeout <= 0 {
		c.DialTimeout = 10 * time.Second
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
	if c.KeepaliveInterval <= 0 {
		c.KeepaliveInterval = 30 * time.Second
	}
	if c.InitialBackoff <= 0 {
		c.InitialBackoff = time.Second
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = 30 * time.Second
	}
	if c.RescanInterval <= 0 {
		c.RescanInterval = 5 * time.Second
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = 5 * time.Second
	}
	if c.Logger == nil {
		c.Logger = func(string, ...any) {}
	}
}

// Node is a running P2PChat node.
type Node struct {
	cfg Config

	mu                 sync.Mutex
	listener           net.Listener
	ctx                context.Context
	cancel             context.CancelFunc
	stopped            bool
	liveSessions       map[string]int
	online             map[string]bool
	sessions           map[string][]*transport.Session
	supervisorsStarted map[string]bool

	wg sync.WaitGroup
}

// New validates the config and prepares a node. Call Start to run it.
func New(cfg Config) (*Node, error) {
	if cfg.Identity == nil {
		return nil, errors.New("node: identity is required")
	}
	if cfg.DB == nil {
		return nil, errors.New("node: database is required")
	}
	if cfg.Messenger == nil {
		return nil, errors.New("node: messenger is required")
	}
	if cfg.ListenAddr == "" {
		return nil, errors.New("node: listen address is required")
	}
	cfg.withDefaults()
	n := &Node{
		cfg:                cfg,
		liveSessions:       map[string]int{},
		online:             map[string]bool{},
		sessions:           map[string][]*transport.Session{},
		supervisorsStarted: map[string]bool{},
	}
	// The node is the messenger's sender: immediate delivery and outbox
	// flushes go through the node's live sessions.
	cfg.Messenger.SetSender(n)
	return n, nil
}

// Start opens the TCP listener and launches the accept loop, the contact
// rescan loop and one supervisor per known contact. It returns after the
// listener is bound; use Addr to learn the actual address when listening on
// port 0.
func (n *Node) Start() error {
	ln, err := net.Listen("tcp", n.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("node: listen %s: %w", n.cfg.ListenAddr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	n.mu.Lock()
	n.listener = ln
	n.ctx = ctx
	n.cancel = cancel
	n.mu.Unlock()

	n.wg.Add(1)
	go n.acceptLoop()

	n.wg.Add(1)
	go n.rescanLoop(ctx)

	n.wg.Add(1)
	go n.flushLoop(ctx)

	n.cfg.Logger("node listening on %s (PeerID %s)", ln.Addr().String(), n.cfg.Identity.PeerID())
	return nil
}

// Addr returns the listener address, valid after Start.
func (n *Node) Addr() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.listener == nil {
		return ""
	}
	return n.listener.Addr().String()
}

// Stop shuts the node down: it cancels all supervisors, closes the listener
// and every live session, and waits for background goroutines to exit.
func (n *Node) Stop() error {
	n.mu.Lock()
	if n.stopped {
		n.mu.Unlock()
		return nil
	}
	n.stopped = true
	cancel := n.cancel
	ln := n.listener
	var live []*transport.Session
	for _, list := range n.sessions {
		live = append(live, list...)
	}
	n.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		ln.Close()
	}
	for _, s := range live {
		s.Close()
	}
	n.wg.Wait()
	return nil
}

// IsOnline reports whether the node currently has a live session with peerID.
func (n *Node) IsOnline(peerID string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.online[peerID]
}

// OnlinePeers returns the PeerIDs of all currently online contacts.
func (n *Node) OnlinePeers() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []string
	for peerID, on := range n.online {
		if on {
			out = append(out, peerID)
		}
	}
	return out
}

// localKey returns the node's static X25519 keypair for Noise.
func (n *Node) localKey() noise.DHKey {
	return noise.DHKey{
		Private: n.cfg.Identity.X25519Private(),
		Public:  n.cfg.Identity.X25519Public(),
	}
}

func (n *Node) transportOpts() transport.Options {
	return transport.Options{
		DialTimeout:      n.cfg.DialTimeout,
		HandshakeTimeout: n.cfg.HandshakeTimeout,
	}
}

// acceptLoop accepts inbound TCP connections until the node stops.
func (n *Node) acceptLoop() {
	defer n.wg.Done()
	for {
		n.mu.Lock()
		ln := n.listener
		n.mu.Unlock()
		if ln == nil {
			return
		}
		conn, err := ln.Accept()
		if err != nil {
			// The listener is closed by Stop; anything else means the
			// listener is broken, so give up.
			return
		}
		// Register under the node lock so Stop (which sets stopped under
		// the same lock before waiting) can never race with wg.Add.
		n.mu.Lock()
		stopped := n.stopped
		if !stopped {
			n.wg.Add(1)
		}
		n.mu.Unlock()
		if stopped {
			conn.Close()
			return
		}
		go func() {
			defer n.wg.Done()
			n.handleInbound(conn)
		}()
	}
}

// handleInbound authenticates one inbound connection. Connections from peers
// that are not in the contact list, or whose keys do not match, are rejected.
func (n *Node) handleInbound(conn net.Conn) {
	sess, err := transport.AcceptNoise(conn, n.localKey(), n.lookupRemote, n.transportOpts())
	if err != nil {
		n.cfg.Logger("rejected inbound connection from %s: %v", conn.RemoteAddr(), err)
		return
	}
	peerID := sess.PeerID()
	n.cfg.Logger("inbound session from %s (%s) at %s", peerID, n.aliasOf(peerID), sess.RemoteAddr())

	if !n.sessionStarted(sess) {
		return
	}
	n.runSession(sess)
	n.sessionEnded(sess)
}

// lookupRemote resolves a remote X25519 static key to a trusted contact.
func (n *Node) lookupRemote(x25519Pub []byte) (transport.RemoteContact, error) {
	c, err := contacts.GetByX25519(context.Background(), n.cfg.DB, x25519Pub)
	if err != nil {
		return transport.RemoteContact{}, err
	}
	return transport.RemoteContact{
		PeerID:  c.PeerID,
		Ed25519: c.Ed25519Pub,
		X25519:  c.X25519Pub,
	}, nil
}

// rescanLoop periodically picks up contacts added since the last scan and
// starts a supervisor for each new one.
func (n *Node) rescanLoop(ctx context.Context) {
	defer n.wg.Done()
	t := time.NewTicker(n.cfg.RescanInterval)
	defer t.Stop()
	for {
		n.syncSupervisors(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// syncSupervisors starts supervisors for contacts that do not have one yet.
func (n *Node) syncSupervisors(ctx context.Context) {
	list, err := contacts.List(context.Background(), n.cfg.DB)
	if err != nil {
		n.cfg.Logger("contact rescan failed: %v", err)
		return
	}
	myPeerID := n.cfg.Identity.PeerID()

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped {
		return
	}
	for _, c := range list {
		if c.PeerID == myPeerID || n.supervisorsStarted[c.PeerID] {
			continue
		}
		n.supervisorsStarted[c.PeerID] = true
		n.wg.Add(1)
		go func(c contacts.Contact) {
			defer n.wg.Done()
			n.supervise(ctx, c)
		}(c)
	}
}

// supervise keeps one outbound connection to a contact alive. It dials only
// when the contact's PeerID is lexicographically greater than the local one
// (the reverse direction is served by inbound sessions), and reconnects with
// exponential backoff on failure.
func (n *Node) supervise(ctx context.Context, c contacts.Contact) {
	myPeerID := n.cfg.Identity.PeerID()
	if myPeerID > c.PeerID {
		// The other side will reach us via an inbound session.
		n.cfg.Logger("contact %s (%s): waiting for inbound connection", c.Alias, c.PeerID)
		<-ctx.Done()
		return
	}

	backoff := n.cfg.InitialBackoff
	for {
		if ctx.Err() != nil {
			return
		}

		sess, err := transport.Dial(ctx, c.Addr, n.localKey(),
			transport.RemoteContact{PeerID: c.PeerID, Ed25519: c.Ed25519Pub, X25519: c.X25519Pub},
			n.transportOpts())
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, transport.ErrKeyMismatch) {
				// The remote presented a static key that does not match the
				// stored contact: a key substitution (MITM), not a transient
				// failure. Retrying can never succeed and would only hammer a
				// possibly hostile peer, so log the security event loudly and
				// stop supervising this contact.
				n.cfg.Logger("contact %s (%s): SECURITY: connect failed - possible key substitution (MITM); not retrying this contact: %v",
					c.Alias, c.PeerID, err)
				return
			}
			n.cfg.Logger("contact %s (%s): connect failed: %v; retrying in %s",
				c.Alias, c.PeerID, err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < n.cfg.MaxBackoff {
				backoff *= 2
			}
			continue
		}

		// The handshake succeeded: whatever went wrong before is behind us,
		// so the next failure streak must start from the base backoff again.
		backoff = n.cfg.InitialBackoff

		n.cfg.Logger("contact %s (%s): connected to %s", c.Alias, c.PeerID, sess.RemoteAddr())
		if !n.sessionStarted(sess) {
			// The node stopped while the handshake was in flight.
			return
		}
		n.runSession(sess)
		n.sessionEnded(sess)

		if ctx.Err() != nil {
			return
		}
		// Connection dropped: give the peer a moment, then reconnect with
		// the base backoff (it resets after every successful handshake).
		n.cfg.Logger("contact %s (%s): connection lost; reconnecting", c.Alias, c.PeerID)
		select {
		case <-ctx.Done():
			return
		case <-time.After(n.cfg.InitialBackoff):
		}
	}
}

// runSession pumps the session: it reads application payloads until the
// session dies, while a keepalive ticker pings the peer. Payloads are E2EE
// envelopes handled by the messenger (decryption, dedup, storage, ACKs).
func (n *Node) runSession(sess *transport.Session) {
	peerID := sess.PeerID()
	done := make(chan struct{})

	go func() {
		t := time.NewTicker(n.cfg.KeepaliveInterval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if err := sess.Ping(); err != nil {
					sess.Close()
					return
				}
			}
		}
	}()

	for {
		payload, err := sess.Recv()
		if err != nil {
			break
		}
		if err := n.cfg.Messenger.HandleEnvelope(context.Background(), peerID, payload); err != nil {
			n.cfg.Logger("envelope from %s (%s) rejected: %v", peerID, n.aliasOf(peerID), err)
		}
	}
	close(done)
	sess.Close()
}

// flushLoop periodically resends outbox entries to peers that are currently
// online. Session-start flushes cover the offline→online transition; this
// loop covers messages queued while a session was already up (e.g. sent by
// the CLI through the same database).
func (n *Node) flushLoop(ctx context.Context) {
	defer n.wg.Done()
	t := time.NewTicker(n.cfg.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, peerID := range n.OnlinePeers() {
				if err := n.cfg.Messenger.Flush(ctx, peerID); err != nil {
					n.cfg.Logger("periodic flush to %s failed: %v", peerID, err)
				}
			}
		}
	}
}

// Send implements messenger.Sender: it delivers a sealed envelope over a
// live session to the given peer. It fails with a plain error when no
// session exists; the messenger treats that as "stays pending".
func (n *Node) Send(peerID string, envelope []byte) error {
	n.mu.Lock()
	list := n.sessions[peerID]
	var sess *transport.Session
	if len(list) > 0 {
		sess = list[len(list)-1]
	}
	n.mu.Unlock()
	if sess == nil || sess.IsClosed() {
		return fmt.Errorf("node: no live session for peer %s", peerID)
	}
	return sess.Send(envelope)
}

// sessionStarted registers a live session and flips presence to online when
// this is the first one for the peer. It returns false when the node stopped
// between the handshake (AcceptNoise/Dial) and registration: Stop has already
// collected the live sessions under the same lock and is waiting on wg, so a
// session registered now would never be closed and runSession would block in
// Recv forever. In that case the session is closed here and the caller must
// not enter runSession.
func (n *Node) sessionStarted(sess *transport.Session) bool {
	peerID := sess.PeerID()
	n.mu.Lock()
	if n.stopped {
		n.mu.Unlock()
		sess.Close()
		return false
	}
	n.liveSessions[peerID]++
	n.sessions[peerID] = append(n.sessions[peerID], sess)
	becameOnline := false
	if n.liveSessions[peerID] == 1 {
		n.online[peerID] = true
		becameOnline = true
	}
	n.mu.Unlock()

	if becameOnline {
		n.cfg.Logger("contact %s (%s) is now ONLINE", n.aliasOf(peerID), peerID)
		if n.cfg.PresenceChanged != nil {
			n.cfg.PresenceChanged(peerID, true)
		}
	}

	// Deliver anything waiting in the outbox for this peer as soon as a
	// session exists. The flush is asynchronous so a slow or broken link
	// cannot block session registration or the receive loop.
	n.mu.Lock()
	stopped := n.stopped
	if !stopped {
		n.wg.Add(1)
	}
	n.mu.Unlock()
	if !stopped {
		go func() {
			defer n.wg.Done()
			if err := n.cfg.Messenger.Flush(context.Background(), peerID); err != nil {
				n.cfg.Logger("outbox flush to %s failed: %v", peerID, err)
			}
			// Gossip-sync group histories over the fresh session so every
			// member converges on the full group history (stage 7B).
			if err := n.cfg.Messenger.SyncWithPeer(context.Background(), peerID); err != nil {
				n.cfg.Logger("group sync with %s failed: %v", peerID, err)
			}
		}()
	}
	return true
}

// sessionEnded unregisters a live session and flips presence to offline when
// the last one for the peer goes away.
func (n *Node) sessionEnded(sess *transport.Session) {
	peerID := sess.PeerID()
	n.mu.Lock()
	list := n.sessions[peerID]
	for i, s := range list {
		if s == sess {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(n.sessions, peerID)
	} else {
		n.sessions[peerID] = list
	}
	if n.liveSessions[peerID] > 0 {
		n.liveSessions[peerID]--
	}
	becameOffline := false
	if n.liveSessions[peerID] == 0 {
		if n.online[peerID] {
			n.online[peerID] = false
			becameOffline = true
		}
		delete(n.liveSessions, peerID)
	}
	n.mu.Unlock()

	if becameOffline {
		n.cfg.Logger("contact %s (%s) is now OFFLINE", n.aliasOf(peerID), peerID)
		if n.cfg.PresenceChanged != nil {
			n.cfg.PresenceChanged(peerID, false)
		}
	}
}

func (n *Node) aliasOf(peerID string) string {
	c, err := contacts.GetByPeerID(context.Background(), n.cfg.DB, peerID)
	if err != nil {
		if len(peerID) > 8 {
			return peerID[:8]
		}
		return peerID
	}
	if c.Alias == "" {
		return peerID[:8]
	}
	return c.Alias
}
