// Package messenger implements the E2EE messaging layer on top of the
// Double Ratchet: envelope construction, conversation resolution, atomic
// send/receive with the ratchet state and skipped keys in one SQLite
// transaction, the offline outbox with DELIVERY_ACK correlation (ACKs are
// authenticated under the ratchet session), idempotent deduplication by
// wire message id, and ephemeral signals: typing indicators are relayed
// over the authenticated Noise session without burning ratchet keys, read
// receipts are sealed under the ratchet session.
//
// Every state-changing operation runs inside a single BEGIN IMMEDIATE
// transaction, so a crash or restart can never leave the ratchet state, the
// skipped_keys table and the messages/outbox tables inconsistent. Network
// writes never happen inside a transaction; they are best-effort attempts
// after the commit, and anything unacknowledged stays in the outbox for the
// next connection.
package messenger

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"p2pchat/internal/contacts"
	"p2pchat/internal/identity"
	"p2pchat/internal/ratchet"
)

// MaxBodySize bounds the plaintext of one message so that the sealed
// envelope always fits the transport's maximum application payload.
const MaxBodySize = 60000

var (
	// ErrBodyTooLarge reports an oversized message body.
	ErrBodyTooLarge = errors.New("messenger: message body too large")
)

// Sender delivers a sealed envelope to a peer over a live session. The
// node implements it with its session registry; CLI processes run without
// a sender and rely on the node's outbox flush for delivery.
type Sender interface {
	Send(peerID string, envelope []byte) error
}

// Observer receives asynchronous conversation events after they have been
// committed to the database. The daemon registers one to push events to
// connected local API clients. Implementations must not block for long;
// they are invoked from node and HTTP goroutines.
type Observer interface {
	// OnMessageReceived reports a freshly decrypted inbound chat message.
	OnMessageReceived(peerID string, msg Message)
	// OnMessageDelivered reports that a message we sent was confirmed by
	// the peer's authenticated DELIVERY_ACK. msgID is the 16-byte wire id
	// of the confirmed message so clients can flip exactly that bubble to
	// delivered.
	OnMessageDelivered(peerID string, msgID []byte)
	// OnTyping reports that peerID is composing a message. Typing signals
	// are ephemeral and never stored.
	OnTyping(peerID string)
	// OnRead reports that peerID read one of our outbound messages. msgID
	// is the 16-byte wire id of the message the peer marked as read.
	OnRead(peerID string, msgID []byte)
	// OnGroupMessage reports a freshly stored group chat message, whether
	// it arrived directly from a member or was gossip-synced from a third
	// party. groupID is the hex-encoded 32-byte group identifier.
	OnGroupMessage(groupID string, msg Message)
	// OnGroupMembersChanged reports a group membership change (created,
	// member added, member removed/excluded). members is the resulting
	// membership list.
	OnGroupMembersChanged(groupID string, members []string)
}

// Messenger is the E2EE messaging engine of one node.
type Messenger struct {
	db       *sql.DB
	id       *identity.Identity
	sender   Sender   // may be nil (outbox-only mode, e.g. the CLI)
	observer Observer // may be nil (events disabled)
	logger   func(format string, args ...any)
}

// New prepares a Messenger. sender may be nil; logger defaults to a no-op.
func New(db *sql.DB, id *identity.Identity, sender Sender, logger func(string, ...any)) (*Messenger, error) {
	if db == nil {
		return nil, errors.New("messenger: database is required")
	}
	if id == nil {
		return nil, errors.New("messenger: identity is required")
	}
	if logger == nil {
		logger = func(string, ...any) {}
	}
	return &Messenger{db: db, id: id, sender: sender, logger: logger}, nil
}

// SetSender configures the Sender used for immediate delivery and outbox
// flushes; nil disables immediate delivery (outbox-only mode, e.g. the CLI,
// whose node partner delivers from the shared database). The node calls it
// during construction to wire itself in as the sender.
func (m *Messenger) SetSender(s Sender) { m.sender = s }

// SetObserver registers the Observer that receives inbound-message and
// delivery-confirmation events; nil disables event notifications.
func (m *Messenger) SetObserver(o Observer) { m.observer = o }

// DB exposes the underlying database (used by tests and the CLI history
// command).
func (m *Messenger) DB() *sql.DB { return m.db }

// Send seals body for peerID and stores it as a pending message plus an
// outbox entry in one transaction, advancing the sending ratchet chain. It
// then attempts immediate delivery over a live session; if that fails the
// message simply stays pending until the next flush. The 16-byte wire
// message id is returned.
func (m *Messenger) Send(ctx context.Context, peerID, body string) ([]byte, error) {
	if len(body) == 0 {
		return nil, errors.New("messenger: empty message body")
	}
	if len(body) > MaxBodySize {
		return nil, fmt.Errorf("%w: %d bytes (max %d)", ErrBodyTooLarge, len(body), MaxBodySize)
	}
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return nil, err
	}

	msgID := make([]byte, msgIDSize)
	if _, err := rand.Read(msgID); err != nil {
		return nil, fmt.Errorf("messenger: generate message id: %w", err)
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, err := m.resolveConversation(ctx, tx, contact.PeerID)
	if err != nil {
		return nil, err
	}
	state, err := m.loadState(ctx, tx, convID, contact.X25519Pub)
	if err != nil {
		return nil, err
	}

	// First DH rotation, sender-initiated: the low side rotates exactly
	// once, after its first received message, right before sealing its next
	// message. The high side mirrors the rotation with its static private
	// key when it opens the message (see ratchet.RotateRatchet).
	if err := state.RotateRatchet(); err != nil {
		return nil, fmt.Errorf("messenger: ratchet rotate: %w", err)
	}

	hdr, payload, err := state.Seal(envelopeContext(TypeMessage, msgID), []byte(body))
	if err != nil {
		if errors.Is(err, ratchet.ErrNotInitialized) {
			// Defensive: states from loadState are always initialized for
			// sending; reach this only on a corrupted state.
			return nil, fmt.Errorf("messenger: seal: %w (peer %s)", err, contact.PeerID)
		}
		return nil, fmt.Errorf("messenger: seal: %w", err)
	}
	envelope := BuildEnvelope(TypeMessage, msgID, hdr, payload)

	if err := m.insertOutgoing(ctx, tx, convID, contact.PeerID, body, msgID, envelope); err != nil {
		return nil, err
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("messenger: commit send: %w", err)
	}

	// Best-effort immediate delivery; failures are retried from the outbox.
	if m.sender != nil {
		if err := m.sender.Send(contact.PeerID, envelope); err != nil {
			m.logger("immediate delivery to %s failed (stays pending): %v", contact.PeerID, err)
		}
	}
	return msgID, nil
}

// HandleEnvelope processes one envelope received from peerID: it decrypts
// and stores chat messages (idempotently, by wire msg id) and correlates
// DELIVERY_ACKs with outbox entries. Inbound chat messages are answered
// with a DELIVERY_ACK sealed under the same ratchet session.
func (m *Messenger) HandleEnvelope(ctx context.Context, peerID string, envelope []byte) error {
	env, err := ParseEnvelope(envelope)
	if err != nil {
		return err
	}
	switch env.Type {
	case TypeMessage:
		return m.handleMessage(ctx, peerID, env)
	case TypeDeliveryAck:
		return m.handleDeliveryAck(ctx, peerID, env)
	case TypeTyping:
		return m.handleTyping(ctx, peerID, env)
	case TypeReadReceipt:
		return m.handleReadReceipt(ctx, peerID, env)
	case TypeGroupControl:
		return m.handleGroupControl(ctx, peerID, env)
	case TypeGroupMessage:
		return m.handleGroupMessage(ctx, peerID, env)
	case TypeGroupSyncReq:
		return m.handleGroupSyncReq(ctx, peerID, env)
	case TypeGroupSyncResp:
		return m.handleGroupSyncResp(ctx, peerID, env)
	default:
		return fmt.Errorf("messenger: unknown envelope type %d", env.Type)
	}
}

// SendTyping delivers an ephemeral typing indicator to peerID over the live
// session. The signal is NOT sealed under the ratchet session and never
// touches the database: typing is ephemeral, and burning a ratchet message
// key for a signal that may be lost would advance the chains for nothing.
// The Noise_XX session already authenticates the peer, so the envelope needs
// no ratchet authentication of its own (zero header, one placeholder byte of
// payload). When there is no live session — CLI mode, or the peer is offline
// — the indicator is simply not sent; nothing is queued.
func (m *Messenger) SendTyping(ctx context.Context, peerID string) error {
	if m.sender == nil {
		// No live session to deliver over (e.g. the CLI); the signal is
		// best-effort and is dropped.
		return nil
	}
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}
	msgID := make([]byte, msgIDSize)
	if _, err := rand.Read(msgID); err != nil {
		return fmt.Errorf("messenger: generate signal id: %w", err)
	}
	m.dispatchSignal(contact.PeerID,
		BuildEnvelope(TypeTyping, msgID, ratchet.Header{}, typingPlaceholderPayload))
	return nil
}

// typingPlaceholderPayload is the one-byte payload of an unsealed typing
// envelope: the envelope format requires a non-empty payload, and the byte
// itself carries no meaning (the receiver never opens the envelope).
var typingPlaceholderPayload = []byte{0x01}

// SendReadReceipt tells peerID that the local user has read their messages
// up to and including the peer's latest inbound message. The receipt carries
// that message's wire id so the peer can flip every outbound message up to
// that point to read. Like typing it is best-effort: when there is no inbound
// message to acknowledge or no sending chain yet, nothing is sent.
func (m *Messenger) SendReadReceipt(ctx context.Context, peerID string) error {
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}
	convID, err := m.findConversation(ctx, contact.PeerID)
	if err != nil {
		return err
	}
	if convID == 0 {
		return nil
	}
	var lastInbound []byte
	err = m.db.QueryRowContext(ctx,
		`SELECT msg_id FROM messages
		 WHERE conversation_id = ? AND is_from_me = 0 AND msg_id IS NOT NULL
		 ORDER BY id DESC LIMIT 1`, convID).Scan(&lastInbound)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Nothing to acknowledge.
	}
	if err != nil {
		return fmt.Errorf("messenger: latest inbound lookup: %w", err)
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	state, err := m.loadState(ctx, tx, convID, contact.X25519Pub)
	if err != nil {
		return err
	}
	hdr, payload, err := state.Seal(envelopeContext(TypeReadReceipt, lastInbound), nil)
	if err != nil {
		if errors.Is(err, ratchet.ErrNotInitialized) {
			return nil
		}
		return fmt.Errorf("messenger: seal read receipt: %w", err)
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit read receipt: %w", err)
	}
	m.dispatchSignal(contact.PeerID, BuildEnvelope(TypeReadReceipt, lastInbound, hdr, payload))
	return nil
}

// dispatchSignal sends a sealed ephemeral signal (typing, read receipt) over
// the live session. Loss is acceptable: signals are never re-sent.
func (m *Messenger) dispatchSignal(peerID string, envelope []byte) {
	if m.sender == nil {
		return
	}
	if err := m.sender.Send(peerID, envelope); err != nil {
		m.logger("signal to %s not delivered (best effort): %v", peerID, err)
	}
}

// handleTyping forwards an ephemeral typing indicator to the observer. The
// signal is not sealed under the ratchet session (see SendTyping): the
// Noise_XX session authenticated the sender, so there is nothing to open —
// no ratchet key is consumed and no database write happens. Only known
// contacts are reported.
func (m *Messenger) handleTyping(ctx context.Context, peerID string, env Envelope) error {
	if _, err := contacts.GetByPeerID(ctx, m.db, peerID); err != nil {
		return err
	}
	if m.observer != nil {
		m.observer.OnTyping(peerID)
	}
	return nil
}

// handleReadReceipt marks every outbound message the peer has read as read
// and notifies the observer. A receipt acknowledges the whole conversation up
// to the message it references: the peer marks everything it received as read
// and sends one receipt for its latest inbound message, so ALL outbound rows
// up to and including the referenced wire id flip to read, not just that one.
// Unknown ids are ignored, which makes the handler idempotent.
func (m *Messenger) handleReadReceipt(ctx context.Context, peerID string, env Envelope) error {
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, err := m.resolveConversation(ctx, tx, contact.PeerID)
	if err != nil {
		return err
	}
	state, err := m.loadState(ctx, tx, convID, contact.X25519Pub)
	if err != nil {
		return err
	}
	sk := &txSkippedKeys{tx: tx, convID: convID}
	if _, err := state.Open(m.id.X25519Private(), env.Header, env.context(), env.Payload, sk); err != nil {
		return fmt.Errorf("messenger: open read receipt from %s: %w", peerID, err)
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}
	// Bulk update: every outbound row at or before the referenced message
	// (row ids increase with send order). If the referenced wire id is
	// unknown the subquery yields NULL and nothing is marked.
	res, err := tx.ExecContext(ctx,
		`UPDATE messages SET status = 'read'
		 WHERE conversation_id = ? AND is_from_me = 1 AND status <> 'read'
		   AND id <= (SELECT id FROM messages
		              WHERE conversation_id = ? AND msg_id = ? AND is_from_me = 1)`,
		convID, convID, env.MsgID)
	if err != nil {
		return fmt.Errorf("messenger: mark read by peer: %w", err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("messenger: read receipt rows: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit read receipt: %w", err)
	}
	if changed > 0 && m.observer != nil {
		m.observer.OnRead(peerID, env.MsgID)
	}
	return nil
}

// handleMessage decrypts and stores an inbound chat message, then answers
// with a DELIVERY_ACK — all inside one transaction. Duplicate deliveries
// (the peer re-sent because our ACK was lost) are deduplicated by wire msg
// id: the message is not stored and the receiving chain is not consumed
// again, but the ACK is re-sealed and re-sent so the peer can stop retrying.
func (m *Messenger) handleMessage(ctx context.Context, peerID string, env Envelope) error {
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, err := m.resolveConversation(ctx, tx, contact.PeerID)
	if err != nil {
		return err
	}
	state, err := m.loadState(ctx, tx, convID, contact.X25519Pub)
	if err != nil {
		return err
	}

	// Idempotent deduplication by wire msg id.
	var existing int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE msg_id = ?`, env.MsgID).Scan(&existing); err != nil {
		return fmt.Errorf("messenger: dedup check: %w", err)
	}

	var ackEnv []byte
	if existing > 0 {
		// Duplicate: only re-seal the ACK on the current sending chain.
		ackEnv, err = m.sealACK(state, env.MsgID)
		if err != nil {
			return err
		}
		if err := m.saveState(ctx, tx, convID, state); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("messenger: commit dedup ack: %w", err)
		}
		return m.dispatchACK(ctx, contact.PeerID, ackEnv)
	}

	sk := &txSkippedKeys{tx: tx, convID: convID}
	plaintext, err := state.Open(m.id.X25519Private(), env.Header, env.context(), env.Payload, sk)
	if err != nil {
		return fmt.Errorf("messenger: open from %s: %w", peerID, err)
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO messages (conversation_id, sender_peer_id, body, status, msg_id, is_from_me)
		 VALUES (?, ?, ?, 'received', ?, 0)`,
		convID, contact.PeerID, string(plaintext), env.MsgID); err != nil {
		return fmt.Errorf("messenger: store inbound message: %w", err)
	}
	// The ACK rides the same state object: Open advanced the receiving
	// chains (possibly via a ratchet step), Seal now advances the sending
	// chains, and one saveState persists the whole updated state.
	ackEnv, err = m.sealACK(state, env.MsgID)
	if err != nil {
		return err
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit receive: %w", err)
	}

	m.logger("received message from %s (%d bytes)", peerID, len(plaintext))
	if m.observer != nil {
		m.observer.OnMessageReceived(peerID, Message{
			Body:      string(plaintext),
			Status:    "received",
			FromMe:    false,
			MsgID:     hex.EncodeToString(env.MsgID),
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		})
	}
	return m.dispatchACK(ctx, contact.PeerID, ackEnv)
}

// handleDeliveryAck authenticates a DELIVERY_ACK under the ratchet session
// and correlates it with the outbox: the acknowledged message is marked
// delivered, removed from the outbox and the advanced ratchet state is
// persisted — all inside one transaction. The ACK is sealed by the peer on
// its sending chain and opened here exactly like a chat message, so a forged
// or tampered ACK (anyone who learns the wire msg_id, which travels in the
// clear) fails AEAD authentication and is rejected without altering any
// state. Unknown (already processed) ACKs are ignored, which makes delivery
// idempotent.
func (m *Messenger) handleDeliveryAck(ctx context.Context, peerID string, env Envelope) error {
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, err := m.resolveConversation(ctx, tx, contact.PeerID)
	if err != nil {
		return err
	}
	state, err := m.loadState(ctx, tx, convID, contact.X25519Pub)
	if err != nil {
		return err
	}
	sk := &txSkippedKeys{tx: tx, convID: convID}
	if _, err := state.Open(m.id.X25519Private(), env.Header, env.context(), env.Payload, sk); err != nil {
		return fmt.Errorf("messenger: open ack from %s: %w", peerID, err)
	}
	// The ACK advanced the receiving chains (possibly via a ratchet step);
	// persist the state together with the outbox changes below.
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}

	var rowID int64
	var targetPeer string
	err = tx.QueryRowContext(ctx,
		`SELECT o.msg_id, o.target_peer_id FROM outbox o JOIN messages m ON m.id = o.msg_id
		  WHERE m.msg_id = ? AND o.target_peer_id = ?`,
		env.MsgID, peerID).Scan(&rowID, &targetPeer)
	if errors.Is(err, sql.ErrNoRows) {
		// Already delivered (or never ours): ACKs are idempotent. The
		// advanced state is still committed above.
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("messenger: commit ack no-op: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("messenger: ack lookup: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE msg_id = ? AND target_peer_id = ?`, rowID, peerID); err != nil {
		return fmt.Errorf("messenger: remove outbox entry: %w", err)
	}
	// Guard against regressing an already-read message: a re-sent ACK
	// (sealed after the peer's read receipt) must not flip 'read' back to
	// 'delivered'.
	if _, err := tx.ExecContext(ctx,
		`UPDATE messages SET status = 'delivered' WHERE id = ? AND status = 'pending'`, rowID); err != nil {
		return fmt.Errorf("messenger: mark delivered: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit ack: %w", err)
	}
	m.logger("message %x confirmed delivered", env.MsgID)
	if m.observer != nil {
		m.observer.OnMessageDelivered(targetPeer, env.MsgID)
	}
	return nil
}

// Flush resends every outbox entry destined for peerID, oldest first, over
// the configured Sender. It stops at the first failure; the remaining
// entries stay pending for the next flush.
func (m *Messenger) Flush(ctx context.Context, peerID string) error {
	if m.sender == nil {
		return nil
	}
	rows, err := m.db.QueryContext(ctx,
		`SELECT o.envelope_bytes FROM outbox o
		 WHERE o.target_peer_id = ? ORDER BY o.msg_id`, peerID)
	if err != nil {
		return fmt.Errorf("messenger: outbox scan: %w", err)
	}
	var envelopes [][]byte
	for rows.Next() {
		var env []byte
		if err := rows.Scan(&env); err != nil {
			rows.Close()
			return fmt.Errorf("messenger: outbox scan: %w", err)
		}
		envelopes = append(envelopes, env)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("messenger: outbox scan: %w", err)
	}
	rows.Close()

	for _, env := range envelopes {
		if err := m.sender.Send(peerID, env); err != nil {
			// Record the failed attempt; the entry stays in the outbox.
			if _, uerr := m.db.ExecContext(ctx,
				`UPDATE outbox SET attempts = attempts + 1 WHERE envelope_bytes = ?`, env); uerr != nil {
				m.logger("outbox attempt counter update failed: %v", uerr)
			}
			return fmt.Errorf("messenger: flush to %s: %w", peerID, err)
		}
	}
	if len(envelopes) > 0 {
		m.logger("flushed %d outbox envelopes to %s", len(envelopes), peerID)
	}
	return nil
}

// PendingOutbox counts the outbox entries for peerID.
func (m *Messenger) PendingOutbox(ctx context.Context, peerID string) (int, error) {
	var n int
	err := m.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM outbox WHERE target_peer_id = ?`, peerID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("messenger: outbox count: %w", err)
	}
	return n, nil
}

// Message is one row of the conversation history.
type Message struct {
	Body   string
	Status string
	FromMe bool
	// Sender is the PeerID attributed to the message; for group history it
	// distinguishes members. It is empty for legacy direct rows.
	Sender string
	// MsgID is the hex-encoded 16-byte wire id, used by clients to
	// deduplicate their own optimistic copies against WS echoes. It is
	// empty for legacy rows created before the msg_id column existed.
	MsgID     string
	CreatedAt string
}

// MarkRead marks every inbound message of the conversation with peerID as
// read and returns how many rows changed. It powers the unread counters in
// the web UI; outbound messages are never counted.
func (m *Messenger) MarkRead(ctx context.Context, peerID string) (int, error) {
	convID, err := m.findConversation(ctx, peerID)
	if err != nil {
		return 0, err
	}
	if convID == 0 {
		return 0, nil
	}
	res, err := m.db.ExecContext(ctx,
		`UPDATE messages SET read = 1
		 WHERE conversation_id = ? AND is_from_me = 0 AND read = 0`, convID)
	if err != nil {
		return 0, fmt.Errorf("messenger: mark read: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("messenger: mark read rows: %w", err)
	}
	return int(n), nil
}

// UnreadCounts returns, for every peer that shares a direct conversation
// with this node, the number of inbound messages not yet marked read.
func (m *Messenger) UnreadCounts(ctx context.Context) (map[string]int, error) {
	rows, err := m.db.QueryContext(ctx,
		`SELECT cm.peer_id, COUNT(m.id)
		 FROM conversation_members cm
		 JOIN conversations c ON c.id = cm.conversation_id AND c.type = 'direct'
		 JOIN messages m ON m.conversation_id = c.id
		 	AND m.is_from_me = 0 AND m.read = 0
		 WHERE cm.peer_id != ?
		 GROUP BY cm.peer_id`, m.id.PeerID())
	if err != nil {
		return nil, fmt.Errorf("messenger: unread counts: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var peer string
		var n int
		if err := rows.Scan(&peer, &n); err != nil {
			return nil, fmt.Errorf("messenger: unread scan: %w", err)
		}
		out[peer] = n
	}
	return out, rows.Err()
}

// History returns the conversation with peerID ordered by arrival.
func (m *Messenger) History(ctx context.Context, peerID string) ([]Message, error) {
	convID, err := m.findConversation(ctx, peerID)
	if err != nil {
		return nil, err
	}
	if convID == 0 {
		return nil, nil
	}
	rows, err := m.db.QueryContext(ctx,
		`SELECT body, status, is_from_me, created_at, msg_id FROM messages
		 WHERE conversation_id = ? AND kind = 'chat' ORDER BY id`, convID)
	if err != nil {
		return nil, fmt.Errorf("messenger: history: %w", err)
	}
	defer rows.Close()

	var out []Message
	for rows.Next() {
		var (
			msg    Message
			fromMe int
			rawID  []byte
		)
		if err := rows.Scan(&msg.Body, &msg.Status, &fromMe, &msg.CreatedAt, &rawID); err != nil {
			return nil, fmt.Errorf("messenger: history scan: %w", err)
		}
		msg.FromMe = fromMe != 0
		if len(rawID) > 0 {
			msg.MsgID = hex.EncodeToString(rawID)
		}
		out = append(out, msg)
	}
	return out, rows.Err()
}

// sealACK seals a DELIVERY_ACK for the given wire message id on the state's
// current sending chain, advancing it. A nil envelope means no ACK could be
// sealed (no sending chain yet), which the callers treat as "skip the ACK".
func (m *Messenger) sealACK(state *ratchet.State, ackedWireID []byte) ([]byte, error) {
	hdr, payload, err := state.Seal(envelopeContext(TypeDeliveryAck, ackedWireID), nil)
	if err != nil {
		if errors.Is(err, ratchet.ErrNotInitialized) {
			m.logger("ack not sealed: sending chain not initialized yet")
			return nil, nil
		}
		return nil, fmt.Errorf("messenger: seal ack: %w", err)
	}
	return BuildEnvelope(TypeDeliveryAck, ackedWireID, hdr, payload), nil
}

// dispatchACK sends a sealed ACK over the live session. ACK loss is not
// fatal: the peer re-sends the message and the dedup path re-seals the ACK.
func (m *Messenger) dispatchACK(ctx context.Context, peerID string, envelope []byte) error {
	if envelope == nil || m.sender == nil {
		return nil
	}
	if err := m.sender.Send(peerID, envelope); err != nil {
		m.logger("delivery ACK to %s failed (peer will retry): %v", peerID, err)
	}
	return nil
}

// envelopeContext builds the caller context bound into the AEAD associated
// data: envelope version, type and the wire message id.
func envelopeContext(typ uint8, msgID []byte) []byte {
	ctx := make([]byte, 0, envelopeHeaderSize)
	ctx = append(ctx, EnvelopeVersion, typ)
	return append(ctx, msgID...)
}
