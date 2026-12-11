package messenger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"p2pchat/internal/ratchet"
)

// resolveConversation returns the direct conversation between this node and
// peerID, creating it (conversation + both member rows) if needed. It must
// run inside the caller's BEGIN IMMEDIATE transaction so that two processes
// (node and CLI) can never create duplicate conversations for the same pair.
func (m *Messenger) resolveConversation(ctx context.Context, tx *sql.Tx, peerID string) (int64, error) {
	convID, err := m.findConversationTx(ctx, tx, peerID)
	if err != nil {
		return 0, err
	}
	if convID != 0 {
		return convID, nil
	}

	res, err := tx.ExecContext(ctx, `INSERT INTO conversations (type) VALUES ('direct')`)
	if err != nil {
		return 0, fmt.Errorf("messenger: create conversation: %w", err)
	}
	convID, err = res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("messenger: conversation id: %w", err)
	}
	for _, member := range []string{m.id.PeerID(), peerID} {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO conversation_members (conversation_id, peer_id) VALUES (?, ?)`,
			convID, member); err != nil {
			return 0, fmt.Errorf("messenger: add conversation member: %w", err)
		}
	}
	return convID, nil
}

// findConversation returns the direct conversation id for peerID, or 0 when
// no conversation exists yet.
func (m *Messenger) findConversation(ctx context.Context, peerID string) (int64, error) {
	convID, err := m.findConversationTx(ctx, nil, peerID)
	if err != nil {
		return 0, err
	}
	return convID, nil
}

// findConversationTx finds the direct conversation containing both this node
// and peerID as members. tx may be nil (plain read on the pool).
func (m *Messenger) findConversationTx(ctx context.Context, tx *sql.Tx, peerID string) (int64, error) {
	q := `SELECT c.id FROM conversations c
		WHERE c.type = 'direct'
		  AND EXISTS (SELECT 1 FROM conversation_members m
		              WHERE m.conversation_id = c.id AND m.peer_id = ?)
		  AND EXISTS (SELECT 1 FROM conversation_members m
		              WHERE m.conversation_id = c.id AND m.peer_id = ?)
		ORDER BY c.id LIMIT 1`
	var (
		convID int64
		scan   scanner
	)
	if tx != nil {
		scan = tx
	} else {
		scan = m.db
	}
	err := scan.QueryRowContext(ctx, q, m.id.PeerID(), peerID).Scan(&convID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("messenger: find conversation: %w", err)
	}
	return convID, nil
}

// loadState returns the deserialized ratchet state of a conversation,
// creating and persisting a fresh one when the conversation has none yet.
// theirStaticPub is only used for creation; an existing state carries its
// own endpoints and is never overwritten. A state in an unsupported or
// corrupted serialization format (ratchet.ErrBadState) is recreated from
// the deterministic key derivation — both sides re-bootstrap in lockstep,
// so discarding local progress is safe.
func (m *Messenger) loadState(ctx context.Context, tx *sql.Tx, convID int64, theirStaticPub []byte) (*ratchet.State, error) {
	var blob []byte
	err := tx.QueryRowContext(ctx,
		`SELECT state FROM ratchet_states WHERE conversation_id = ?`, convID).Scan(&blob)
	if err == nil {
		state, err := ratchet.UnmarshalState(blob)
		if err == nil {
			return state, nil
		}
		if !errors.Is(err, ratchet.ErrBadState) {
			return nil, fmt.Errorf("messenger: load ratchet state: %w", err)
		}
		// Unsupported/corrupt format: recreate deterministically.
		m.logger("ratchet state for conversation %d is not loadable (%v); re-bootstrapping", convID, err)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("messenger: load ratchet state: %w", err)
	}

	state, err := ratchet.New(m.id.X25519Private(), m.id.X25519Public(), theirStaticPub)
	if err != nil {
		return nil, fmt.Errorf("messenger: init ratchet state: %w", err)
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return nil, err
	}
	return state, nil
}

// saveState persists the serialized ratchet state (upsert on the
// conversation's primary key).
func (m *Messenger) saveState(ctx context.Context, tx *sql.Tx, convID int64, state *ratchet.State) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO ratchet_states (conversation_id, state, updated_at)
		 VALUES (?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT(conversation_id) DO UPDATE
		   SET state = excluded.state, updated_at = CURRENT_TIMESTAMP`,
		convID, ratchet.MarshalState(state))
	if err != nil {
		return fmt.Errorf("messenger: save ratchet state: %w", err)
	}
	return nil
}

// insertOutgoing stores a sealed outgoing message (attributed to this node)
// and its outbox entry routed to targetPeerID.
func (m *Messenger) insertOutgoing(ctx context.Context, tx *sql.Tx, convID int64, targetPeerID, body string, msgID, envelope []byte) error {
	res, err := tx.ExecContext(ctx,
		`INSERT INTO messages (conversation_id, sender_peer_id, body, status, msg_id, is_from_me)
		 VALUES (?, ?, ?, 'pending', ?, 1)`,
		convID, m.id.PeerID(), body, msgID)
	if err != nil {
		return fmt.Errorf("messenger: store outgoing message: %w", err)
	}
	rowID, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("messenger: message id: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO outbox (msg_id, conversation_id, target_peer_id, envelope_bytes)
		 VALUES (?, ?, ?, ?)`,
		rowID, convID, targetPeerID, envelope); err != nil {
		return fmt.Errorf("messenger: queue outbox entry: %w", err)
	}
	return nil
}

// txSkippedKeys adapts the skipped_keys table to the ratchet.SkippedKeys
// interface. All operations run inside the conversation's transaction, so
// keys are only persisted when the whole open (and the message store)
// commits, and a failed open leaves no trace.
type txSkippedKeys struct {
	tx     *sql.Tx
	convID int64
}

// Lookup implements ratchet.SkippedKeys.
func (k *txSkippedKeys) Lookup(dhPub []byte, msgNum uint32) ([]byte, bool, error) {
	var key []byte
	err := k.tx.QueryRowContext(context.Background(),
		`SELECT message_key FROM skipped_keys
		 WHERE conversation_id = ? AND dh_pub = ? AND msg_num = ?`,
		k.convID, dhPub, msgNum).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("messenger: skipped key lookup: %w", err)
	}
	return key, true, nil
}

// Store implements ratchet.SkippedKeys; storing a duplicate is a no-op.
func (k *txSkippedKeys) Store(dhPub []byte, msgNum uint32, key []byte) error {
	_, err := k.tx.ExecContext(context.Background(),
		`INSERT OR IGNORE INTO skipped_keys (conversation_id, dh_pub, msg_num, message_key)
		 VALUES (?, ?, ?, ?)`,
		k.convID, dhPub, msgNum, key)
	if err != nil {
		return fmt.Errorf("messenger: store skipped key: %w", err)
	}
	return nil
}

// Delete implements ratchet.SkippedKeys; the key is removed immediately
// after use, as required.
func (k *txSkippedKeys) Delete(dhPub []byte, msgNum uint32) error {
	if _, err := k.tx.ExecContext(context.Background(),
		`DELETE FROM skipped_keys
		 WHERE conversation_id = ? AND dh_pub = ? AND msg_num = ?`,
		k.convID, dhPub, msgNum); err != nil {
		return fmt.Errorf("messenger: delete skipped key: %w", err)
	}
	return nil
}

// scanner abstracts *sql.DB and *sql.Tx for query execution.
type scanner interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}
