package store

import (
	"context"
	"database/sql"
	"fmt"
)

// migration is a single forward-only schema change.
type migration struct {
	Version int
	Name    string
	// Up contains the statements applied in one transaction, in order.
	Up []string
	// Before runs (outside the migration transaction) right before the Up
	// statements, After runs right after the transaction is committed or
	// rolled back. They exist for per-connection PRAGMAs such as
	// foreign_keys, which is a no-op inside a transaction. After must run
	// even when Up fails, so the connection state is always restored.
	Before func(db *sql.DB) error
	After  func(db *sql.DB) error
}

// migrations is the ordered list of all schema migrations. New migrations
// are appended; existing entries are never modified.
var migrations = []migration{
	{
		Version: 1,
		Name:    "initial_schema",
		Up: []string{
			`CREATE TABLE contacts (
				peer_id     TEXT PRIMARY KEY,
				alias       TEXT NOT NULL DEFAULT '',
				addr        TEXT NOT NULL DEFAULT '',
				ed25519_pub BLOB NOT NULL,
				x25519_pub  BLOB NOT NULL,
				verified    INTEGER NOT NULL DEFAULT 0,
				created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE conversations (
				id         INTEGER PRIMARY KEY AUTOINCREMENT,
				type       TEXT NOT NULL CHECK (type IN ('direct')),
				created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE conversation_members (
				conversation_id            INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
				peer_id                    TEXT NOT NULL,
				last_read_message_id       INTEGER,
				PRIMARY KEY (conversation_id, peer_id)
			)`,
			`CREATE TABLE ratchet_states (
				conversation_id INTEGER PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
				state           BLOB NOT NULL,
				updated_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE skipped_keys (
				conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
				dh_pub          BLOB NOT NULL,
				msg_num         INTEGER NOT NULL,
				message_key     BLOB NOT NULL,
				created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY (conversation_id, dh_pub, msg_num)
			)`,
			`CREATE TABLE messages (
				id              INTEGER PRIMARY KEY AUTOINCREMENT,
				conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
				sender_peer_id  TEXT NOT NULL,
				body            TEXT NOT NULL,
				status          TEXT NOT NULL CHECK (status IN ('pending','delivered','read','received')),
				created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE INDEX idx_messages_conversation ON messages(conversation_id, id)`,
			`CREATE TABLE outbox (
				msg_id          INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
				conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
				target_peer_id  TEXT NOT NULL,
				envelope_bytes  BLOB NOT NULL,
				attempts        INTEGER NOT NULL DEFAULT 0,
				next_retry_at   TIMESTAMP,
				created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE INDEX idx_outbox_next_retry ON outbox(next_retry_at)`,
		},
	},
	{
		Version: 2,
		Name:    "messages_wire_id",
		Up: []string{
			// msg_id is the 16-byte wire identifier used for end-to-end
			// deduplication and DELIVERY_ACK correlation. It is distinct
			// from the local row id used by outbox.
			`ALTER TABLE messages ADD COLUMN msg_id BLOB`,
			// is_from_me distinguishes messages sealed by this node from
			// messages received from the peer (both are sender-attributed
			// in sender_peer_id).
			`ALTER TABLE messages ADD COLUMN is_from_me INTEGER NOT NULL DEFAULT 0`,
			// Idempotent processing of inbound messages and ACK lookup by
			// wire id. NULLs (legacy rows) are distinct in SQLite, so the
			// unique index only constrains real wire ids.
			`CREATE UNIQUE INDEX idx_messages_msg_id ON messages(msg_id)`,
		},
	},
	{
		Version: 3,
		Name:    "messages_read_flag",
		Up: []string{
			// read marks inbound messages the local user has seen (opened
			// the conversation), powering per-contact unread counters in
			// the web UI. Outbound messages keep the default 0 and are
			// never counted.
			`ALTER TABLE messages ADD COLUMN read INTEGER NOT NULL DEFAULT 0`,
		},
	},
	{
		Version: 4,
		Name:    "group_chats",
		// The conversations table carries a CHECK constraint that SQLite
		// cannot ALTER in place, so widening it from ('direct') to
		// ('direct','group') requires a table rebuild. Foreign keys are
		// turned off around the rebuild: dropping the parent table with
		// FK enforcement on would cascade-delete every member and message
		// row of existing direct conversations.
		Before: func(db *sql.DB) error {
			_, err := db.ExecContext(context.Background(), "PRAGMA foreign_keys=OFF")
			return err
		},
		After: func(db *sql.DB) error {
			_, err := db.ExecContext(context.Background(), "PRAGMA foreign_keys=ON")
			return err
		},
		Up: []string{
			// Rebuild conversations with the widened type CHECK, preserving
			// all existing direct-conversation rows verbatim.
			`CREATE TABLE conversations_new (
				id         INTEGER PRIMARY KEY AUTOINCREMENT,
				type       TEXT NOT NULL CHECK (type IN ('direct','group')),
				created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`INSERT INTO conversations_new (id, type, created_at)
			 SELECT id, type, created_at FROM conversations`,
			`DROP TABLE conversations`,
			`ALTER TABLE conversations_new RENAME TO conversations`,
			// Group metadata. conversation_members keeps the active members
			// of a group conversation (peer_id), exactly as for direct chats;
			// removing a member on exclusion is a plain DELETE there.
			`CREATE TABLE groups (
				conversation_id INTEGER PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
				group_id        BLOB NOT NULL UNIQUE CHECK (length(group_id) = 32),
				name            TEXT NOT NULL DEFAULT '',
				creator_peer_id TEXT NOT NULL,
				current_epoch   INTEGER NOT NULL DEFAULT 0,
				created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			// Epoch keys: every group key ever used, so late-arriving messages
			// of an old epoch stay decryptable. After an exclusion the rotated
			// key is simply never distributed to the removed member.
			`CREATE TABLE group_keys (
				conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
				epoch           INTEGER NOT NULL,
				key_bytes       BLOB NOT NULL CHECK (length(key_bytes) = 32),
				created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY (conversation_id, epoch)
			)`,
			// Raw signed+encrypted envelopes for gossip retransmission (stage
			// 7B): any member can forward a missed message to another member
			// verbatim, and the receiver still verifies the author's Ed25519
			// signature, so a forwarder cannot forge messages.
			`CREATE TABLE group_envelopes (
				msg_id         BLOB PRIMARY KEY CHECK (length(msg_id) = 16),
				conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
				epoch          INTEGER NOT NULL,
				sender_peer_id TEXT NOT NULL,
				envelope_bytes BLOB NOT NULL,
				created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE INDEX idx_group_envelopes_conversation ON group_envelopes(conversation_id, msg_id)`,
		},
	},
	{
		Version: 5,
		Name:    "group_fanout",
		Up: []string{
			// kind separates chat rows from group control rows: invites and
			// key distributions must satisfy the outbox FK (one messages row
			// per queued envelope) without polluting chat history.
			`ALTER TABLE messages ADD COLUMN kind TEXT NOT NULL DEFAULT 'chat' CHECK (kind IN ('chat','control'))`,
			// Group messages fan out to every member, so one messages row can
			// have several outbox entries (one sealed copy per recipient).
			// The old schema made outbox.msg_id the primary key, allowing
			// only one; rebuild with an own row id and a (msg_id, target)
			// uniqueness constraint. Nothing references outbox, so the rebuild
			// is safe with foreign keys on.
			`CREATE TABLE outbox_new (
				id              INTEGER PRIMARY KEY AUTOINCREMENT,
				msg_id          INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
				conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
				target_peer_id  TEXT NOT NULL,
				envelope_bytes  BLOB NOT NULL,
				attempts        INTEGER NOT NULL DEFAULT 0,
				next_retry_at   TIMESTAMP,
				created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
				UNIQUE (msg_id, target_peer_id)
			)`,
			`INSERT INTO outbox_new (msg_id, conversation_id, target_peer_id, envelope_bytes, attempts, next_retry_at, created_at)
			 SELECT msg_id, conversation_id, target_peer_id, envelope_bytes, attempts, next_retry_at, created_at
			   FROM outbox`,
			`DROP TABLE outbox`,
			`ALTER TABLE outbox_new RENAME TO outbox`,
			`CREATE INDEX idx_outbox_next_retry ON outbox(next_retry_at)`,
		},
	},
	{
		Version: 6,
		Name:    "inbound_envelope_dedup",
		Up: []string{
			// Group message envelopes must be deduplicated by their 1-1 wire
			// msg id BEFORE opening the ratchet session: a re-delivery of the
			// same envelope (lost ACK) carries an already-consumed message
			// number and would fail Open. Direct messages deduplicate via
			// messages.msg_id, but group messages store the GROUP wire id
			// there, so the wrapper id needs its own table.
			`CREATE TABLE inbound_envelopes (
				wire_msg_id BLOB PRIMARY KEY,
				created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
		},
	},
}

// Migrate applies all pending migrations in order, each inside its own
// transaction together with its schema_migrations bookkeeping row.
func Migrate(db *sql.DB) error {
	ctx := context.Background()
	if _, err := db.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	for _, m := range migrations {
		var count int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.Version).Scan(&count); err != nil {
			return fmt.Errorf("check migration %d: %w", m.Version, err)
		}
		if count > 0 {
			continue
		}

		if m.Before != nil {
			if err := m.Before(db); err != nil {
				return fmt.Errorf("migration %d (%s) before: %w", m.Version, m.Name, err)
			}
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			if m.After != nil {
				_ = m.After(db)
			}
			return fmt.Errorf("begin migration %d: %w", m.Version, err)
		}
		fail := func(err error) error {
			tx.Rollback()
			if m.After != nil {
				_ = m.After(db)
			}
			return err
		}
		for _, stmt := range m.Up {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fail(fmt.Errorf("apply migration %d (%s): %w", m.Version, m.Name, err))
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, name) VALUES (?, ?)`, m.Version, m.Name); err != nil {
			return fail(fmt.Errorf("record migration %d: %w", m.Version, err))
		}
		if err := tx.Commit(); err != nil {
			return fail(fmt.Errorf("commit migration %d: %w", m.Version, err))
		}
		if m.After != nil {
			if err := m.After(db); err != nil {
				return fmt.Errorf("migration %d (%s) after: %w", m.Version, m.Name, err)
			}
		}
	}
	return nil
}

// AppliedMigrations returns the versions already applied, ascending.
func AppliedMigrations(db *sql.DB) ([]int, error) {
	rows, err := db.QueryContext(context.Background(),
		`SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var versions []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		versions = append(versions, v)
	}
	return versions, rows.Err()
}
