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

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.Version, err)
		}
		for _, stmt := range m.Up {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("apply migration %d (%s): %w", m.Version, m.Name, err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, name) VALUES (?, ?)`, m.Version, m.Name); err != nil {
			tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.Version, err)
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
