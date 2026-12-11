package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// applyLegacyMigrations builds a schema at version 3 (before group chats)
// by applying only the first three migrations, simulating a database that
// existed before migration 4.
func applyLegacyMigrations(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx,
		`CREATE TABLE schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations[:3] {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		for _, stmt := range m.Up {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("legacy migration %d: %v", m.Version, err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, name) VALUES (?, ?)`, m.Version, m.Name); err != nil {
			t.Fatalf("record: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}
	}
}

// TestMigrationGroupChatsOverLegacyDirect verifies that migration 4
// preserves existing direct conversations (rows, ids, members, messages,
// ratchet state) while widening the conversations type CHECK and creating
// the group tables.
func TestMigrationGroupChatsOverLegacyDirect(t *testing.T) {
	ctx := context.Background()

	// Build a pre-stage-7 database (schema v3) with live direct-chat data
	// by applying only the first three migrations.
	legacyPath := filepath.Join(t.TempDir(), "legacy.db")
	ldb, err := sql.Open("sqlite", legacyPath+"?_txlock=immediate")
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	defer ldb.Close()
	applyLegacyMigrations(t, ldb)

	// Seed a direct conversation with members, messages and ratchet state.
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO conversations (id, type) VALUES (1, 'direct')`); err != nil {
		t.Fatalf("insert conversation: %v", err)
	}
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO conversation_members (conversation_id, peer_id) VALUES (1, 'peer-alice'), (1, 'peer-bob')`); err != nil {
		t.Fatalf("insert members: %v", err)
	}
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO messages (id, conversation_id, sender_peer_id, body, status, msg_id, is_from_me)
		 VALUES (10, 1, 'peer-alice', 'старое сообщение', 'received', x'0000000000000000000000000000000a', 0)`); err != nil {
		t.Fatalf("insert message: %v", err)
	}
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO ratchet_states (conversation_id, state) VALUES (1, x'deadbeef')`); err != nil {
		t.Fatalf("insert ratchet state: %v", err)
	}

	// Now run the full migration chain (adds migration 4).
	if err := Migrate(ldb); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	// All legacy rows survived intact.
	var ctype string
	if err := ldb.QueryRowContext(ctx, `SELECT type FROM conversations WHERE id = 1`).Scan(&ctype); err != nil {
		t.Fatalf("conversation gone after migration: %v", err)
	}
	if ctype != "direct" {
		t.Fatalf("conversation type = %q, want direct", ctype)
	}
	var body string
	if err := ldb.QueryRowContext(ctx, `SELECT body FROM messages WHERE id = 10`).Scan(&body); err != nil {
		t.Fatalf("message gone after migration: %v", err)
	}
	if body != "старое сообщение" {
		t.Fatalf("message body = %q", body)
	}
	var members int
	if err := ldb.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM conversation_members WHERE conversation_id = 1`).Scan(&members); err != nil || members != 2 {
		t.Fatalf("members after migration: count=%d err=%v, want 2", members, err)
	}
	var rs []byte
	if err := ldb.QueryRowContext(ctx,
		`SELECT state FROM ratchet_states WHERE conversation_id = 1`).Scan(&rs); err != nil || len(rs) == 0 {
		t.Fatalf("ratchet state after migration: err=%v", err)
	}

	// The type CHECK now accepts 'group' and the group tables exist.
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO conversations (id, type) VALUES (2, 'group')`); err != nil {
		t.Fatalf("insert group conversation: %v", err)
	}
	gid := make([]byte, 32)
	for i := range gid {
		gid[i] = byte(i + 1)
	}
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO groups (conversation_id, group_id, name, creator_peer_id, current_epoch)
		 VALUES (2, ?, 'тестовая группа', 'peer-alice', 0)`, gid); err != nil {
		t.Fatalf("insert group: %v", err)
	}
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO group_keys (conversation_id, epoch, key_bytes) VALUES (2, 0, ?)`, make([]byte, 32)); err != nil {
		t.Fatalf("insert group key: %v", err)
	}
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO group_envelopes (msg_id, conversation_id, epoch, sender_peer_id, envelope_bytes)
		 VALUES (?, 2, 0, 'peer-alice', x'01')`, make([]byte, 16)); err != nil {
		t.Fatalf("insert group envelope: %v", err)
	}
	// Group members live in conversation_members like direct chats.
	if _, err := ldb.ExecContext(ctx,
		`INSERT INTO conversation_members (conversation_id, peer_id) VALUES (2, 'peer-alice')`); err != nil {
		t.Fatalf("insert group member: %v", err)
	}

	// Foreign keys are back ON after the migration and cascade works.
	var fk int
	if err := ldb.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d (err %v), want 1", fk, err)
	}
	if _, err := ldb.ExecContext(ctx, `DELETE FROM conversations WHERE id = 2`); err != nil {
		t.Fatalf("delete group conversation: %v", err)
	}
	var gcount, kcount, ecount, mcount int
	if err := ldb.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups`).Scan(&gcount); err != nil || gcount != 0 {
		t.Fatalf("groups after cascade: %d err %v", gcount, err)
	}
	if err := ldb.QueryRowContext(ctx, `SELECT COUNT(*) FROM group_keys`).Scan(&kcount); err != nil || kcount != 0 {
		t.Fatalf("group_keys after cascade: %d err %v", kcount, err)
	}
	if err := ldb.QueryRowContext(ctx, `SELECT COUNT(*) FROM group_envelopes`).Scan(&ecount); err != nil || ecount != 0 {
		t.Fatalf("group_envelopes after cascade: %d err %v", ecount, err)
	}
	if err := ldb.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM conversation_members WHERE conversation_id = 2`).Scan(&mcount); err != nil || mcount != 0 {
		t.Fatalf("group members after cascade: %d err %v", mcount, err)
	}

	// Re-running Migrate is idempotent.
	if err := Migrate(ldb); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	versions, err := AppliedMigrations(ldb)
	if err != nil {
		t.Fatalf("AppliedMigrations: %v", err)
	}
	want := []int{1, 2, 3, 4, 5, 6}
	if len(versions) != len(want) {
		t.Fatalf("applied versions = %v, want %v", versions, want)
	}
	for i := range want {
		if versions[i] != want[i] {
			t.Fatalf("applied versions = %v, want %v", versions, want)
		}
	}
}