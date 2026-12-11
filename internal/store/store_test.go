package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestOpenCreatesSchemaAndAppliesPragmas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "p2pchat.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	wantTables := []string{
		"contacts",
		"conversations",
		"conversation_members",
		"ratchet_states",
		"skipped_keys",
		"messages",
		"outbox",
		"schema_migrations",
	}
	for _, table := range wantTables {
		var name string
		err := db.QueryRowContext(context.Background(),
			`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err != nil {
			t.Errorf("table %s missing: %v", table, err)
		}
	}

	pragmas := map[string]any{
		"journal_mode": "wal",
		"foreign_keys": int64(1),
		"busy_timeout": int64(5000),
	}
	for pragma, want := range pragmas {
		var got any
		if err := db.QueryRowContext(context.Background(), "PRAGMA "+pragma).Scan(&got); err != nil {
			t.Errorf("PRAGMA %s: %v", pragma, err)
			continue
		}
		if got != want {
			t.Errorf("PRAGMA %s = %v (%T), want %v", pragma, got, got, want)
		}
	}

	versions, err := AppliedMigrations(db)
	if err != nil {
		t.Fatalf("AppliedMigrations: %v", err)
	}
	if len(versions) != len(migrations) {
		t.Fatalf("AppliedMigrations = %v, want %d migrations", versions, len(migrations))
	}
	for i, m := range migrations {
		if versions[i] != m.Version {
			t.Errorf("AppliedMigrations = %v, want every migration version in order", versions)
			break
		}
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p2pchat.db")

	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open (first): %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	db, err = Open(path)
	if err != nil {
		t.Fatalf("Open (second): %v", err)
	}
	defer db.Close()

	versions, err := AppliedMigrations(db)
	if err != nil {
		t.Fatalf("AppliedMigrations: %v", err)
	}
	if len(versions) != len(migrations) {
		t.Fatalf("AppliedMigrations after reopen = %v, want %d migrations", versions, len(migrations))
	}
	for i, m := range migrations {
		if versions[i] != m.Version {
			t.Errorf("AppliedMigrations after reopen = %v, want every migration version in order", versions)
			break
		}
	}
}

func TestForeignKeysEnforced(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "p2pchat.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	// messages.conversation_id references conversations(id); with
	// foreign_keys=ON this insert must fail.
	_, err = db.ExecContext(context.Background(),
		`INSERT INTO messages (conversation_id, sender_peer_id, body, status) VALUES (999, 'peer', 'x', 'pending')`)
	if err == nil {
		t.Fatal("insert with dangling conversation_id succeeded, foreign keys are not enforced")
	}
}

func TestBasicCRUDThroughSchema(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "p2pchat.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified) VALUES ('peer1', 'alice', '127.0.0.1:1', ?, ?, 0)`,
		make([]byte, 32), make([]byte, 32)); err != nil {
		t.Fatalf("insert contact: %v", err)
	}

	res, err := db.ExecContext(ctx,
		`INSERT INTO conversations (type) VALUES ('direct')`)
	if err != nil {
		t.Fatalf("insert conversation: %v", err)
	}
	convID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("LastInsertId: %v", err)
	}

	if _, err := db.ExecContext(ctx,
		`INSERT INTO conversation_members (conversation_id, peer_id) VALUES (?, 'peer1')`, convID); err != nil {
		t.Fatalf("insert member: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO messages (conversation_id, sender_peer_id, body, status) VALUES (?, 'peer1', 'hello', 'received')`, convID); err != nil {
		t.Fatalf("insert message: %v", err)
	}

	var body string
	if err := db.QueryRowContext(ctx,
		`SELECT body FROM messages WHERE conversation_id=?`, convID).Scan(&body); err != nil {
		t.Fatalf("select message: %v", err)
	}
	if body != "hello" {
		t.Errorf("body = %q, want hello", body)
	}

	// CHECK constraints must hold. Since stage 7A 'group' is a valid type;
	// anything else is still rejected.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO conversations (type) VALUES ('channel')`); err == nil {
		t.Error("invalid conversation type accepted")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO messages (conversation_id, sender_peer_id, body, status) VALUES (?, 'peer1', 'x', 'shred')`, convID); err == nil {
		t.Error("invalid message status accepted")
	}
}

func TestOpenEmptyPath(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("Open with empty path succeeded")
	}
}
