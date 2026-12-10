package contacts

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/store"
)

func newTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "p2pchat.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func newTestInvite(t *testing.T, addr string) (*identity.Identity, *invite.Invite) {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	s, err := invite.Generate(id, addr)
	if err != nil {
		t.Fatalf("invite.Generate: %v", err)
	}
	inv, err := invite.Parse(s)
	if err != nil {
		t.Fatalf("invite.Parse: %v", err)
	}
	return id, inv
}

func TestAddAndList(t *testing.T) {
	db := newTestDB(t)
	id, inv := newTestInvite(t, "10.0.0.5:8472")

	ctx := context.Background()
	if err := Add(ctx, db, inv, "alice"); err != nil {
		t.Fatalf("Add: %v", err)
	}

	list, err := List(ctx, db)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("List returned %d contacts, want 1", len(list))
	}
	c := list[0]
	if c.PeerID != id.PeerID() {
		t.Errorf("PeerID = %s, want %s", c.PeerID, id.PeerID())
	}
	if c.Alias != "alice" {
		t.Errorf("Alias = %q, want alice", c.Alias)
	}
	if c.Addr != "10.0.0.5:8472" {
		t.Errorf("Addr = %q", c.Addr)
	}
	if !bytes.Equal(c.Ed25519Pub, id.Ed25519Public()) || !bytes.Equal(c.X25519Pub, id.X25519Public()) {
		t.Error("public keys mismatch")
	}
	if c.Verified {
		t.Error("new contact must be unverified")
	}
	if c.CreatedAt.IsZero() {
		t.Error("CreatedAt is zero")
	}
}

func TestAddIsIdempotentAndUpdatesAddr(t *testing.T) {
	db := newTestDB(t)
	id, inv := newTestInvite(t, "10.0.0.5:8472")

	ctx := context.Background()
	if err := Add(ctx, db, inv, "alice"); err != nil {
		t.Fatalf("Add (first): %v", err)
	}
	// Re-add with a new address and an empty alias: addr updates, alias kept.
	_, inv2, err := func() (*identity.Identity, *invite.Invite, error) {
		id2, err := identity.FromPrivateKeys(id.Ed25519Private(), id.X25519Private())
		if err != nil {
			return nil, nil, err
		}
		s, err := invite.Generate(id2, "10.0.0.5:9999")
		if err != nil {
			return nil, nil, err
		}
		inv, err := invite.Parse(s)
		return id2, inv, err
	}()
	if err != nil {
		t.Fatalf("re-invite: %v", err)
	}
	if err := Add(ctx, db, inv2, ""); err != nil {
		t.Fatalf("Add (second): %v", err)
	}

	list, err := List(ctx, db)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("List returned %d contacts, want 1", len(list))
	}
	if list[0].Addr != "10.0.0.5:9999" {
		t.Errorf("Addr = %q, want updated 10.0.0.5:9999", list[0].Addr)
	}
	if list[0].Alias != "alice" {
		t.Errorf("Alias = %q, want alice (kept)", list[0].Alias)
	}
}

func TestAddRejectsKeySubstitution(t *testing.T) {
	db := newTestDB(t)
	_, inv := newTestInvite(t, "10.0.0.5:8472")

	ctx := context.Background()
	if err := Add(ctx, db, inv, "alice"); err != nil {
		t.Fatalf("Add: %v", err)
	}

	// Simulate a tampered row: same PeerID, different keys.
	if _, err := db.ExecContext(ctx,
		`UPDATE contacts SET ed25519_pub = ?, x25519_pub = ? WHERE peer_id = ?`,
		make([]byte, 32), make([]byte, 32), inv.PeerID); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	err := Add(ctx, db, inv, "alice")
	if !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("Add with substituted keys: got %v, want ErrKeyMismatch", err)
	}
	// The rejected Add must not have restored or modified the row.
	c, err := GetByPeerID(ctx, db, inv.PeerID)
	if err != nil {
		t.Fatalf("GetByPeerID: %v", err)
	}
	if !bytes.Equal(c.Ed25519Pub, make([]byte, 32)) {
		t.Error("row was modified by the rejected Add")
	}
}

func TestGetByX25519(t *testing.T) {
	db := newTestDB(t)
	id, inv := newTestInvite(t, "10.0.0.5:8472")
	ctx := context.Background()

	if err := Add(ctx, db, inv, ""); err != nil {
		t.Fatalf("Add: %v", err)
	}
	c, err := GetByX25519(ctx, db, id.X25519Public())
	if err != nil {
		t.Fatalf("GetByX25519: %v", err)
	}
	if c.PeerID != id.PeerID() {
		t.Errorf("PeerID = %s, want %s", c.PeerID, id.PeerID())
	}

	if _, err := GetByX25519(ctx, db, make([]byte, 32)); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetByX25519 unknown key: got %v, want ErrNotFound", err)
	}
	if _, err := GetByPeerID(ctx, db, "deadbeef"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetByPeerID unknown: got %v, want ErrNotFound", err)
	}
}

func TestAddNilInvite(t *testing.T) {
	db := newTestDB(t)
	if err := Add(context.Background(), db, nil, ""); err == nil {
		t.Fatal("Add(nil) succeeded")
	}
}

func TestListEmpty(t *testing.T) {
	db := newTestDB(t)
	list, err := List(context.Background(), db)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("List returned %d contacts, want 0", len(list))
	}
}
