// Package contacts manages the local contact list stored in SQLite.
// Contacts are imported from signature-verified invite strings; public keys
// of an existing contact are never silently replaced (key substitution is
// rejected), because the transport layer relies on them for MITM protection.
package contacts

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"p2pchat/internal/invite"
)

// Contact is one entry of the local contact list.
type Contact struct {
	PeerID     string
	Alias      string
	Addr       string
	Ed25519Pub []byte
	X25519Pub  []byte
	Verified   bool
	CreatedAt  time.Time
}

// ErrKeyMismatch reports an attempt to store a contact under a PeerID that
// already exists with different public keys.
var ErrKeyMismatch = errors.New("contacts: peer already exists with different public keys; refusing to replace them")

// ErrNotFound reports a missing contact.
var ErrNotFound = errors.New("contacts: contact not found")

// Add imports a verified invite into the contact list. Re-adding the same
// identity updates its alias and address but never its keys; importing the
// same PeerID with different keys fails with ErrKeyMismatch.
func Add(ctx context.Context, db *sql.DB, inv *invite.Invite, alias string) error {
	if inv == nil {
		return errors.New("contacts: nil invite")
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("contacts: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	var (
		existEd []byte
		existX  []byte
		existAt time.Time
	)
	err = tx.QueryRowContext(ctx,
		`SELECT ed25519_pub, x25519_pub, created_at FROM contacts WHERE peer_id = ?`,
		inv.PeerID).Scan(&existEd, &existX, &existAt)
	switch {
	case err == sql.ErrNoRows:
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified)
			 VALUES (?, ?, ?, ?, ?, 0)`,
			inv.PeerID, alias, inv.Addr, inv.Ed25519Pub, inv.X25519Pub); err != nil {
			return fmt.Errorf("contacts: insert: %w", err)
		}
	case err != nil:
		return fmt.Errorf("contacts: lookup existing: %w", err)
	default:
		if !bytes.Equal(existEd, inv.Ed25519Pub) || !bytes.Equal(existX, inv.X25519Pub) {
			return fmt.Errorf("%w: %s", ErrKeyMismatch, inv.PeerID)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE contacts SET addr = ?, alias = CASE WHEN ? = '' THEN alias ELSE ? END WHERE peer_id = ?`,
			inv.Addr, alias, alias, inv.PeerID); err != nil {
			return fmt.Errorf("contacts: update: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("contacts: commit: %w", err)
	}
	return nil
}

// SetVerified marks a contact's Safety Number as verified (or un-verifies
// it). It fails with ErrNotFound when the contact is unknown.
func SetVerified(ctx context.Context, db *sql.DB, peerID string, verified bool) error {
	res, err := db.ExecContext(ctx,
		`UPDATE contacts SET verified = ? WHERE peer_id = ?`, verified, peerID)
	if err != nil {
		return fmt.Errorf("contacts: set verified: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, peerID)
	}
	return nil
}

// List returns all contacts ordered by alias then PeerID.
func List(ctx context.Context, db *sql.DB) ([]Contact, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT peer_id, alias, addr, ed25519_pub, x25519_pub, verified, created_at
		 FROM contacts ORDER BY alias, peer_id`)
	if err != nil {
		return nil, fmt.Errorf("contacts: list: %w", err)
	}
	defer rows.Close()

	var out []Contact
	for rows.Next() {
		c, err := scanContact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("contacts: list: %w", err)
	}
	return out, nil
}

// GetByPeerID returns one contact by its PeerID.
func GetByPeerID(ctx context.Context, db *sql.DB, peerID string) (Contact, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT peer_id, alias, addr, ed25519_pub, x25519_pub, verified, created_at
		 FROM contacts WHERE peer_id = ?`, peerID)
	if err != nil {
		return Contact{}, fmt.Errorf("contacts: get by peer id: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return Contact{}, err
		}
		return Contact{}, fmt.Errorf("%w: %s", ErrNotFound, peerID)
	}
	return scanContact(rows)
}

// GetByX25519 returns the contact owning the given X25519 static public key.
// The transport layer uses it to authenticate inbound connections.
func GetByX25519(ctx context.Context, db *sql.DB, x25519Pub []byte) (Contact, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT peer_id, alias, addr, ed25519_pub, x25519_pub, verified, created_at
		 FROM contacts WHERE x25519_pub = ?`, x25519Pub)
	if err != nil {
		return Contact{}, fmt.Errorf("contacts: get by x25519: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return Contact{}, err
		}
		return Contact{}, fmt.Errorf("%w: x25519 key", ErrNotFound)
	}
	return scanContact(rows)
}

type scanner interface {
	Scan(dest ...any) error
}

func scanContact(s scanner) (Contact, error) {
	var c Contact
	err := s.Scan(&c.PeerID, &c.Alias, &c.Addr, &c.Ed25519Pub, &c.X25519Pub, &c.Verified, &c.CreatedAt)
	if err != nil {
		return Contact{}, fmt.Errorf("contacts: scan: %w", err)
	}
	return c, nil
}
