// Package store opens the local SQLite database with the required PRAGMAs
// and applies migrations.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

const (
	dirMode = 0o700
	// MaxOpenConns is pinned to 1: with WAL and a single writer connection
	// there is no SQLITE_BUSY under concurrent load by design.
	MaxOpenConns = 1
)

// Open opens (creating if needed) the SQLite database at path, applies the
// mandatory PRAGMAs and runs all pending migrations.
//
// Transactions are started with BEGIN IMMEDIATE (driver DSN parameter
// _txlock=immediate): with more than one process touching the database (the
// node daemon and the CLI), write transactions serialize at BEGIN instead of
// at the first write statement, which removes the read-then-write race
// windows (e.g. two processes creating the same conversation).
func Open(path string) (*sql.DB, error) {
	if path == "" {
		return nil, fmt.Errorf("empty database path")
	}
	if strings.Contains(path, "?") {
		return nil, fmt.Errorf("database path must not contain '?': %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	db, err := sql.Open("sqlite", path+"?_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(MaxOpenConns)
	db.SetMaxIdleConns(MaxOpenConns)

	// Mandatory PRAGMAs (SPEC.md section 3). journal_mode=WAL is persistent
	// in the file; foreign_keys and busy_timeout are per-connection, and
	// with MaxOpenConns(1) the single pooled connection carries them.
	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(context.Background(), p); err != nil {
			db.Close()
			return nil, fmt.Errorf("apply %q: %w", p, err)
		}
	}

	if err := Migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}
