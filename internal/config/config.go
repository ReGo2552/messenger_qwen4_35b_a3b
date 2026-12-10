// Package config defines where a node keeps its data and the default
// file names inside the data directory.
package config

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	// KeystoreFileName is the encrypted vault holding private keys.
	KeystoreFileName = "vault.enc"
	// DBFileName is the local SQLite database.
	DBFileName = "p2pchat.db"
	// TokenFileName is the local daemon API token (mode 0600), used by
	// the interactive CLI and the embedded web UI to authenticate.
	TokenFileName = "daemon.token"
)

// Config holds runtime configuration of a node.
type Config struct {
	// DataDir is the directory with the keystore and the database.
	DataDir string
}

// DefaultDataDir returns the platform data directory for p2pchat
// ($XDG_DATA_HOME/p2pchat or ~/.local/share/p2pchat).
func DefaultDataDir() (string, error) {
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "p2pchat"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "p2pchat"), nil
}

// KeystorePath returns the path of the encrypted vault in the data dir.
func (c Config) KeystorePath() string {
	return filepath.Join(c.DataDir, KeystoreFileName)
}

// DBPath returns the path of the SQLite database in the data dir.
func (c Config) DBPath() string {
	return filepath.Join(c.DataDir, DBFileName)
}

// TokenPath returns the path of the local daemon API token in the data dir.
func (c Config) TokenPath() string {
	return filepath.Join(c.DataDir, TokenFileName)
}
