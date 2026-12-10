// Package cli implements the p2pchat commands: init, whoami, export-invite.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"p2pchat/internal/config"
	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/keystore"
	"p2pchat/internal/prompt"
	"p2pchat/internal/store"
)

// Options carries the inputs of a command. ReadPassword defaults to the
// terminal-aware prompt implementation; tests inject their own.
type Options struct {
	DataDir      string
	Addr         string
	ReadPassword func(prompt string) (string, error)
	Stdout       io.Writer
	Stderr       io.Writer
}

func (o Options) password(ask string) (string, error) {
	if o.ReadPassword != nil {
		return o.ReadPassword(ask)
	}
	return prompt.ReadPassword(ask)
}

func (o Options) config() (config.Config, error) {
	if o.DataDir == "" {
		return config.Config{}, errors.New("data dir is not set")
	}
	return config.Config{DataDir: o.DataDir}, nil
}

// Init creates a new node identity in an encrypted vault and prepares the
// database. It refuses to overwrite an existing vault.
func Init(opts Options) error {
	cfg, err := opts.config()
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfg.KeystorePath()); err == nil {
		return fmt.Errorf("node is already initialized (vault exists: %s)", cfg.KeystorePath())
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check vault: %w", err)
	}

	password, err := opts.password("Master password: ")
	if err != nil {
		return err
	}
	confirm, err := opts.password("Repeat password: ")
	if err != nil {
		return err
	}
	if password != confirm {
		return errors.New("passwords do not match")
	}

	id, err := identity.Generate()
	if err != nil {
		return err
	}
	if err := keystore.Save(cfg.KeystorePath(), id, password); err != nil {
		return err
	}

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return fmt.Errorf("prepare database: %w", err)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("close database: %w", err)
	}

	fmt.Fprintf(opts.Stdout, "Node initialized.\nPeerID: %s\nData dir: %s\n", id.PeerID(), cfg.DataDir)
	return nil
}

// Whoami unlocks the vault and prints the node identity.
func Whoami(opts Options) error {
	cfg, err := opts.config()
	if err != nil {
		return err
	}
	id, err := loadIdentity(opts, cfg)
	if err != nil {
		return err
	}
	pub := id.PublicKeys()
	fmt.Fprintf(opts.Stdout, "PeerID:    %s\n", id.PeerID())
	fmt.Fprintf(opts.Stdout, "Ed25519:   %x\n", pub.Ed25519)
	fmt.Fprintf(opts.Stdout, "X25519:    %x\n", pub.X25519)
	fmt.Fprintf(opts.Stdout, "Data dir:  %s\n", cfg.DataDir)
	return nil
}

// ExportInvite unlocks the vault and prints the invite string for Addr.
func ExportInvite(opts Options) error {
	cfg, err := opts.config()
	if err != nil {
		return err
	}
	if opts.Addr == "" {
		return errors.New("--addr is required (host:port, for example 192.168.1.10:8472)")
	}
	id, err := loadIdentity(opts, cfg)
	if err != nil {
		return err
	}
	s, err := invite.Generate(id, opts.Addr)
	if err != nil {
		return err
	}
	fmt.Fprintln(opts.Stdout, s)
	return nil
}

func loadIdentity(opts Options, cfg config.Config) (*identity.Identity, error) {
	if _, err := os.Stat(cfg.KeystorePath()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("node is not initialized (%s not found); run: p2pchat init", cfg.KeystorePath())
		}
		return nil, fmt.Errorf("check vault: %w", err)
	}
	password, err := opts.password("Master password: ")
	if err != nil {
		return nil, err
	}
	return keystore.Load(cfg.KeystorePath(), password)
}
