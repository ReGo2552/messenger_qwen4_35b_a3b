// Package cli implements the p2pchat commands: init, whoami, export-invite,
// add-contact, contacts and node.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"p2pchat/internal/config"
	"p2pchat/internal/contacts"
	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/keystore"
	"p2pchat/internal/node"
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

// AddContact imports a contact from an invite string into the local database.
// The invite signature is verified by invite.Parse before anything is stored.
func AddContact(opts Options, inviteStr, alias string) error {
	cfg, err := opts.config()
	if err != nil {
		return err
	}
	if inviteStr == "" {
		return errors.New("invite string is required")
	}
	if err := requireInitialized(cfg); err != nil {
		return err
	}
	inv, err := invite.Parse(inviteStr)
	if err != nil {
		return err
	}

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	if err := contacts.Add(context.Background(), db, inv, alias); err != nil {
		return err
	}
	fmt.Fprintf(opts.Stdout, "Contact added.\nPeerID: %s\nAddr:   %s\n", inv.PeerID, inv.Addr)
	return nil
}

// ListContacts prints the local contact list.
func ListContacts(opts Options) error {
	cfg, err := opts.config()
	if err != nil {
		return err
	}
	if err := requireInitialized(cfg); err != nil {
		return err
	}

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	list, err := contacts.List(context.Background(), db)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(opts.Stdout, "No contacts yet. Add one with: p2pchat add-contact <invite>")
		return nil
	}
	for i, c := range list {
		verified := "unverified"
		if c.Verified {
			verified = "verified"
		}
		alias := c.Alias
		if alias == "" {
			alias = "(no alias)"
		}
		addr := c.Addr
		if addr == "" {
			addr = "(no address)"
		}
		fmt.Fprintf(opts.Stdout, "%d. %s\n   PeerID: %s\n   Addr:   %s\n   Ed25519: %x\n   X25519:  %x\n   State:  %s\n\n",
			i+1, alias, c.PeerID, addr, c.Ed25519Pub, c.X25519Pub, verified)
	}
	return nil
}

// RunNode starts the P2P node (TCP listener, presence tracking, automatic
// reconnects) and blocks until ctx is cancelled. It unlocks the vault with
// the node's master password.
func RunNode(ctx context.Context, opts Options, listenAddr string) error {
	cfg, err := opts.config()
	if err != nil {
		return err
	}
	if listenAddr == "" {
		return errors.New("--listen is required (host:port, for example 0.0.0.0:8472)")
	}
	id, err := loadIdentity(opts, cfg)
	if err != nil {
		return err
	}

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()

	n, err := node.New(node.Config{
		Identity:   id,
		DB:         db,
		ListenAddr: listenAddr,
		Logger: func(format string, args ...any) {
			fmt.Fprintf(opts.Stdout, format+"\n", args...)
		},
	})
	if err != nil {
		return err
	}
	if err := n.Start(); err != nil {
		return err
	}
	fmt.Fprintf(opts.Stdout, "Node started. PeerID: %s\nListening on: %s\n", id.PeerID(), n.Addr())

	<-ctx.Done()
	fmt.Fprintln(opts.Stdout, "Shutting down...")
	return n.Stop()
}

func requireInitialized(cfg config.Config) error {
	if _, err := os.Stat(cfg.DBPath()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("node is not initialized (%s not found); run: p2pchat init", cfg.DBPath())
		}
		return fmt.Errorf("check database: %w", err)
	}
	return nil
}
