package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"p2pchat/internal/daemon"
	"p2pchat/internal/messenger"
	"p2pchat/internal/node"
	"p2pchat/internal/store"
)

// shutDownTimeout bounds the graceful API shutdown of the daemon.
const shutDownTimeout = 5 * time.Second

// RunDaemon starts the full local node: the P2P node (TCP listener,
// presence, auto-reconnect, outbox flushes) plus the loopback HTTP+WS API
// on --ui-addr, authenticated by the node-local token. It blocks until ctx
// is cancelled and then shuts both down gracefully.
func RunDaemon(ctx context.Context, opts Options, listenAddr, uiAddr string) error {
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

	logf := func(format string, args ...any) {
		fmt.Fprintf(opts.Stdout, format+"\n", args...)
	}
	msg, err := messenger.New(db, id, nil, logf)
	if err != nil {
		return err
	}

	srv, err := daemon.New(daemon.Options{
		Identity:  id,
		DB:        db,
		Messenger: msg,
		UIAddr:    uiAddr,
		DataDir:   cfg.DataDir,
		Logger:    logf,
	})
	if err != nil {
		return err
	}

	n, err := node.New(node.Config{
		Identity:        id,
		DB:              db,
		ListenAddr:      listenAddr,
		Messenger:       msg,
		Logger:          logf,
		PresenceChanged: srv.OnPresence,
	})
	if err != nil {
		return err
	}
	if err := n.Start(); err != nil {
		return err
	}
	srv.SetNode(n) // presence and online state in API responses
	if err := srv.Start(); err != nil {
		return err
	}

	fmt.Fprintf(opts.Stdout, "Daemon started.\nPeerID:  %s\nP2P:     %s\nAPI:     %s (token: %s)\n",
		id.PeerID(), n.Addr(), srv.Addr(), cfg.TokenPath())
	fmt.Fprintln(opts.Stdout, "Press Ctrl+C to stop.")

	<-ctx.Done()
	fmt.Fprintln(opts.Stdout, "Shutting down...")
	shutCtx, cancel := context.WithTimeout(context.Background(), shutDownTimeout)
	defer cancel()
	if err := srv.Stop(shutCtx); err != nil {
		logf("API shutdown: %v", err)
	}
	return n.Stop()
}
