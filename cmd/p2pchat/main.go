// Command p2pchat is the single binary of the P2PChat node.
//
// Commands:
//
//	p2pchat init                       [--data-dir DIR]
//	p2pchat whoami                     [--data-dir DIR]
//	p2pchat export-invite  --addr H:P  [--data-dir DIR]
//	p2pchat add-contact  [--alias A]   [--data-dir DIR] <invite>
//	p2pchat contacts                   [--data-dir DIR]
//	p2pchat send          <peer> <text...> [--data-dir DIR]
//	p2pchat history      <peer>        [--data-dir DIR]
//	p2pchat node         --listen H:P  [--data-dir DIR]
//	p2pchat daemon       --listen H:P [--ui-addr 127.0.0.1:P] [--data-dir DIR]
//	p2pchat cli        [--ui-addr 127.0.0.1:P] [--data-dir DIR]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"p2pchat/internal/cli"
	"p2pchat/internal/config"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stderr)
		return errors.New("no command given")
	}

	cmd, rest := args[0], args[1:]
	fs, dataDir := newFlagSet(cmd, rest, stderr)

	var (
		addr   string
		listen string
		alias  string
		uiAddr string
		token  string
	)
	switch cmd {
	case "init":
	case "whoami":
	case "export-invite":
		fs.StringVar(&addr, "addr", "", "external address of this node (host:port)")
	case "add-contact":
		fs.StringVar(&alias, "alias", "", "local alias for the contact")
	case "contacts":
	case "send":
	case "history":
	case "node":
		fs.StringVar(&listen, "listen", "", "address to listen on (host:port)")
	case "daemon":
		fs.StringVar(&listen, "listen", "", "address to listen on (host:port)")
		fs.StringVar(&uiAddr, "ui-addr", "", "local API address (default 127.0.0.1:8765, loopback only)")
	case "cli":
		fs.StringVar(&uiAddr, "ui-addr", "", "daemon API address (default 127.0.0.1:8765)")
		fs.StringVar(&token, "token", "", "daemon API token (default: token file in the data dir)")
	case "help", "-h", "--help":
		usage(stdout)
		return nil
	default:
		usage(stderr)
		return fmt.Errorf("unknown command %q", cmd)
	}

	if err := fs.Parse(rest); err != nil {
		return err
	}
	dir, err := resolveDataDir(*dataDir)
	if err != nil {
		return err
	}
	opts := cli.Options{DataDir: dir, Stdout: stdout, Stderr: stderr}

	switch cmd {
	case "init":
		return cli.Init(opts)
	case "whoami":
		return cli.Whoami(opts)
	case "export-invite":
		opts.Addr = addr
		return cli.ExportInvite(opts)
	case "add-contact":
		if fs.NArg() != 1 {
			return errors.New("usage: p2pchat add-contact [--data-dir DIR] [--alias ALIAS] <invite>")
		}
		return cli.AddContact(opts, fs.Arg(0), alias)
	case "contacts":
		return cli.ListContacts(opts)
	case "send":
		if fs.NArg() < 2 {
			return errors.New("usage: p2pchat send [--data-dir DIR] <peer> <message text>")
		}
		return cli.Send(opts, fs.Arg(0), strings.Join(fs.Args()[1:], " "))
	case "history":
		if fs.NArg() != 1 {
			return errors.New("usage: p2pchat history [--data-dir DIR] <peer>")
		}
		return cli.History(opts, fs.Arg(0))
	case "node":
		return cli.RunNode(ctx, opts, listen)
	case "daemon":
		opts.UIAddr = uiAddr
		return cli.RunDaemon(ctx, opts, listen, uiAddr)
	case "cli":
		opts.UIAddr = uiAddr
		opts.Token = token
		return cli.RunInteractive(ctx, opts, uiAddr)
	}
	return nil
}

// newFlagSet creates a FlagSet that already knows the common --data-dir flag.
func newFlagSet(name string, rest []string, stderr io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "node data directory (default: platform data dir/p2pchat)")
	return fs, dataDir
}

func resolveDataDir(dataDir string) (string, error) {
	if dataDir != "" {
		return dataDir, nil
	}
	return config.DefaultDataDir()
}

func usage(w io.Writer) {
	fmt.Fprint(w, `p2pchat - private P2P messenger node

Usage:
  p2pchat <command> [flags]

Commands:
  init                        create a new node identity (encrypted vault) and database
  whoami                      show the node identity (PeerID, public keys)
  export-invite               print the invite string for sharing with a contact
  add-contact <invite>        import a contact from an invite string
  contacts                    list local contacts
  send <peer> <text...>       encrypt and queue a message for a peer (peer = PeerID or alias)
  history <peer>              show the conversation with a peer (peer = PeerID or alias)
  node                        run the P2P node (listener, presence, auto-reconnect)
  daemon                      run the node plus the local HTTP+WS API (127.0.0.1 only)
  cli                         interactive CLI client for a running daemon

Flags:
  --data-dir DIR      node data directory (default: platform data dir/p2pchat)
  --addr HOST:PORT    node address (required by export-invite)
  --listen HOST:PORT  listen address (required by node and daemon)
  --ui-addr HOST:PORT local API address (daemon/cli, default 127.0.0.1:8765)
  --token TOKEN       daemon API token (cli; default: token file in the data dir)
  --alias NAME        local alias (optional, for add-contact)

Flags must come before positional arguments, e.g.:
  p2pchat send --data-dir ./alice bob "hello"
`)
}
