// Command p2pchat is the single binary of the P2PChat node.
//
// Stage 1 commands:
//
//	p2pchat init          [--data-dir DIR]
//	p2pchat whoami        [--data-dir DIR]
//	p2pchat export-invite [--data-dir DIR] --addr host:port
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"p2pchat/internal/cli"
	"p2pchat/internal/config"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stderr)
		return errors.New("no command given")
	}

	cmd, rest := args[0], args[1:]

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var dataDir string
	fs.StringVar(&dataDir, "data-dir", "", "node data directory (default: platform data dir/p2pchat)")

	var addr string
	switch cmd {
	case "init":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		dir, err := resolveDataDir(dataDir)
		if err != nil {
			return err
		}
		return cli.Init(cli.Options{DataDir: dir, Stdout: stdout, Stderr: stderr})

	case "whoami":
		if err := fs.Parse(rest); err != nil {
			return err
		}
		dir, err := resolveDataDir(dataDir)
		if err != nil {
			return err
		}
		return cli.Whoami(cli.Options{DataDir: dir, Stdout: stdout, Stderr: stderr})

	case "export-invite":
		fs.StringVar(&addr, "addr", "", "external address of this node (host:port)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		dir, err := resolveDataDir(dataDir)
		if err != nil {
			return err
		}
		return cli.ExportInvite(cli.Options{DataDir: dir, Addr: addr, Stdout: stdout, Stderr: stderr})

	case "help", "-h", "--help":
		usage(stdout)
		return nil

	default:
		usage(stderr)
		return fmt.Errorf("unknown command %q", cmd)
	}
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
  init            create a new node identity (encrypted vault) and database
  whoami          show the node identity (PeerID, public keys)
  export-invite   print the invite string for sharing with a contact

Flags:
  --data-dir DIR    node data directory (default: platform data dir/p2pchat)
  --addr HOST:PORT  node address (required by export-invite)
`)
}
