package cli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"p2pchat/internal/daemon"
	"p2pchat/internal/identity"
	"p2pchat/internal/invite"
	"p2pchat/internal/messenger"
	"p2pchat/internal/node"
	"p2pchat/internal/store"
)

// syncBuffer is a concurrency-safe bytes.Buffer for capturing CLI output
// that both the input loop and the event pump write to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// delayedStdin feeds scripted lines with a small pause before each one,
// so asynchronous WS events have time to print between commands.
type delayedStdin struct {
	lines []string
	i     int
	delay time.Duration
}

func (d *delayedStdin) Read(p []byte) (int, error) {
	if d.i >= len(d.lines) {
		return 0, io.EOF
	}
	time.Sleep(d.delay)
	line := d.lines[d.i]
	d.i++
	copy(p, line+"\n")
	return len(line) + 1, nil
}

// startTestDaemon boots a full local daemon (node + API) for one test
// identity and returns the server plus cleanup.
func startTestDaemon(t *testing.T, dir string, id *identity.Identity) *daemon.Server {
	t.Helper()
	cfg, err := Options{DataDir: dir}.config()
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := messenger.New(db, id, nil, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := daemon.New(daemon.Options{
		Identity:  id,
		DB:        db,
		Messenger: msg,
		UIAddr:    "127.0.0.1:0",
		DataDir:   dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := node.New(node.Config{
		Identity:        id,
		DB:              db,
		ListenAddr:      "127.0.0.1:0",
		Messenger:       msg,
		Logger:          func(string, ...any) {},
		PresenceChanged: srv.OnPresence,
		RescanInterval:  time.Second,
		FlushInterval:   time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetNode(n)
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
		_ = n.Stop()
		_ = db.Close()
	})
	return srv
}

func TestInteractiveCLIFullFlow(t *testing.T) {
	dir := t.TempDir()
	var initOut syncBuffer

	// Initialize Alice's node.
	err := Init(Options{
		DataDir:      dir,
		ReadPassword: passwordFunc("pw", "pw"),
		Stdout:       &initOut,
		Stderr:       &initOut,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Load Alice's identity and generate a Bob identity that makes Alice
	// the ratchet initiator (smaller static X25519 public key), so her
	// first message can be sealed.
	cfg, _ := Options{DataDir: dir}.config()
	aliceID, err := loadIdentity(Options{DataDir: dir, ReadPassword: passwordFunc("pw")}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var bobID *identity.Identity
	for {
		bobID, err = identity.Generate()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Compare(aliceID.X25519Public(), bobID.X25519Public()) < 0 {
			break
		}
	}
	invB, err := invite.Generate(bobID, "127.0.0.1:9999")
	if err != nil {
		t.Fatal(err)
	}

	srv := startTestDaemon(t, dir, aliceID)

	script := []string{
		"/contacts",
		"/add " + invB + " bob",
		"/chat bob",
		"hello there",
		"/verify",
		"yes",
		"/history",
		"/quit",
	}
	var out syncBuffer
	opts := Options{
		DataDir: dir,
		Stdout:  &out,
		Stderr:  &out,
		Stdin:   &delayedStdin{lines: script, delay: 150 * time.Millisecond},
	}
	if err := RunInteractive(context.Background(), opts, srv.Addr()); err != nil {
		t.Fatalf("RunInteractive: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		"Connected to daemon",
		"Contact bob added",         // /add result
		"contact bob added",         // async WS EventContact
		"(queued, status: pending)", // message sent from the chat
		"Safety Number with bob:",   // /verify display
		"marked as verified",        // confirmation saved
		"hello there",               // history echo
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q;\ngot:\n%s", want, got)
		}
	}

	// The verified flag must be persisted in the database.
	db2, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	var verified int
	if err := db2.QueryRow(`SELECT verified FROM contacts WHERE peer_id = ?`, bobID.PeerID()).Scan(&verified); err != nil {
		t.Fatalf("query verified: %v", err)
	}
	if verified != 1 {
		t.Error("verified flag not persisted in database")
	}
}

func TestInteractiveCLINotInChat(t *testing.T) {
	dir := t.TempDir()
	err := Init(Options{
		DataDir:      dir,
		ReadPassword: passwordFunc("pw", "pw"),
		Stdout:       &syncBuffer{},
		Stderr:       &syncBuffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := Options{DataDir: dir}.config()
	id, err := loadIdentity(Options{DataDir: dir, ReadPassword: passwordFunc("pw")}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := startTestDaemon(t, dir, id)

	var out syncBuffer
	opts := Options{
		DataDir: dir,
		Stdout:  &out,
		Stderr:  &out,
		Stdin:   &delayedStdin{lines: []string{"plain text without a chat", "/quit"}, delay: 50 * time.Millisecond},
	}
	if err := RunInteractive(context.Background(), opts, srv.Addr()); err != nil {
		t.Fatalf("RunInteractive: %v", err)
	}
	if !strings.Contains(out.String(), "not in a chat") {
		t.Errorf("expected 'not in a chat' error, got:\n%s", out.String())
	}
}
