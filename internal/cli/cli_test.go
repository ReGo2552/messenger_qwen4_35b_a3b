package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"p2pchat/internal/invite"
)

// passwordFunc returns a ReadPassword implementation that hands out the
// given passwords in order.
func passwordFunc(passwords ...string) func(string) (string, error) {
	i := 0
	return func(string) (string, error) {
		if i >= len(passwords) {
			return "", errors.New("no more passwords in queue")
		}
		pw := passwords[i]
		i++
		return pw, nil
	}
}

func TestInitCreatesVaultAndDB(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer

	err := Init(Options{
		DataDir:      dir,
		ReadPassword: passwordFunc("pw1", "pw1"),
		Stdout:       &out,
		Stderr:       &errOut,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vault.enc")); err != nil {
		t.Errorf("vault not created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "p2pchat.db")); err != nil {
		t.Errorf("database not created: %v", err)
	}
	if !strings.Contains(out.String(), "PeerID:") {
		t.Errorf("Init output missing PeerID: %q", out.String())
	}
}

func TestInitTwiceFails(t *testing.T) {
	dir := t.TempDir()
	opts := Options{DataDir: dir, ReadPassword: passwordFunc("pw", "pw"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	if err := Init(opts); err != nil {
		t.Fatalf("Init (first): %v", err)
	}
	err := Init(opts)
	if err == nil || !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("Init (second) = %v, want 'already initialized' error", err)
	}
}

func TestInitPasswordMismatch(t *testing.T) {
	dir := t.TempDir()
	err := Init(Options{
		DataDir:      dir,
		ReadPassword: passwordFunc("pw1", "pw2"),
		Stdout:       &bytes.Buffer{},
		Stderr:       &bytes.Buffer{},
	})
	if err == nil {
		t.Fatal("Init with mismatched passwords succeeded")
	}
	if _, err := os.Stat(filepath.Join(dir, "vault.enc")); !os.IsNotExist(err) {
		t.Errorf("vault created despite mismatch: %v", err)
	}
}

func TestWhoamiRoundTrip(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer

	initOpts := Options{DataDir: dir, ReadPassword: passwordFunc("pw", "pw"), Stdout: &out, Stderr: &bytes.Buffer{}}
	if err := Init(initOpts); err != nil {
		t.Fatalf("Init: %v", err)
	}
	initPeerID := peerIDFromOutput(t, out.String())

	out.Reset()
	err := Whoami(Options{DataDir: dir, ReadPassword: passwordFunc("pw"), Stdout: &out, Stderr: &bytes.Buffer{}})
	if err != nil {
		t.Fatalf("Whoami: %v", err)
	}
	if !strings.Contains(out.String(), initPeerID) {
		t.Errorf("Whoami output %q does not contain PeerID %q", out.String(), initPeerID)
	}
	if !strings.Contains(out.String(), "Ed25519:") || !strings.Contains(out.String(), "X25519:") {
		t.Errorf("Whoami output missing public keys: %q", out.String())
	}
}

// peerIDFromOutput extracts the value of the "PeerID:" line.
func peerIDFromOutput(t *testing.T, s string) string {
	t.Helper()
	for _, line := range strings.Split(s, "\n") {
		if value, ok := strings.CutPrefix(line, "PeerID:"); ok {
			return strings.TrimSpace(value)
		}
	}
	t.Fatalf("no PeerID line in output %q", s)
	return ""
}

func TestWhoamiWrongPassword(t *testing.T) {
	dir := t.TempDir()
	initOpts := Options{DataDir: dir, ReadPassword: passwordFunc("pw", "pw"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	if err := Init(initOpts); err != nil {
		t.Fatalf("Init: %v", err)
	}
	err := Whoami(Options{DataDir: dir, ReadPassword: passwordFunc("wrong"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	if err == nil {
		t.Fatal("Whoami with wrong password succeeded")
	}
}

func TestWhoamiNotInitialized(t *testing.T) {
	err := Whoami(Options{DataDir: t.TempDir(), ReadPassword: passwordFunc("pw"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	if err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("Whoami on empty dir = %v, want 'not initialized' error", err)
	}
}

func TestExportInviteRoundTrip(t *testing.T) {
	dir := t.TempDir()
	initOpts := Options{DataDir: dir, ReadPassword: passwordFunc("pw", "pw"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	if err := Init(initOpts); err != nil {
		t.Fatalf("Init: %v", err)
	}

	var out bytes.Buffer
	const addr = "127.0.0.1:9123"
	err := ExportInvite(Options{
		DataDir:      dir,
		Addr:         addr,
		ReadPassword: passwordFunc("pw"),
		Stdout:       &out,
		Stderr:       &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("ExportInvite: %v", err)
	}

	parsed, err := invite.Parse(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatalf("generated invite does not parse: %v", err)
	}
	if parsed.Addr != addr {
		t.Errorf("invite addr = %s, want %s", parsed.Addr, addr)
	}

	// The invite PeerID must match the node identity.
	var who bytes.Buffer
	if err := Whoami(Options{DataDir: dir, ReadPassword: passwordFunc("pw"), Stdout: &who, Stderr: &bytes.Buffer{}}); err != nil {
		t.Fatalf("Whoami: %v", err)
	}
	peerIDLine := strings.SplitN(who.String(), "\n", 2)[0]
	if !strings.Contains(peerIDLine, parsed.PeerID) {
		t.Errorf("invite PeerID %s not found in whoami output %q", parsed.PeerID, who.String())
	}
}

func TestExportInviteRequiresValidAddr(t *testing.T) {
	dir := t.TempDir()
	initOpts := Options{DataDir: dir, ReadPassword: passwordFunc("pw", "pw"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	if err := Init(initOpts); err != nil {
		t.Fatalf("Init: %v", err)
	}

	err := ExportInvite(Options{DataDir: dir, ReadPassword: passwordFunc("pw"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	if err == nil || !strings.Contains(err.Error(), "--addr is required") {
		t.Fatalf("ExportInvite without addr = %v, want '--addr is required'", err)
	}

	err = ExportInvite(Options{DataDir: dir, Addr: "not-an-address", ReadPassword: passwordFunc("pw"), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	if err == nil {
		t.Fatal("ExportInvite with invalid addr succeeded")
	}
}
