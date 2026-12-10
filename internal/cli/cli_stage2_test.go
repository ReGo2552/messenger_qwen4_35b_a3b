package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// initNode runs Init and returns the data dir plus the first invite string
// exported for the given address.
func initNode(t *testing.T, password string) (dir, inviteStr string) {
	t.Helper()
	dir = t.TempDir()
	var out bytes.Buffer
	err := Init(Options{
		DataDir:      dir,
		ReadPassword: passwordFunc(password, password),
		Stdout:       &out,
		Stderr:       &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	out.Reset()
	err = ExportInvite(Options{
		DataDir:      dir,
		Addr:         "127.0.0.1:9999",
		ReadPassword: passwordFunc(password),
		Stdout:       &out,
		Stderr:       &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("ExportInvite: %v", err)
	}
	return dir, strings.TrimSpace(out.String())
}

func TestAddContactAndList(t *testing.T) {
	dir, inviteStr := initNode(t, "pw")

	var out bytes.Buffer
	err := AddContact(Options{
		DataDir: dir,
		Stdout:  &out,
		Stderr:  &bytes.Buffer{},
	}, inviteStr, "alice")
	if err != nil {
		t.Fatalf("AddContact: %v", err)
	}
	if !strings.Contains(out.String(), "Contact added.") {
		t.Errorf("AddContact output = %q", out.String())
	}

	// Adding the same contact again must be idempotent.
	out.Reset()
	if err := AddContact(Options{
		DataDir: dir,
		Stdout:  &out,
		Stderr:  &bytes.Buffer{},
	}, inviteStr, ""); err != nil {
		t.Fatalf("AddContact (repeat): %v", err)
	}

	out.Reset()
	err = ListContacts(Options{DataDir: dir, Stdout: &out, Stderr: &bytes.Buffer{}})
	if err != nil {
		t.Fatalf("ListContacts: %v", err)
	}
	s := out.String()
	if !strings.Contains(s, "alice") {
		t.Errorf("contacts list missing alias:\n%s", s)
	}
	if !strings.Contains(s, "127.0.0.1:9999") {
		t.Errorf("contacts list missing addr:\n%s", s)
	}
	if !strings.Contains(s, "unverified") {
		t.Errorf("contacts list missing verification state:\n%s", s)
	}
}

func TestAddContactInvalidInvite(t *testing.T) {
	dir := t.TempDir()
	// Initialize so the database exists.
	var out bytes.Buffer
	if err := Init(Options{
		DataDir:      dir,
		ReadPassword: passwordFunc("pw", "pw"),
		Stdout:       &out,
		Stderr:       &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	err := AddContact(Options{DataDir: dir, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}},
		"p2pchat1:garbage", "")
	if err == nil {
		t.Fatal("AddContact with garbage invite succeeded")
	}
	if _, err := os.Stat(filepath.Join(dir, "p2pchat.db")); err != nil {
		t.Errorf("database missing: %v", err)
	}
}

func TestAddContactEmptyInvite(t *testing.T) {
	dir, _ := initNode(t, "pw")
	err := AddContact(Options{DataDir: dir, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}, "", "")
	if err == nil {
		t.Fatal("AddContact with empty invite succeeded")
	}
}

func TestListContactsEmpty(t *testing.T) {
	dir, _ := initNode(t, "pw")
	var out bytes.Buffer
	if err := ListContacts(Options{DataDir: dir, Stdout: &out, Stderr: &bytes.Buffer{}}); err != nil {
		t.Fatalf("ListContacts: %v", err)
	}
	if !strings.Contains(out.String(), "No contacts yet") {
		t.Errorf("output = %q, want 'No contacts yet'", out.String())
	}
}

func TestContactCommandsRequireInit(t *testing.T) {
	dir := t.TempDir()
	if err := ListContacts(Options{DataDir: dir, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); err == nil {
		t.Error("ListContacts on uninitialized dir succeeded")
	}
	if err := AddContact(Options{DataDir: dir, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}, "p2pchat1:x", ""); err == nil {
		t.Error("AddContact on uninitialized dir succeeded")
	}
}
