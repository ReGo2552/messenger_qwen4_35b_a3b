package keystore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"p2pchat/internal/identity"
)

func testIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	return id
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	id := testIdentity(t)
	const password = "correct horse battery staple"

	if err := Save(path, id, password); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load(path, password)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.PeerID() != id.PeerID() {
		t.Errorf("PeerID mismatch: got %s, want %s", got.PeerID(), id.PeerID())
	}
	if !bytes.Equal(got.Ed25519Private(), id.Ed25519Private()) {
		t.Error("ed25519 private key mismatch")
	}
	if !bytes.Equal(got.X25519Private(), id.X25519Private()) {
		t.Error("x25519 private key mismatch")
	}
	if !bytes.Equal(got.BindingSignature(), id.BindingSignature()) {
		t.Error("binding signature mismatch")
	}
}

func TestSaveCreatesDirAndModes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "vault.enc")
	id := testIdentity(t)

	if err := Save(path, id, "pw"); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat vault: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("vault mode = %o, want 600", perm)
	}
}

func TestLoadWrongPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	id := testIdentity(t)
	if err := Save(path, id, "right-password"); err != nil {
		t.Fatalf("Save: %v", err)
	}
	_, err := Load(path, "wrong-password")
	if !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("Load with wrong password: got %v, want ErrWrongPassword", err)
	}
}

func TestLoadTamperedCiphertext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	id := testIdentity(t)
	if err := Save(path, id, "pw"); err != nil {
		t.Fatalf("Save: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vault: %v", err)
	}
	// Flip a bit in the last ciphertext byte (Poly1305 tag).
	data[len(data)-1] ^= 0x01
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write vault: %v", err)
	}

	_, err = Load(path, "pw")
	if !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("Load with tampered ciphertext: got %v, want ErrWrongPassword", err)
	}
}

func TestLoadTamperedSaltIsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	id := testIdentity(t)
	if err := Save(path, id, "pw"); err != nil {
		t.Fatalf("Save: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vault: %v", err)
	}
	// The salt is part of the AEAD additional data: swapping it must break
	// authentication even if the ciphertext stays valid.
	off := len(header())
	data[off] ^= 0xFF
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write vault: %v", err)
	}

	_, err = Load(path, "pw")
	if !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("Load with tampered salt: got %v, want ErrWrongPassword", err)
	}
}

func TestLoadBadFormat(t *testing.T) {
	id := testIdentity(t)

	t.Run("bad magic", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vault.enc")
		if err := Save(path, id, "pw"); err != nil {
			t.Fatalf("Save: %v", err)
		}
		data, _ := os.ReadFile(path)
		data[0] = 'X'
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := Load(path, "pw"); !errors.Is(err, ErrVaultFormat) {
			t.Fatalf("got %v, want ErrVaultFormat", err)
		}
	})

	t.Run("bad version", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vault.enc")
		if err := Save(path, id, "pw"); err != nil {
			t.Fatalf("Save: %v", err)
		}
		data, _ := os.ReadFile(path)
		data[len(fileMagic)] = fileVersion + 1
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := Load(path, "pw"); !errors.Is(err, ErrVaultFormat) {
			t.Fatalf("got %v, want ErrVaultFormat", err)
		}
	})

	t.Run("truncated ciphertext", func(t *testing.T) {
		// Still above the minimum frame size: authentication must fail.
		path := filepath.Join(t.TempDir(), "vault.enc")
		if err := Save(path, id, "pw"); err != nil {
			t.Fatalf("Save: %v", err)
		}
		data, _ := os.ReadFile(path)
		if err := os.WriteFile(path, data[:len(data)-5], 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := Load(path, "pw"); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("got %v, want ErrWrongPassword", err)
		}
	})

	t.Run("too short", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vault.enc")
		if err := Save(path, id, "pw"); err != nil {
			t.Fatalf("Save: %v", err)
		}
		data, _ := os.ReadFile(path)
		if err := os.WriteFile(path, data[:10], 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := Load(path, "pw"); !errors.Is(err, ErrVaultFormat) {
			t.Fatalf("got %v, want ErrVaultFormat", err)
		}
	})

	t.Run("random file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "other.db")
		if err := os.WriteFile(path, []byte("this is not a vault"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := Load(path, "pw"); !errors.Is(err, ErrVaultFormat) {
			t.Fatalf("got %v, want ErrVaultFormat", err)
		}
	})
}

func TestEmptyPasswordRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.enc")
	id := testIdentity(t)

	if err := Save(path, id, ""); err == nil {
		t.Fatal("Save with empty password: want error")
	}
	if err := Save(path, id, "pw"); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := Load(path, ""); err == nil {
		t.Fatal("Load with empty password: want error")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.enc"), "pw"); err == nil {
		t.Fatal("Load of missing file: want error")
	}
}
