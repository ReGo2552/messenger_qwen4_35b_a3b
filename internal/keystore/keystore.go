// Package keystore implements the encrypted at-rest vault of private keys.
//
// File layout (all binary):
//
//	magic      "P2PCHATVL" (9 bytes)
//	version    1 byte (0x01)
//	salt       16 bytes (random, Argon2id salt)
//	nonce      24 bytes (random, XChaCha20-Poly1305 nonce)
//	ciphertext JSON payload sealed with XChaCha20-Poly1305; the file header
//	           and salt are bound as Additional Authenticated Data, so the
//	           ciphertext cannot be moved to another vault file.
//
// The encryption key is derived from the user's master password with
// Argon2id (time=3, memory=64 MiB, threads=4, keyLen=32).
package keystore

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"p2pchat/internal/identity"
)

const (
	fileMagic   = "P2PCHATVL"
	fileVersion = byte(1)

	saltSize  = 16
	nonceSize = chacha20poly1305.NonceSizeX // 24

	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
	argonKeyLen  = 32

	dirMode      = 0o700
	tempFileMode = 0o600
	payloadVer   = 1
)

var (
	// ErrWrongPassword is returned when the vault cannot be decrypted with
	// the given password (wrong password or corrupted/tampered file).
	ErrWrongPassword = errors.New("wrong password or corrupted vault")
	// ErrVaultFormat is returned when the file is not a p2pchat vault.
	ErrVaultFormat = errors.New("not a p2pchat vault file")
)

type payload struct {
	Version     int    `json:"v"`
	Ed25519Priv string `json:"ed25519_priv"`
	X25519Priv  string `json:"x25519_priv"`
	BindingSig  string `json:"binding_sig"`
}

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

// header returns magic||version, the prefix used as part of the AEAD AD.
func header() []byte {
	return []byte(fileMagic + string([]byte{fileVersion}))
}

// Save encrypts the identity with the password and writes the vault to path
// atomically (temp file + rename). The file is created with mode 0600.
func Save(path string, id *identity.Identity, password string) error {
	if password == "" {
		return errors.New("empty password")
	}
	if id == nil {
		return errors.New("nil identity")
	}

	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	p := payload{
		Version:     payloadVer,
		Ed25519Priv: base64.StdEncoding.EncodeToString(id.Ed25519Private()),
		X25519Priv:  base64.StdEncoding.EncodeToString(id.X25519Private()),
		BindingSig:  base64.StdEncoding.EncodeToString(id.BindingSignature()),
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	key := deriveKey(password, salt)
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return fmt.Errorf("init cipher: %w", err)
	}
	hdr := header()
	aad := append(append([]byte(nil), hdr...), salt...)
	ciphertext := aead.Seal(nil, nonce, plain, aad)

	buf := make([]byte, 0, len(hdr)+len(salt)+len(nonce)+len(ciphertext))
	buf = append(buf, hdr...)
	buf = append(buf, salt...)
	buf = append(buf, nonce...)
	buf = append(buf, ciphertext...)

	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(buf); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("write vault: %w", err)
	}
	if err := tmp.Chmod(tempFileMode); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("chmod vault: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("close vault: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rename vault: %w", err)
	}
	return nil
}

// Load decrypts the vault at path with the password and reconstructs the
// identity, verifying the Ed25519 binding signature over the X25519 key.
func Load(path, password string) (*identity.Identity, error) {
	if password == "" {
		return nil, errors.New("empty password")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read vault: %w", err)
	}
	hdr := header()
	minLen := len(hdr) + saltSize + nonceSize + chacha20poly1305.Overhead
	if len(data) < minLen {
		return nil, ErrVaultFormat
	}
	if subtle.ConstantTimeCompare(data[:len(hdr)], hdr) != 1 {
		return nil, ErrVaultFormat
	}
	off := len(hdr)
	salt := data[off : off+saltSize]
	off += saltSize
	nonce := data[off : off+nonceSize]
	off += nonceSize
	ciphertext := data[off:]

	key := deriveKey(password, salt)
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	aad := append(append([]byte(nil), hdr...), salt...)
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrWrongPassword
	}

	var p payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("%w: invalid payload JSON", ErrVaultFormat)
	}
	if p.Version != payloadVer {
		return nil, fmt.Errorf("%w: unsupported payload version %d", ErrVaultFormat, p.Version)
	}
	edPrivRaw, err := base64.StdEncoding.DecodeString(p.Ed25519Priv)
	if err != nil {
		return nil, fmt.Errorf("%w: ed25519 private key is not valid base64", ErrVaultFormat)
	}
	xPrivRaw, err := base64.StdEncoding.DecodeString(p.X25519Priv)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 private key is not valid base64", ErrVaultFormat)
	}
	bindingSig, err := base64.StdEncoding.DecodeString(p.BindingSig)
	if err != nil {
		return nil, fmt.Errorf("%w: binding signature is not valid base64", ErrVaultFormat)
	}

	id, err := identity.FromPrivateKeysWithBinding(edPrivRaw, xPrivRaw, bindingSig)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVaultFormat, err)
	}
	return id, nil
}
