package ratchet

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// nonceSize is the nonce size of XChaCha20-Poly1305.
const nonceSize = chacha20poly1305.NonceSizeX

// Seal encrypts plaintext under the current sending chain and advances it.
//
// The returned payload is nonce || ciphertext. The AEAD associated data is
// s.associatedData(ctx, hdr): the caller-supplied context, the serialized
// ratchet header and both static public keys. Each message key is used for
// exactly one message (the chain advances with HMAC-SHA256), so a random
// per-message nonce is never reused.
func (s *State) Seal(ctx, plaintext []byte) (hdr Header, payload []byte, err error) {
	if s.sendChainKey == nil {
		return Header{}, nil, ErrNotInitialized
	}
	mk, nextChain, err := messageKey(s.sendChainKey)
	if err != nil {
		return Header{}, nil, err
	}
	hdr = Header{
		RatchetPub:   s.ratchetPublic,
		MsgNum:       s.sendNumber,
		PrevChainLen: s.prevChainLen,
	}
	payload, err = aeadSeal(mk, s.associatedData(ctx, hdr), plaintext)
	if err != nil {
		return Header{}, nil, err
	}
	// The chain advances only after successful sealing, so a failure never
	// burns a message key.
	s.sendChainKey = nextChain
	s.sendNumber++
	return hdr, payload, nil
}

// aeadSeal encrypts plaintext and returns nonce || ciphertext.
func aeadSeal(key, ad, plaintext []byte) ([]byte, error) {
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("ratchet: aead key: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("ratchet: nonce: %w", err)
	}
	return a.Seal(nonce, nonce, plaintext, ad), nil
}

// aeadOpen decrypts nonce || ciphertext. It returns ErrBadPayload for
// malformed or tampered ciphertexts.
func aeadOpen(key, ad, payload []byte) ([]byte, error) {
	if len(payload) < nonceSize+aeadOverhead {
		return nil, ErrBadPayload
	}
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("ratchet: aead key: %w", err)
	}
	pt, err := a.Open(nil, payload[:nonceSize], payload[nonceSize:], ad)
	if err != nil {
		return nil, ErrBadPayload
	}
	return pt, nil
}

// aeadOverhead is the XChaCha20-Poly1305 tag size.
const aeadOverhead = 16

// ErrBadPayload reports a ciphertext that is malformed or failed
// authentication.
var ErrBadPayload = errors.New("ratchet: payload authentication failed")
