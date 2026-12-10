package ratchet

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Labels domain-separate every derived secret.
var (
	initInfo           = []byte("p2pchat ratchet init root v1")
	chainLowToHighInfo = []byte("p2pchat ratchet chain low-to-high v1")
	chainHighToLowInfo = []byte("p2pchat ratchet chain high-to-low v1")
	rootInfo           = []byte("p2pchat ratchet root kdf v1")
	messageKeyInfo     = []byte("p2pchat ratchet message key v1")
	chainStepInfo      = []byte("p2pchat ratchet chain step v1")
)

// ErrInvalidKeySize reports a key of the wrong length.
var ErrInvalidKeySize = errors.New("ratchet: invalid key size")

// InitSessionKeys derives the three initial session secrets shared by both
// conversation parties: the root key and the two initial chain keys, one per
// sending direction. The input keying material is the X25519 ECDH secret
// between the two static keys, which is identical on both sides (X25519 ECDH
// is symmetric); the salt binds the derivation to the canonically ordered
// pair of static public keys. Each secret comes out of its own HKDF run with
// a distinct domain label, so the result depends only on the keys and never
// on who connects or sends first: simultaneous startup cannot race, and
// either side may seal the first message.
//
// The direction labels are relative to the canonical key order: the party
// owning the lexicographically smaller static public key ("low") sends on
// chainLowToHigh and receives on chainHighToLow; the other party does the
// reverse.
func InitSessionKeys(myStaticPriv, myStaticPub, theirStaticPub []byte) (rootKey, chainLowToHigh, chainHighToLow []byte, err error) {
	if len(myStaticPriv) != KeySize || len(myStaticPub) != KeySize || len(theirStaticPub) != KeySize {
		return nil, nil, nil, ErrInvalidKeySize
	}

	secret, err := x25519(myStaticPriv, theirStaticPub)
	if err != nil {
		return nil, nil, nil, err
	}

	// Canonical salt: the two static public keys in sorted order, so both
	// sides hash the same bytes.
	lo, hi := theirStaticPub, myStaticPub
	if bytes.Compare(myStaticPub, theirStaticPub) <= 0 {
		lo, hi = myStaticPub, theirStaticPub
	}
	saltInput := make([]byte, 0, 2*KeySize)
	saltInput = append(saltInput, lo...)
	saltInput = append(saltInput, hi...)
	salt := sha256.Sum256(saltInput)

	derive := func(info []byte) ([]byte, error) {
		r := hkdf.New(sha256.New, secret, salt[:], info)
		out := make([]byte, KeySize)
		if _, err := readFull(r, out); err != nil {
			return nil, fmt.Errorf("ratchet: init HKDF: %w", err)
		}
		return out, nil
	}
	if rootKey, err = derive(initInfo); err != nil {
		return nil, nil, nil, err
	}
	if chainLowToHigh, err = derive(chainLowToHighInfo); err != nil {
		return nil, nil, nil, err
	}
	if chainHighToLow, err = derive(chainHighToLowInfo); err != nil {
		return nil, nil, nil, err
	}
	return rootKey, chainLowToHigh, chainHighToLow, nil
}

// InitRootKey derives the initial root key shared by both conversation
// parties (see InitSessionKeys for the full derivation).
func InitRootKey(myStaticPriv, myStaticPub, theirStaticPub []byte) ([]byte, error) {
	rootKey, _, _, err := InitSessionKeys(myStaticPriv, myStaticPub, theirStaticPub)
	return rootKey, err
}

// kdfRatchet is the root key ratchet function: it advances the root key and
// derives a chain key from a DH output.
//
//	(rootKey' || chainKey) = HKDF-SHA256(salt=rootKey, ikm=dhOutput,
//	                                     info="p2pchat ratchet root kdf v1")
func kdfRatchet(rootKey, dhOutput []byte) (newRoot, chainKey []byte, err error) {
	if len(rootKey) != KeySize || len(dhOutput) != KeySize {
		return nil, nil, ErrInvalidKeySize
	}
	r := hkdf.New(sha256.New, dhOutput, rootKey, rootInfo)
	out := make([]byte, 2*KeySize)
	if _, err := readFull(r, out); err != nil {
		return nil, nil, fmt.Errorf("ratchet: root HKDF: %w", err)
	}
	return out[:KeySize], out[KeySize:], nil
}

// messageKey derives the AEAD key for one message and advances the chain
// key. Both operations are HMAC-SHA256 with distinct domain separators, so
// a message key never reveals the next chain key (and vice versa).
func messageKey(chainKey []byte) (mk, nextChain []byte, err error) {
	if len(chainKey) != KeySize {
		return nil, nil, ErrInvalidKeySize
	}
	mk = hmacSHA256(chainKey, messageKeyInfo)
	nextChain = hmacSHA256(chainKey, chainStepInfo)
	return mk, nextChain, nil
}

func hmacSHA256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

func x25519(priv, pub []byte) ([]byte, error) {
	if len(priv) != KeySize {
		return nil, ErrInvalidKeySize
	}
	myPriv, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ratchet: private key: %w", err)
	}
	theirPub, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadPublicKey, err)
	}
	return myPriv.ECDH(theirPub)
}

func generateRatchetKey() (priv, pub []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ratchet: generate ephemeral key: %w", err)
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// readFull reads exactly len(buf) bytes from r.
func readFull(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
