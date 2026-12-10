package ratchet

import (
	"bytes"
	"fmt"
)

// Open decrypts a message sealed by the peer and advances the receiving
// state, recording that at least one message arrived (receivedAny — the
// sender-initiated rotation waits for it). myStaticPriv is the caller's
// static X25519 private key; it is used for the mirrored DH of the first
// rotation (the high side bootstraps against the low side's fresh ephemeral
// key with its static private key) and is never stored. ctx is the
// caller-associated data prefix bound into the AEAD (the messenger binds
// envelope type and message id); sk is the skipped-key store, which Open
// reads from and only writes to once the whole operation succeeds.
//
// The method supports:
//
//   - in-order and out-of-order messages on the current chain (missing
//     numbers are skipped and their keys stored up to MaxSkip),
//   - messages of an old chain delivered after a DH ratchet step (opened
//     via their stored skipped keys),
//   - replayed or forged messages, which are rejected without altering the
//     state: a DH ratchet step against a new header key is carried out on a
//     working copy and committed only after the payload authenticates.
func (s *State) Open(myStaticPriv []byte, hdr Header, ctx, payload []byte, sk SkippedKeys) ([]byte, error) {
	if len(hdr.RatchetPub) != KeySize {
		return nil, ErrBadPublicKey
	}

	// A stored skipped key takes precedence: the message belongs to a chain
	// position we have already moved past (a gap filled late, or a message
	// of an old chain after a ratchet step).
	if key, ok, err := sk.Lookup(hdr.RatchetPub, hdr.MsgNum); err != nil {
		return nil, err
	} else if ok {
		pt, err := aeadOpen(key, s.associatedData(ctx, hdr), payload)
		if err != nil {
			return nil, err
		}
		// The key is deleted immediately after use.
		if err := sk.Delete(hdr.RatchetPub, hdr.MsgNum); err != nil {
			return nil, err
		}
		s.receivedAny = true
		return pt, nil
	}

	// The message belongs to the current receiving chain.
	if bytes.Equal(hdr.RatchetPub, s.remoteRatchet) && s.recvChainKey != nil {
		var saves skipSaves
		pt, err := s.openOnCurrentChain(hdr, ctx, payload, &saves)
		if err != nil {
			return nil, err
		}
		if err := saves.apply(sk); err != nil {
			return nil, err
		}
		s.receivedAny = true
		return pt, nil
	}

	// A new remote ratchet key: DH ratchet step on a working copy, committed
	// only after the message authenticates, so a forged header can never
	// advance the real state.
	work := *s
	var saves skipSaves
	if err := work.ratchetStep(myStaticPriv, hdr, &saves); err != nil {
		return nil, err
	}
	pt, err := work.openOnCurrentChain(hdr, ctx, payload, &saves)
	if err != nil {
		return nil, err
	}
	work.receivedAny = true
	*s = work
	if err := saves.apply(sk); err != nil {
		return nil, err
	}
	return pt, nil
}

// openOnCurrentChain decrypts a message on the current receiving chain,
// skipping (and collecting the keys of) any missing intermediate numbers.
// The chain state advances only after successful authentication.
func (s *State) openOnCurrentChain(hdr Header, ctx, payload []byte, saves *skipSaves) ([]byte, error) {
	if hdr.MsgNum < s.recvNumber {
		return nil, ErrTooOld
	}
	if hdr.MsgNum-s.recvNumber > MaxSkip {
		return nil, ErrMaxSkipExceeded
	}

	ck := s.recvChainKey
	var target []byte
	for i := s.recvNumber; i <= hdr.MsgNum; i++ {
		mk, next, err := messageKey(ck)
		if err != nil {
			return nil, err
		}
		if i < hdr.MsgNum {
			saves.add(s.remoteRatchet, i, mk)
		} else {
			target = mk
		}
		ck = next
	}

	pt, err := aeadOpen(target, s.associatedData(ctx, hdr), payload)
	if err != nil {
		return nil, err
	}
	s.recvChainKey = ck
	s.recvNumber = hdr.MsgNum + 1
	return pt, nil
}

// ratchetStep performs the two HKDF-SHA256 root KDF operations of the Double
// Ratchet against the new remote ratchet public key in hdr:
//
//  1. (rootKey, receiving chain) = KDF(rootKey, DH(local, remote))
//  2. rotate the local ephemeral key pair, then
//     (rootKey, sending chain)   = KDF(rootKey, DH(newLocal, remote))
//
// Before the receiving chain is replaced, the keys of the chain being left
// are collected into saves so that messages of the old chain still in flight
// can be opened later. The sender's header tells us exactly how many old
// chain keys can still arrive (PN, the previous chain length): we store the
// keys of the message numbers recvNumber..PN-1 and nothing more — no
// speculative MaxSkip window. The very first step of the high side is
// special: the low side's sender-initiated rotation ratcheted against our
// static public key, so the mirroring DH uses our static private key
// (signalled by the empty ratchet private key).
func (s *State) ratchetStep(myStaticPriv []byte, hdr Header, saves *skipSaves) error {
	remotePub := hdr.RatchetPub
	if len(remotePub) != KeySize {
		return ErrBadPublicKey
	}

	// Preserve the keys of the receiving chain we are leaving behind. The
	// chain we leave is exactly the sender's previous chain, so PN bounds
	// the number of keys that may still arrive for it.
	if s.recvChainKey != nil {
		pn := hdr.PrevChainLen
		if pn < s.recvNumber {
			return fmt.Errorf("%w: previous chain length %d below receiving number %d",
				ErrBadHeader, pn, s.recvNumber)
		}
		if pn-s.recvNumber > MaxSkip {
			return ErrMaxSkipExceeded
		}
		ck := s.recvChainKey
		for i := s.recvNumber; i < pn; i++ {
			mk, next, err := messageKey(ck)
			if err != nil {
				return err
			}
			saves.add(s.remoteRatchet, i, mk)
			ck = next
		}
	}

	// Remember the length of the sending chain we are about to replace: it
	// becomes the PN stamped into the headers of our next chain (before
	// sendNumber resets to zero further below).
	s.prevChainLen = s.sendNumber

	// DH for the new receiving chain.
	var (
		dhOut []byte
		err   error
	)
	if len(s.ratchetPrivate) == 0 {
		dhOut, err = x25519(myStaticPriv, remotePub)
	} else {
		dhOut, err = x25519(s.ratchetPrivate, remotePub)
	}
	if err != nil {
		return err
	}
	s.rootKey, s.recvChainKey, err = kdfRatchet(s.rootKey, dhOut)
	if err != nil {
		return err
	}
	s.recvNumber = 0

	// Rotate the ephemeral ratchet key pair.
	priv, pub, err := generateRatchetKey()
	if err != nil {
		return err
	}
	s.ratchetPrivate, s.ratchetPublic = priv, pub

	// DH for the new sending chain.
	dhOut, err = x25519(priv, remotePub)
	if err != nil {
		return err
	}
	s.rootKey, s.sendChainKey, err = kdfRatchet(s.rootKey, dhOut)
	if err != nil {
		return err
	}
	s.sendNumber = 0
	s.remoteRatchet = append([]byte(nil), remotePub...)
	return nil
}
