package ratchet

import "fmt"

// stateVersion is the format version of the serialized state. Version 0x03
// made the session fully symmetric (both chains and the local ratchet public
// key exist from the start) and added the receivedAny flag; states from
// earlier versions are rejected on load and recreated from the deterministic
// key derivation.
const stateVersion = 0x03

// MarshalState serializes the ratchet state for the ratchet_states table.
//
// Layout (all integers big endian):
//
//	version u8 | role u8 |
//	myStaticPub 32 | theirStaticPub 32 | rootKey 32 | prevChainLen u32 |
//	hasSend u8 [sendChainKey 32 | sendNumber u32] |
//	hasRecv u8 [recvChainKey 32 | recvNumber u32] |
//	ratchetPublic 32 | hasRatchetPriv u8 [ratchetPrivate 32] |
//	remoteRatchet 32 | receivedAny u8
//
// The static X25519 private key is not part of the serialization; it stays
// in the encrypted vault and is passed to Open by the caller. The ratchet
// public key is unconditional (the local static key until the first
// rotation); only the ephemeral private key is optional — an empty one
// signals that the mirroring DH must use the static private key.
func MarshalState(s *State) []byte {
	n := 1 + 1 + 3*KeySize + 4 + 1 + 1 + KeySize + 1 + KeySize + 1
	if s.sendChainKey != nil {
		n += KeySize + 4
	}
	if s.recvChainKey != nil {
		n += KeySize + 4
	}
	if len(s.ratchetPrivate) != 0 {
		n += KeySize
	}
	out := make([]byte, 0, n)
	out = append(out, stateVersion)
	out = append(out, byte(s.role))
	out = append(out, s.myStaticPub...)
	out = append(out, s.theirStaticPub...)
	out = append(out, s.rootKey...)
	out = appendU32(out, s.prevChainLen)

	if s.sendChainKey != nil {
		out = append(out, 1)
		out = append(out, s.sendChainKey...)
		out = appendU32(out, s.sendNumber)
	} else {
		out = append(out, 0)
	}

	if s.recvChainKey != nil {
		out = append(out, 1)
		out = append(out, s.recvChainKey...)
		out = appendU32(out, s.recvNumber)
	} else {
		out = append(out, 0)
	}

	out = append(out, s.ratchetPublic...)
	if len(s.ratchetPrivate) != 0 {
		out = append(out, 1)
		out = append(out, s.ratchetPrivate...)
	} else {
		out = append(out, 0)
	}

	out = append(out, s.remoteRatchet...)
	if s.receivedAny {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	return out
}

// UnmarshalState deserializes a state produced by MarshalState. The result
// is validated: every key must have the expected size, and the static public
// keys must match the conversation's endpoints.
func UnmarshalState(b []byte) (*State, error) {
	r := &byteReader{b: b}
	version, err := r.u8()
	if err != nil {
		return nil, err
	}
	if version != stateVersion {
		return nil, fmt.Errorf("%w: unsupported state version %d", ErrBadState, version)
	}
	roleByte, err := r.u8()
	if err != nil {
		return nil, err
	}
	if roleByte > byte(RoleResponder) {
		return nil, fmt.Errorf("%w: unknown role %d", ErrBadState, roleByte)
	}
	myStaticPub, err := r.bytes(KeySize)
	if err != nil {
		return nil, err
	}
	theirStaticPub, err := r.bytes(KeySize)
	if err != nil {
		return nil, err
	}
	rootKey, err := r.bytes(KeySize)
	if err != nil {
		return nil, err
	}
	prevChainLen, err := r.u32()
	if err != nil {
		return nil, err
	}

	s := &State{
		role:           Role(roleByte),
		myStaticPub:    myStaticPub,
		theirStaticPub: theirStaticPub,
		rootKey:        rootKey,
		prevChainLen:   prevChainLen,
	}

	hasSend, err := r.u8()
	if err != nil {
		return nil, err
	}
	if hasSend == 1 {
		s.sendChainKey, err = r.bytes(KeySize)
		if err != nil {
			return nil, err
		}
		s.sendNumber, err = r.u32()
		if err != nil {
			return nil, err
		}
	} else if hasSend != 0 {
		return nil, fmt.Errorf("%w: invalid hasSend flag %d", ErrBadState, hasSend)
	}

	hasRecv, err := r.u8()
	if err != nil {
		return nil, err
	}
	if hasRecv == 1 {
		s.recvChainKey, err = r.bytes(KeySize)
		if err != nil {
			return nil, err
		}
		s.recvNumber, err = r.u32()
		if err != nil {
			return nil, err
		}
	} else if hasRecv != 0 {
		return nil, fmt.Errorf("%w: invalid hasRecv flag %d", ErrBadState, hasRecv)
	}

	s.ratchetPublic, err = r.bytes(KeySize)
	if err != nil {
		return nil, err
	}

	hasRatchetPriv, err := r.u8()
	if err != nil {
		return nil, err
	}
	if hasRatchetPriv == 1 {
		s.ratchetPrivate, err = r.bytes(KeySize)
		if err != nil {
			return nil, err
		}
	} else if hasRatchetPriv != 0 {
		return nil, fmt.Errorf("%w: invalid hasRatchetPriv flag %d", ErrBadState, hasRatchetPriv)
	}

	s.remoteRatchet, err = r.bytes(KeySize)
	if err != nil {
		return nil, err
	}
	receivedAny, err := r.u8()
	if err != nil {
		return nil, err
	}
	switch receivedAny {
	case 0:
		s.receivedAny = false
	case 1:
		s.receivedAny = true
	default:
		return nil, fmt.Errorf("%w: invalid receivedAny flag %d", ErrBadState, receivedAny)
	}
	if r.remaining() != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrBadState, r.remaining())
	}

	// Consistency checks: the role must match the static keys and the
	// remote ratchet key must be set.
	if s.role != RoleForKeys(s.myStaticPub, s.theirStaticPub) {
		return nil, fmt.Errorf("%w: role does not match static keys", ErrBadState)
	}
	if len(s.remoteRatchet) != KeySize {
		return nil, fmt.Errorf("%w: invalid remote ratchet key", ErrBadState)
	}
	return s, nil
}

func appendU32(out []byte, v uint32) []byte {
	return append(out, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

type byteReader struct {
	b   []byte
	off int
}

func (r *byteReader) u8() (byte, error) {
	if r.off+1 > len(r.b) {
		return 0, fmt.Errorf("%w: truncated", ErrBadState)
	}
	v := r.b[r.off]
	r.off++
	return v, nil
}

func (r *byteReader) u32() (uint32, error) {
	if r.off+4 > len(r.b) {
		return 0, fmt.Errorf("%w: truncated", ErrBadState)
	}
	v := uint32(r.b[r.off])<<24 | uint32(r.b[r.off+1])<<16 | uint32(r.b[r.off+2])<<8 | uint32(r.b[r.off+3])
	r.off += 4
	return v, nil
}

func (r *byteReader) bytes(n int) ([]byte, error) {
	if r.off+n > len(r.b) {
		return nil, fmt.Errorf("%w: truncated", ErrBadState)
	}
	out := append([]byte(nil), r.b[r.off:r.off+n]...)
	r.off += n
	return out, nil
}

func (r *byteReader) remaining() int { return len(r.b) - r.off }
