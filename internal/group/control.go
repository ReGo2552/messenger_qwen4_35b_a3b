package group

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Control message types. Group control material (invites and key
// distribution) is NOT sent inside group envelopes: it is delivered over
// the existing personal E2EE 1-1 Double Ratchet channels, so only the
// intended recipient can read it. Group messages themselves use Seal/Open
// above and are distributed by the members to the members.
const (
	// TypeGroupInvite introduces a group to a new (or re-joining) member:
	// full membership list, current epoch and the epoch key.
	TypeGroupInvite uint8 = 0x01
	// TypeGroupKeyDist hands the rotated key of the current epoch to the
	// members that remain after an exclusion or departure, together with
	// the updated membership list.
	TypeGroupKeyDist uint8 = 0x02
)

// ErrBadControl is returned for malformed control payloads.
var ErrBadControl = errors.New("group: malformed control message")

// GroupInvite is the control message that admits a member to a group. The
// creator sends it over the personal E2EE channel to the invitee; it
// carries everything needed to participate: the group identity, the name,
// the full membership list (peer id + long-term keys + address) and the
// current epoch key.
type GroupInvite struct {
	GroupID  GroupID
	Epoch    uint64
	// Creator is the authoritative PeerID of the group creator. The member
	// list is sorted by peer id, so its first entry is NOT necessarily the
	// creator; invites must carry the creator explicitly.
	Creator  string
	Name     string
	Members  []Member
	GroupKey []byte // 32 bytes, key of Epoch
}

// Marshal encodes the invite as
//
//	type u8 | group_id 32 | epoch u64 BE | creator u16 LE len || bytes |
//	name u16 LE len || bytes | member_count u16 LE || members... | group_key 32
//
// where each member is
//
//	peer_id u16 LE len || bytes | ed25519_pub 32 | x25519_pub 32 |
//	addr u16 LE len || bytes
func (g GroupInvite) Marshal() ([]byte, error) {
	return marshalControl(TypeGroupInvite, g.Epoch, g.Creator, g.Name, g.Members, g.GroupKey, g.GroupID)
}

// ParseInvite decodes and validates a GroupInvite payload.
func ParseInvite(data []byte) (GroupInvite, error) {
	g, err := parseControl(TypeGroupInvite, data)
	if err != nil {
		return GroupInvite{}, err
	}
	return g, nil
}

// GroupKeyDist is the control message that distributes the key of the
// current epoch to the members that remain after a key rotation (an
// exclusion or a departure). It carries the updated membership list so the
// recipients can verify signatures of future messages and reject envelopes
// from removed members.
type GroupKeyDist struct {
	GroupID  GroupID
	Epoch    uint64
	Members  []Member // remaining members only
	GroupKey []byte   // 32 bytes, key of Epoch
}

// Marshal encodes the key distribution in the same wire format as
// GroupInvite (creator and name are carried empty for key distributions).
func (g GroupKeyDist) Marshal() ([]byte, error) {
	return marshalControl(TypeGroupKeyDist, g.Epoch, "", "", g.Members, g.GroupKey, g.GroupID)
}

// ParseKeyDist decodes and validates a GroupKeyDist payload.
func ParseKeyDist(data []byte) (GroupKeyDist, error) {
	g, err := parseControl(TypeGroupKeyDist, data)
	if err != nil {
		return GroupKeyDist{}, err
	}
	return GroupKeyDist{
		GroupID:  g.GroupID,
		Epoch:    g.Epoch,
		Members:  g.Members,
		GroupKey: g.GroupKey,
	}, nil
}

// marshalControl is the shared encoder of both control messages.
func marshalControl(typ uint8, epoch uint64, creator, name string, members []Member, groupKey []byte, gid GroupID) ([]byte, error) {
	if len(groupKey) != KeySize {
		return nil, ErrInvalidKey
	}
	if len(members) == 0 || len(members) > 65535 {
		return nil, fmt.Errorf("group: control message must carry 1..65535 members")
	}
	if len(name) > 65535 || len(creator) > 65535 {
		return nil, fmt.Errorf("group: group name or creator too long")
	}
	out := make([]byte, 0, 1+GroupIDSize+8+2+len(creator)+2+len(name)+2)
	out = append(out, typ)
	out = append(out, gid[:]...)
	var eb [8]byte
	binary.BigEndian.PutUint64(eb[:], epoch)
	out = append(out, eb[:]...)
	out = appendU16(out, uint16(len(creator)))
	out = append(out, creator...)
	out = appendU16(out, uint16(len(name)))
	out = append(out, name...)
	out = appendU16(out, uint16(len(members)))
	for _, m := range members {
		if err := m.Validate(); err != nil {
			return nil, err
		}
		if len(m.Addr) > 65535 {
			return nil, fmt.Errorf("group: member address too long")
		}
		out = appendU16(out, uint16(len(m.PeerID)))
		out = append(out, m.PeerID...)
		out = append(out, m.Ed25519Pub...)
		out = append(out, m.X25519Pub...)
		out = appendU16(out, uint16(len(m.Addr)))
		out = append(out, m.Addr...)
	}
	out = append(out, groupKey...)
	return out, nil
}

// parseControl is the shared decoder of both control messages.
func parseControl(typ uint8, data []byte) (GroupInvite, error) {
	// type(1) + group_id(32) + epoch(8) + name_len(2) + members(0+) + key(32)
	const minSize = 1 + GroupIDSize + 8 + 2 + 32
	if len(data) < minSize || data[0] != typ {
		return GroupInvite{}, ErrBadControl
	}
	var g GroupInvite
	off := 1
	copy(g.GroupID[:], data[off:off+GroupIDSize])
	off += GroupIDSize
	g.Epoch = binary.BigEndian.Uint64(data[off : off+8])
	off += 8

	creatorLen, off, err := readU16(data, off)
	if err != nil {
		return GroupInvite{}, err
	}
	if len(data) < off+creatorLen {
		return GroupInvite{}, ErrBadControl
	}
	g.Creator = string(data[off : off+creatorLen])
	off += creatorLen

	nameLen, off, err := readU16(data, off)
	if err != nil {
		return GroupInvite{}, err
	}
	if len(data) < off+nameLen {
		return GroupInvite{}, ErrBadControl
	}
	g.Name = string(data[off : off+nameLen])
	off += nameLen

	count, off, err := readU16(data, off)
	if err != nil {
		return GroupInvite{}, ErrBadControl
	}
	if count == 0 {
		return GroupInvite{}, ErrBadControl
	}
	members := make([]Member, 0, count)
	for i := 0; i < int(count); i++ {
		// peer_id_len(2) + ed(32) + x(32) + addr_len(2) minimum per member
		if len(data) < off+2+64+2 {
			return GroupInvite{}, ErrBadControl
		}
		var m Member
		var plen, alen int
		plen, off, err = readU16(data, off)
		if err != nil || len(data) < off+plen+64+2 {
			return GroupInvite{}, ErrBadControl
		}
		m.PeerID = string(data[off : off+plen])
		off += plen
		m.Ed25519Pub = append([]byte(nil), data[off:off+32]...)
		off += 32
		m.X25519Pub = append([]byte(nil), data[off:off+32]...)
		off += 32
		alen, off, err = readU16(data, off)
		if err != nil || len(data) < off+alen {
			return GroupInvite{}, ErrBadControl
		}
		m.Addr = string(data[off : off+alen])
		off += alen
		if err := m.Validate(); err != nil {
			return GroupInvite{}, err
		}
		members = append(members, m)
	}
	g.Members = members

	if len(data) != off+KeySize {
		return GroupInvite{}, ErrBadControl
	}
	g.GroupKey = append([]byte(nil), data[off:]...)
	return g, nil
}

func appendU16(dst []byte, v uint16) []byte {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	return append(dst, b[:]...)
}

func readU16(data []byte, off int) (int, int, error) {
	if len(data) < off+2 {
		return 0, 0, ErrBadControl
	}
	v := int(binary.LittleEndian.Uint16(data[off : off+2]))
	return v, off + 2, nil
}