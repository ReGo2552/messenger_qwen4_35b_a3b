package messenger

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"

	"p2pchat/internal/contacts"
	"p2pchat/internal/group"
	"p2pchat/internal/ratchet"
)

// Gossip history synchronization (stage 7B) converges every group's history
// among its members without any server: when two members establish a
// session, each announces the group message ids it already knows for every
// group they share; the peer answers with the FULL envelopes the announcer
// is missing. Every synced envelope is verified independently — the author's
// Ed25519 signature, membership and the epoch key — so a forwarder can
// deliver messages but never forge them, and the history converges even if
// the original author went offline before the recipient came back.

// syncReqGroup is one group inside a sync request: the sender's known
// message ids.
type syncReqGroup struct {
	gid    group.GroupID
	msgIDs [][]byte
}

// syncRespGroup is one group inside a sync response: full raw envelopes.
type syncRespGroup struct {
	gid       group.GroupID
	envelopes [][]byte
}

// SyncWithPeer initiates gossip synchronization with peerID: it announces
// this node's known group message ids for every group the two peers share
// and the peer answers with the missing envelopes. It is best-effort (no
// outbox): a lost sync simply repeats at the next session. Both sides of a
// freshly established session call it, so each learns what it missed.
func (m *Messenger) SyncWithPeer(ctx context.Context, peerID string) error {
	if m.sender == nil {
		return nil
	}
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin sync: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, err := m.resolveConversation(ctx, tx, contact.PeerID)
	if err != nil {
		return err
	}
	sharedGroups, err := m.sharedGroups(ctx, tx, contact.PeerID)
	if err != nil {
		return err
	}
	if len(sharedGroups) == 0 {
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("messenger: commit sync noop: %w", err)
		}
		return nil
	}

	req, err := encodeSyncReq(sharedGroups)
	if err != nil {
		return err
	}
	state, err := m.loadState(ctx, tx, convID, contact.X25519Pub)
	if err != nil {
		return err
	}
	wireID, err := randomMsgID()
	if err != nil {
		return err
	}
	hdr, sealed, err := state.Seal(envelopeContext(TypeGroupSyncReq, wireID), req)
	if err != nil {
		return fmt.Errorf("messenger: seal sync request: %w", err)
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit sync request: %w", err)
	}

	envelope := BuildEnvelope(TypeGroupSyncReq, wireID, hdr, sealed)
	if err := m.sender.Send(contact.PeerID, envelope); err != nil {
		return fmt.Errorf("messenger: send sync request to %s: %w", peerID, err)
	}
	return nil
}

// sharedGroups lists the groups both this node and peerID belong to, with
// this node's known message ids per group.
func (m *Messenger) sharedGroups(ctx context.Context, tx *sql.Tx, peerID string) ([]syncReqGroup, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT g.group_id, g.conversation_id
		 FROM groups g
		 WHERE EXISTS (SELECT 1 FROM conversation_members cm
		               WHERE cm.conversation_id = g.conversation_id AND cm.peer_id = ?)
		   AND EXISTS (SELECT 1 FROM conversation_members cm
		               WHERE cm.conversation_id = g.conversation_id AND cm.peer_id = ?)`,
		m.id.PeerID(), peerID)
	if err != nil {
		return nil, fmt.Errorf("messenger: shared groups: %w", err)
	}
	defer rows.Close()

	var out []syncReqGroup
	for rows.Next() {
		var (
			rawID  []byte
			convID int64
			entry  syncReqGroup
		)
		if err := rows.Scan(&rawID, &convID); err != nil {
			return nil, fmt.Errorf("messenger: shared groups scan: %w", err)
		}
		if len(rawID) != group.GroupIDSize {
			return nil, errors.New("messenger: malformed group id in database")
		}
		copy(entry.gid[:], rawID)
		ids, err := m.knownGroupMsgIDs(ctx, tx, convID)
		if err != nil {
			return nil, err
		}
		entry.msgIDs = ids
		out = append(out, entry)
	}
	return out, rows.Err()
}

// knownGroupMsgIDs returns every group wire msg id stored for a group.
func (m *Messenger) knownGroupMsgIDs(ctx context.Context, tx *sql.Tx, convID int64) ([][]byte, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT msg_id FROM group_envelopes WHERE conversation_id = ?`, convID)
	if err != nil {
		return nil, fmt.Errorf("messenger: known envelope ids: %w", err)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("messenger: envelope id scan: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// handleGroupSyncReq answers a peer's sync announcement with every envelope
// it is missing, for every group the two peers share.
func (m *Messenger) handleGroupSyncReq(ctx context.Context, peerID string, env Envelope) error {
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin sync resp: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, err := m.resolveConversation(ctx, tx, contact.PeerID)
	if err != nil {
		return err
	}
	state, err := m.loadState(ctx, tx, convID, contact.X25519Pub)
	if err != nil {
		return err
	}
	sk := &txSkippedKeys{tx: tx, convID: convID}
	reqBytes, err := state.Open(m.id.X25519Private(), env.Header, env.context(), env.Payload, sk)
	if err != nil {
		return fmt.Errorf("messenger: open sync request from %s: %w", peerID, err)
	}
	req, err := decodeSyncReq(reqBytes)
	if err != nil {
		return err
	}

	// Compute the envelopes the requester misses, per shared group.
	var respGroups []syncRespGroup
	for _, rg := range req {
		known := make(map[string]bool, len(rg.msgIDs))
		for _, id := range rg.msgIDs {
			known[string(id)] = true
		}
		// Only groups both peers share are answered.
		shared, err := m.isSharedGroup(ctx, tx, rg.gid, peerID)
		if err != nil {
			return err
		}
		if !shared {
			continue
		}
		convID, err := m.groupConvByGroupID(ctx, tx, rg.gid)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT msg_id, envelope_bytes FROM group_envelopes WHERE conversation_id = ?`, convID)
		if err != nil {
			return fmt.Errorf("messenger: sync envelopes lookup: %w", err)
		}
		var missing [][]byte
		for rows.Next() {
			var (
				id  []byte
				raw []byte
			)
			if err := rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return fmt.Errorf("messenger: sync envelope scan: %w", err)
			}
			if !known[string(id)] {
				missing = append(missing, raw)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(missing) > 0 {
			respGroups = append(respGroups, syncRespGroup{gid: rg.gid, envelopes: missing})
		}
	}

	// Chunk the response so every sealed TypeGroupSyncResp envelope stays
	// well below the Noise application payload limit (MaxAppPayload = 65519
	// bytes) with headroom for the Double Ratchet header and Noise framing.
	// A single oversized envelope (a group message body can reach ~60 KB)
	// still travels alone: it fits the frame limit by itself.
	chunks := chunkSyncResp(respGroups, syncChunkLimit)
	if len(chunks) == 0 {
		// Nothing missing. Persist the ratchet state advanced by Open, but
		// do NOT Seal: a no-op response must not burn a message number or
		// accumulate skipped keys on every idle reconnect.
		if err := m.saveState(ctx, tx, convID, state); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("messenger: commit sync noop: %w", err)
		}
		return nil
	}

	type sealedSync struct {
		wireID []byte
		hdr    ratchet.Header
		body   []byte
	}
	sealedList := make([]sealedSync, 0, len(chunks))
	for _, chunk := range chunks {
		resp, err := encodeSyncResp([]syncRespGroup{chunk})
		if err != nil {
			return err
		}
		wireID, err := randomMsgID()
		if err != nil {
			return err
		}
		hdr, body, err := state.Seal(envelopeContext(TypeGroupSyncResp, wireID), resp)
		if err != nil {
			return fmt.Errorf("messenger: seal sync response: %w", err)
		}
		sealedList = append(sealedList, sealedSync{wireID: wireID, hdr: hdr, body: body})
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit sync response: %w", err)
	}
	for _, s := range sealedList {
		envelope := BuildEnvelope(TypeGroupSyncResp, s.wireID, s.hdr, s.body)
		if err := m.sender.Send(contact.PeerID, envelope); err != nil {
			return fmt.Errorf("messenger: send sync response to %s: %w", peerID, err)
		}
	}
	return nil
}

// syncChunkLimit caps the encoded size of one sync response payload. The
// Noise application payload limit is 65519 bytes; the limit leaves room for
// the Double Ratchet header, Noise framing and the envelope wrapper on top.
const syncChunkLimit = 48 * 1024

// chunkSyncResp splits the per-group missing-envelope lists into response
// groups whose encoded form stays under limit. A group's envelopes are cut
// at the limit; a single envelope larger than the limit is sent in its own
// chunk (it still fits the frame limit on its own).
func chunkSyncResp(respGroups []syncRespGroup, limit int) []syncRespGroup {
	// Per-chunk overhead: response group count (2) + group id (32) +
	// envelope count (4); per envelope: length prefix (4).
	const groupOverhead = 2 + group.GroupIDSize + 4
	var chunks []syncRespGroup
	for _, rg := range respGroups {
		cur := syncRespGroup{gid: rg.gid}
		curSize := groupOverhead
		for _, env := range rg.envelopes {
			add := 4 + len(env)
			if len(cur.envelopes) > 0 && curSize+add > limit {
				chunks = append(chunks, cur)
				cur = syncRespGroup{gid: rg.gid}
				curSize = groupOverhead
			}
			cur.envelopes = append(cur.envelopes, env)
			curSize += add
		}
		if len(cur.envelopes) > 0 {
			chunks = append(chunks, cur)
		}
	}
	return chunks
}

// isSharedGroup reports whether both this node and peerID are members of
// the group.
func (m *Messenger) isSharedGroup(ctx context.Context, tx *sql.Tx, gid group.GroupID, peerID string) (bool, error) {
	convID, err := m.groupConvByGroupID(ctx, tx, gid)
	if err != nil || convID == 0 {
		return false, err
	}
	self, err := m.isGroupMember(ctx, tx, convID, m.id.PeerID())
	if err != nil || !self {
		return false, err
	}
	other, err := m.isGroupMember(ctx, tx, convID, peerID)
	if err != nil {
		return false, err
	}
	return other, nil
}

// handleGroupSyncResp ingests the missing envelopes a peer sent us. Each
// envelope is verified (author Ed25519 signature, membership, epoch key)
// and stored idempotently; one unusable envelope (e.g. from an epoch whose
// key we never received) is logged and skipped without blocking the rest.
func (m *Messenger) handleGroupSyncResp(ctx context.Context, peerID string, env Envelope) error {
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin sync ingest: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, err := m.resolveConversation(ctx, tx, contact.PeerID)
	if err != nil {
		return err
	}
	state, err := m.loadState(ctx, tx, convID, contact.X25519Pub)
	if err != nil {
		return err
	}
	sk := &txSkippedKeys{tx: tx, convID: convID}
	respBytes, err := state.Open(m.id.X25519Private(), env.Header, env.context(), env.Payload, sk)
	if err != nil {
		return fmt.Errorf("messenger: open sync response from %s: %w", peerID, err)
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit sync open: %w", err)
	}

	resp, err := decodeSyncResp(respBytes)
	if err != nil {
		return err
	}
	for _, rg := range resp {
		for _, raw := range rg.envelopes {
			gidHex, msg, isNew, err := m.ingestGroupEnvelope(ctx, raw)
			if err != nil {
				m.logger("synced group envelope from %s rejected (group %s): %v", peerID, gidHex, err)
				continue
			}
			if isNew && m.observer != nil {
				m.logger("gossip-synced group message in %s from %s", gidHex, msg.Sender)
				m.observer.OnGroupMessage(gidHex, msg)
			}
		}
	}
	return nil
}

// encodeSyncReq encodes the sync request payload.
func encodeSyncReq(groups []syncReqGroup) ([]byte, error) {
	out := make([]byte, 0, 64)
	if len(groups) > 65535 {
		return nil, errors.New("messenger: too many shared groups")
	}
	var cnt [2]byte
	binary.LittleEndian.PutUint16(cnt[:], uint16(len(groups)))
	out = append(out, cnt[:]...)
	for _, g := range groups {
		out = append(out, g.gid[:]...)
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(g.msgIDs)))
		out = append(out, n[:]...)
		for _, id := range g.msgIDs {
			if len(id) != group.MsgIDSize {
				return nil, errors.New("messenger: malformed group message id")
			}
			out = append(out, id...)
		}
	}
	return out, nil
}

// decodeSyncReq decodes and validates a sync request payload.
func decodeSyncReq(data []byte) ([]syncReqGroup, error) {
	if len(data) < 2 {
		return nil, errors.New("messenger: truncated sync request")
	}
	count := int(binary.LittleEndian.Uint16(data))
	off := 2
	groups := make([]syncReqGroup, 0, count)
	for i := 0; i < count; i++ {
		if len(data) < off+group.GroupIDSize+4 {
			return nil, errors.New("messenger: truncated sync request")
		}
		var g syncReqGroup
		copy(g.gid[:], data[off:off+group.GroupIDSize])
		off += group.GroupIDSize
		idCount := int(binary.LittleEndian.Uint32(data[off : off+4]))
		off += 4
		if idCount > len(data)-off {
			return nil, errors.New("messenger: truncated sync request ids")
		}
		for j := 0; j < idCount; j++ {
			if len(data) < off+group.MsgIDSize {
				return nil, errors.New("messenger: truncated sync request")
			}
			g.msgIDs = append(g.msgIDs, append([]byte(nil), data[off:off+group.MsgIDSize]...))
			off += group.MsgIDSize
		}
		groups = append(groups, g)
	}
	if off != len(data) {
		return nil, errors.New("messenger: trailing bytes in sync request")
	}
	return groups, nil
}

// encodeSyncResp encodes the sync response payload.
func encodeSyncResp(groups []syncRespGroup) ([]byte, error) {
	out := make([]byte, 0, 64)
	if len(groups) > 65535 {
		return nil, errors.New("messenger: too many shared groups")
	}
	var cnt [2]byte
	binary.LittleEndian.PutUint16(cnt[:], uint16(len(groups)))
	out = append(out, cnt[:]...)
	for _, g := range groups {
		out = append(out, g.gid[:]...)
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(g.envelopes)))
		out = append(out, n[:]...)
		for _, env := range g.envelopes {
			var l [4]byte
			binary.LittleEndian.PutUint32(l[:], uint32(len(env)))
			out = append(out, l[:]...)
			out = append(out, env...)
		}
	}
	return out, nil
}

// decodeSyncResp decodes and validates a sync response payload.
func decodeSyncResp(data []byte) ([]syncRespGroup, error) {
	if len(data) < 2 {
		return nil, errors.New("messenger: truncated sync response")
	}
	count := int(binary.LittleEndian.Uint16(data))
	off := 2
	groups := make([]syncRespGroup, 0, count)
	for i := 0; i < count; i++ {
		if len(data) < off+group.GroupIDSize+4 {
			return nil, errors.New("messenger: truncated sync response")
		}
		var g syncRespGroup
		copy(g.gid[:], data[off:off+group.GroupIDSize])
		off += group.GroupIDSize
		envCount := int(binary.LittleEndian.Uint32(data[off : off+4]))
		off += 4
		for j := 0; j < envCount; j++ {
			if len(data) < off+4 {
				return nil, errors.New("messenger: truncated sync response")
			}
			envLen := int(binary.LittleEndian.Uint32(data[off : off+4]))
			off += 4
			if envLen < 0 || len(data) < off+envLen {
				return nil, errors.New("messenger: truncated sync envelope")
			}
			g.envelopes = append(g.envelopes, append([]byte(nil), data[off:off+envLen]...))
			off += envLen
		}
		groups = append(groups, g)
	}
	if off != len(data) {
		return nil, errors.New("messenger: trailing bytes in sync response")
	}
	return groups, nil
}