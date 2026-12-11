package messenger

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"p2pchat/internal/contacts"
	"p2pchat/internal/group"
)

// Group messaging (stage 7B) rides entirely on the existing 1-1 Double
// Ratchet channels: every group envelope, invite and key distribution is
// sealed for one recipient and travels through that recipient's outbox, so
// offline members receive everything as soon as they reconnect — including
// via gossip synchronization from a third member when the original author
// is already offline. There is no group server and no primary host.

var (
	// ErrGroupNotFound reports an unknown group id.
	ErrGroupNotFound = errors.New("messenger: group not found")
	// ErrNotGroupMember reports that this node is not a member of the group.
	ErrNotGroupMember = errors.New("messenger: not a member of this group")
	// ErrNotGroupCreator reports a membership change attempted by someone
	// other than the group creator (leaving is always allowed).
	ErrNotGroupCreator = errors.New("messenger: only the group creator can remove members")
)

// GroupInfo is one group this node is a member of.
type GroupInfo struct {
	// GroupID is the hex-encoded 32-byte group identifier.
	GroupID string
	Name    string
	// Epoch is the current (latest) epoch of the group key.
	Epoch   uint64
	// Creator is the PeerID of the group creator: only they may change the
	// membership (add/remove members, rotate the epoch key).
	Creator string
	Members []string
}

// pendingSend is one envelope queued for best-effort immediate delivery
// after the surrounding transaction commits.
type pendingSend struct {
	peerID   string
	envelope []byte
}

// dispatchAll attempts immediate delivery of queued envelopes; failures
// stay recoverable through the outbox flush.
func (m *Messenger) dispatchAll(pending []pendingSend) {
	if m.sender == nil {
		return
	}
	for _, p := range pending {
		if err := m.sender.Send(p.peerID, p.envelope); err != nil {
			m.logger("immediate delivery to %s failed (stays pending): %v", p.peerID, err)
		}
	}
}

// CreateGroup creates a private group with a fresh 32-byte id and a fresh
// epoch-0 key, adds this node plus memberPeerIDs (all of whom must be known
// contacts) and sends every member a GroupInvite over their personal E2EE
// channel. Invite delivery goes through the outbox, so a member that is
// offline at creation time receives the invite (and the epoch key) the
// moment it comes back online. Returns the hex group id.
func (m *Messenger) CreateGroup(ctx context.Context, name string, memberPeerIDs []string) (string, error) {
	selfID := m.id.PeerID()
	seen := map[string]bool{selfID: true}
	members := make([]string, 0, len(memberPeerIDs)+1)
	for _, p := range memberPeerIDs {
		if seen[p] {
			continue
		}
		if _, err := contacts.GetByPeerID(ctx, m.db, p); err != nil {
			return "", fmt.Errorf("messenger: group member %s is not a contact: %w", p, err)
		}
		seen[p] = true
		members = append(members, p)
	}
	if len(members) == 0 {
		return "", errors.New("messenger: a group needs at least one other member")
	}
	members = append([]string{selfID}, members...)

	gid, err := group.NewGroupID()
	if err != nil {
		return "", err
	}
	groupKey := make([]byte, group.KeySize)
	if _, err := rand.Read(groupKey); err != nil {
		return "", fmt.Errorf("messenger: generate group key: %w", err)
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	res, err := tx.ExecContext(ctx, `INSERT INTO conversations (type) VALUES ('group')`)
	if err != nil {
		return "", fmt.Errorf("messenger: create group conversation: %w", err)
	}
	convID, err := res.LastInsertId()
	if err != nil {
		return "", fmt.Errorf("messenger: group conversation id: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO groups (conversation_id, group_id, name, creator_peer_id, current_epoch)
		 VALUES (?, ?, ?, ?, 0)`,
		convID, gid[:], name, selfID); err != nil {
		return "", fmt.Errorf("messenger: insert group: %w", err)
	}
	if err := m.storeGroupKey(ctx, tx, convID, 0, groupKey); err != nil {
		return "", err
	}
	for _, p := range members {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO conversation_members (conversation_id, peer_id) VALUES (?, ?)`,
			convID, p); err != nil {
			return "", fmt.Errorf("messenger: add group member %s: %w", p, err)
		}
	}

	invData, err := m.invitePayload(ctx, tx, gid, selfID, name, 0, groupKey)
	if err != nil {
		return "", err
	}
	var pending []pendingSend
	for _, peer := range members {
		if peer == selfID {
			continue
		}
		env, err := m.queueGroupControl(ctx, tx, peer, invData)
		if err != nil {
			return "", err
		}
		pending = append(pending, pendingSend{peerID: peer, envelope: env})
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("messenger: commit create group: %w", err)
	}
	m.dispatchAll(pending)
	gidHex := hex.EncodeToString(gid[:])
	m.logger("group %s created with %d members", gidHex, len(members))
	if m.observer != nil {
		m.observer.OnGroupMembersChanged(gidHex, members)
	}
	return gidHex, nil
}

// AddGroupMember adds peerID to the group (only the group creator may add
// members; the new member must be a known contact) and distributes the
// current epoch key plus the updated membership list: a GroupInvite to the
// new member and a GroupKeyDist to every other member. The new member
// automatically learns the other members' keys and addresses from the
// invite and stores them as contacts. Membership changes are creator-only
// so a rogue member cannot redistribute keys under its own authority
// (see applyKeyDist authorization).
func (m *Messenger) AddGroupMember(ctx context.Context, groupIDHex, peerID string) error {
	gid, err := group.ParseGroupID(groupIDHex)
	if err != nil {
		return err
	}
	if _, err := contacts.GetByPeerID(ctx, m.db, peerID); err != nil {
		return fmt.Errorf("messenger: new member %s is not a contact: %w", peerID, err)
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, epoch, name, err := m.loadGroupMeta(ctx, tx, gid)
	if err != nil {
		return err
	}
	if err := m.requireGroupCreator(ctx, tx, convID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO conversation_members (conversation_id, peer_id) VALUES (?, ?)`,
		convID, peerID); err != nil {
		return fmt.Errorf("messenger: add group member: %w", err)
	}

	groupKey, err := m.loadGroupKey(ctx, tx, convID, epoch)
	if err != nil {
		return err
	}
	creator, err := m.groupCreator(ctx, tx, convID)
	if err != nil {
		return err
	}
	members, err := m.groupMembers(ctx, tx, convID)
	if err != nil {
		return err
	}
	infos, err := m.memberInfos(ctx, tx, convID, "")
	if err != nil {
		return err
	}

	invData, err := m.marshalInvite(gid, epoch, creator, name, infos, groupKey)
	if err != nil {
		return err
	}
	var pending []pendingSend
	env, err := m.queueGroupControl(ctx, tx, peerID, invData)
	if err != nil {
		return err
	}
	pending = append(pending, pendingSend{peerID: peerID, envelope: env})

	// Keep the existing membership lists consistent: everyone else learns
	// about the new member through a key distribution of the same epoch.
	kdData, err := m.marshalKeyDist(gid, epoch, infos, groupKey)
	if err != nil {
		return err
	}
	for _, member := range members {
		if member == peerID || member == m.id.PeerID() {
			continue
		}
		env, err := m.queueGroupControl(ctx, tx, member, kdData)
		if err != nil {
			return err
		}
		pending = append(pending, pendingSend{peerID: member, envelope: env})
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit add member: %w", err)
	}
	m.dispatchAll(pending)
	if m.observer != nil {
		m.observer.OnGroupMembersChanged(hex.EncodeToString(gid[:]), members)
	}
	return nil
}

// RemoveGroupMember removes peerID from the group. Only the creator may
// remove other members; any member may remove itself (leave). In both cases
// the epoch key is rotated (epoch+1, post-compromise security) and the new
// key is distributed to the REMAINING members only — the removed member
// never sees it, so messages of the new epoch stay private from them. Old
// epoch messages remain decryptable by everyone who holds the old key.
func (m *Messenger) RemoveGroupMember(ctx context.Context, groupIDHex, peerID string) error {
	gid, err := group.ParseGroupID(groupIDHex)
	if err != nil {
		return err
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, epoch, _, err := m.loadGroupMeta(ctx, tx, gid)
	if err != nil {
		return err
	}
	creator, err := m.groupCreator(ctx, tx, convID)
	if err != nil {
		return err
	}
	isSelf := peerID == m.id.PeerID()
	if !isSelf && creator != m.id.PeerID() {
		return ErrNotGroupCreator
	}
	isMember, err := m.isGroupMember(ctx, tx, convID, peerID)
	if err != nil {
		return err
	}
	if !isMember {
		return ErrNotGroupMember
	}

	// Remaining members (the recipients of the rotated key).
	members, err := m.groupMembers(ctx, tx, convID)
	if err != nil {
		return err
	}
	remaining := make([]string, 0, len(members))
	for _, p := range members {
		if p != peerID {
			remaining = append(remaining, p)
		}
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM conversation_members WHERE conversation_id = ? AND peer_id = ?`,
		convID, peerID); err != nil {
		return fmt.Errorf("messenger: remove group member: %w", err)
	}

	// Rotate the epoch key and persist it before distributing it.
	newEpoch, newKey, err := group.RotateKey(epoch)
	if err != nil {
		return err
	}
	if err := m.storeGroupKey(ctx, tx, convID, newEpoch, newKey); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE groups SET current_epoch = ? WHERE conversation_id = ?`, newEpoch, convID); err != nil {
		return fmt.Errorf("messenger: bump group epoch: %w", err)
	}

	// The membership list advertised in the key distribution excludes the
	// removed member, so receivers prune it from their local list too.
	remainingInfos, err := m.memberInfos(ctx, tx, convID, peerID)
	if err != nil {
		return err
	}
	kdData, err := m.marshalKeyDist(gid, newEpoch, remainingInfos, newKey)
	if err != nil {
		return err
	}
	var pending []pendingSend
	for _, member := range remaining {
		if member == m.id.PeerID() {
			continue // no need to send the new key to ourselves
		}
		env, err := m.queueGroupControl(ctx, tx, member, kdData)
		if err != nil {
			return err
		}
		pending = append(pending, pendingSend{peerID: member, envelope: env})
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit remove member: %w", err)
	}
	m.dispatchAll(pending)
	m.logger("group %s: member %s removed, epoch rotated to %d", hex.EncodeToString(gid[:]), peerID, newEpoch)
	if m.observer != nil {
		m.observer.OnGroupMembersChanged(hex.EncodeToString(gid[:]), remaining)
	}
	return nil
}

// SendGroupMessage seals body for the group's current epoch, signs it with
// this node's Ed25519 key, stores it in the group history plus the raw
// envelope store (for gossip) and fans it out to every other member through
// their personal outboxes. Returns the 16-byte wire message id.
func (m *Messenger) SendGroupMessage(ctx context.Context, groupIDHex, body string) ([]byte, error) {
	if len(body) == 0 {
		return nil, errors.New("messenger: empty group message body")
	}
	if len(body) > MaxBodySize {
		return nil, fmt.Errorf("%w: %d bytes (max %d)", ErrBodyTooLarge, len(body), MaxBodySize)
	}
	gid, err := group.ParseGroupID(groupIDHex)
	if err != nil {
		return nil, err
	}

	msgID := make([]byte, group.MsgIDSize)
	if _, err := rand.Read(msgID); err != nil {
		return nil, fmt.Errorf("messenger: generate group message id: %w", err)
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("messenger: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	convID, epoch, _, err := m.loadGroupMeta(ctx, tx, gid)
	if err != nil {
		return nil, err
	}
	if err := m.requireGroupMember(ctx, tx, convID); err != nil {
		return nil, err
	}
	groupKey, err := m.loadGroupKey(ctx, tx, convID, epoch)
	if err != nil {
		return nil, err
	}

	groupEnv, err := group.Seal(groupKey, gid, epoch, m.id.PeerID(), msgID, []byte(body), m.id.Ed25519Private())
	if err != nil {
		return nil, fmt.Errorf("messenger: seal group message: %w", err)
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO messages (conversation_id, sender_peer_id, body, status, msg_id, is_from_me)
		 VALUES (?, ?, ?, 'pending', ?, 1)`,
		convID, m.id.PeerID(), body, msgID)
	if err != nil {
		return nil, fmt.Errorf("messenger: store group message: %w", err)
	}
	rowID, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("messenger: group message id: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO group_envelopes (msg_id, conversation_id, epoch, sender_peer_id, envelope_bytes)
		 VALUES (?, ?, ?, ?, ?)`,
		msgID, convID, epoch, m.id.PeerID(), groupEnv); err != nil {
		return nil, fmt.Errorf("messenger: store group envelope: %w", err)
	}

	// Fan out one sealed copy per remaining member; offline members keep
	// their copy in the outbox until they reconnect.
	members, err := m.groupMembers(ctx, tx, convID)
	if err != nil {
		return nil, err
	}
	var pending []pendingSend
	for _, member := range members {
		if member == m.id.PeerID() {
			continue
		}
		env, err := m.queueGroupMessageCopy(ctx, tx, member, msgID, groupEnv, rowID)
		if err != nil {
			return nil, err
		}
		pending = append(pending, pendingSend{peerID: member, envelope: env})
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("messenger: commit group message: %w", err)
	}
	m.dispatchAll(pending)
	if m.observer != nil {
		m.observer.OnGroupMessage(groupIDHex, Message{
			Body:      body,
			Status:    "pending",
			FromMe:    true,
			Sender:    m.id.PeerID(),
			MsgID:     hex.EncodeToString(msgID),
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		})
	}
	return msgID, nil
}

// GroupHistory returns the group conversation ordered by arrival, including
// messages gossip-synced from other members.
func (m *Messenger) GroupHistory(ctx context.Context, groupIDHex string) ([]Message, error) {
	gid, err := group.ParseGroupID(groupIDHex)
	if err != nil {
		return nil, err
	}
	convID, err := m.groupConvByGroupID(ctx, nil, gid)
	if err != nil {
		return nil, err
	}
	if convID == 0 {
		return nil, nil
	}
	rows, err := m.db.QueryContext(ctx,
		`SELECT body, status, is_from_me, created_at, msg_id, sender_peer_id FROM messages
		 WHERE conversation_id = ? AND kind = 'chat' ORDER BY id`, convID)
	if err != nil {
		return nil, fmt.Errorf("messenger: group history: %w", err)
	}
	defer rows.Close()

	var out []Message
	for rows.Next() {
		var (
			msg    Message
			fromMe int
			rawID  []byte
		)
		if err := rows.Scan(&msg.Body, &msg.Status, &fromMe, &msg.CreatedAt, &rawID, &msg.Sender); err != nil {
			return nil, fmt.Errorf("messenger: group history scan: %w", err)
		}
		msg.FromMe = fromMe != 0
		if len(rawID) > 0 {
			msg.MsgID = hex.EncodeToString(rawID)
		}
		out = append(out, msg)
	}
	return out, rows.Err()
}

// ListGroups returns every group this node is a member of.
func (m *Messenger) ListGroups(ctx context.Context) ([]GroupInfo, error) {
	rows, err := m.db.QueryContext(ctx,
		`SELECT g.group_id, g.name, g.current_epoch, g.creator_peer_id, g.conversation_id
		 FROM groups g ORDER BY g.conversation_id`)
	if err != nil {
		return nil, fmt.Errorf("messenger: list groups: %w", err)
	}
	type groupRow struct {
		id      []byte
		name    string
		epoch   uint64
		creator string
		convID  int64
	}
	var rowList []groupRow
	for rows.Next() {
		var r groupRow
		if err := rows.Scan(&r.id, &r.name, &r.epoch, &r.creator, &r.convID); err != nil {
			rows.Close()
			return nil, fmt.Errorf("messenger: list groups scan: %w", err)
		}
		rowList = append(rowList, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	out := make([]GroupInfo, 0, len(rowList))
	for _, r := range rowList {
		members, err := m.groupMembers(ctx, nil, r.convID)
		if err != nil {
			return nil, err
		}
		out = append(out, GroupInfo{
			GroupID: hex.EncodeToString(r.id),
			Name:    r.name,
			Epoch:   r.epoch,
			Creator: r.creator,
			Members: members,
		})
	}
	return out, nil
}

// queueGroupControl seals controlBytes as a TypeGroupControl envelope for
// peerID under the 1-1 ratchet, records the hidden bookkeeping row and the
// outbox entry in the caller's transaction and returns the wire envelope
// for immediate delivery.
func (m *Messenger) queueGroupControl(ctx context.Context, tx *sql.Tx, peerID string, controlBytes []byte) ([]byte, error) {
	row, err := m.contactRowTx(ctx, tx, peerID)
	if err != nil {
		return nil, err
	}
	convID, err := m.resolveConversation(ctx, tx, peerID)
	if err != nil {
		return nil, err
	}
	msgID := make([]byte, msgIDSize)
	if _, err := rand.Read(msgID); err != nil {
		return nil, fmt.Errorf("messenger: generate control id: %w", err)
	}
	state, err := m.loadState(ctx, tx, convID, row.x25519Pub)
	if err != nil {
		return nil, err
	}
	hdr, sealed, err := state.Seal(envelopeContext(TypeGroupControl, msgID), controlBytes)
	if err != nil {
		return nil, fmt.Errorf("messenger: seal group control for %s: %w", peerID, err)
	}
	envelope := BuildEnvelope(TypeGroupControl, msgID, hdr, sealed)

	// The bookkeeping row satisfies the outbox FK; kind='control' hides it
	// from chat history.
	res, err := tx.ExecContext(ctx,
		`INSERT INTO messages (conversation_id, sender_peer_id, body, status, msg_id, is_from_me, kind)
		 VALUES (?, ?, '', 'pending', ?, 1, 'control')`,
		convID, m.id.PeerID(), msgID)
	if err != nil {
		return nil, fmt.Errorf("messenger: store group control row: %w", err)
	}
	rowID, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("messenger: group control row id: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO outbox (msg_id, conversation_id, target_peer_id, envelope_bytes)
		 VALUES (?, ?, ?, ?)`,
		rowID, convID, peerID, envelope); err != nil {
		return nil, fmt.Errorf("messenger: queue control outbox entry: %w", err)
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return nil, err
	}
	return envelope, nil
}

// queueGroupMessageCopy seals one recipient's copy of a group message
// (TypeGroupMessage carrying the raw group envelope) under the 1-1 ratchet
// with member and adds its outbox entry in the caller's transaction.
func (m *Messenger) queueGroupMessageCopy(ctx context.Context, tx *sql.Tx, member string, wireMsgID, groupEnv []byte, groupRowID int64) ([]byte, error) {
	row, err := m.contactRowTx(ctx, tx, member)
	if err != nil {
		return nil, err
	}
	convID, err := m.resolveConversation(ctx, tx, member)
	if err != nil {
		return nil, err
	}
	state, err := m.loadState(ctx, tx, convID, row.x25519Pub)
	if err != nil {
		return nil, err
	}
	hdr, sealed, err := state.Seal(envelopeContext(TypeGroupMessage, wireMsgID), groupEnv)
	if err != nil {
		return nil, fmt.Errorf("messenger: seal group message for %s: %w", member, err)
	}
	envelope := BuildEnvelope(TypeGroupMessage, wireMsgID, hdr, sealed)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO outbox (msg_id, conversation_id, target_peer_id, envelope_bytes)
		 VALUES (?, ?, ?, ?)`,
		groupRowID, convID, member, envelope); err != nil {
		return nil, fmt.Errorf("messenger: queue group copy outbox entry: %w", err)
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return nil, err
	}
	return envelope, nil
}

// randomMsgID returns a fresh random 16-byte wire message id.
func randomMsgID() ([]byte, error) {
	id := make([]byte, msgIDSize)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("messenger: generate wire id: %w", err)
	}
	return id, nil
}

// invitePayload builds the GroupInvite wire bytes for a group at the given
// epoch, advertising every member's keys and address plus the creator.
func (m *Messenger) invitePayload(ctx context.Context, tx *sql.Tx, gid group.GroupID, creator, name string, epoch uint64, groupKey []byte) ([]byte, error) {
	convID, err := m.groupConvByGroupID(ctx, tx, gid)
	if err != nil {
		return nil, err
	}
	infos, err := m.memberInfos(ctx, tx, convID, "")
	if err != nil {
		return nil, err
	}
	return m.marshalInvite(gid, epoch, creator, name, infos, groupKey)
}

func (m *Messenger) marshalInvite(gid group.GroupID, epoch uint64, creator, name string, infos []group.Member, groupKey []byte) ([]byte, error) {
	inv := group.GroupInvite{GroupID: gid, Epoch: epoch, Creator: creator, Name: name, Members: infos, GroupKey: groupKey}
	return inv.Marshal()
}

func (m *Messenger) marshalKeyDist(gid group.GroupID, epoch uint64, infos []group.Member, groupKey []byte) ([]byte, error) {
	kd := group.GroupKeyDist{GroupID: gid, Epoch: epoch, Members: infos, GroupKey: groupKey}
	return kd.Marshal()
}