package messenger

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"p2pchat/internal/contacts"
	"p2pchat/internal/group"
)

// loadGroupMeta resolves the group conversation, its current epoch and name
// by group id.
func (m *Messenger) loadGroupMeta(ctx context.Context, tx *sql.Tx, gid group.GroupID) (convID int64, epoch uint64, name string, err error) {
	var scan scanner = m.db
	if tx != nil {
		scan = tx
	}
	err = scan.QueryRowContext(ctx,
		`SELECT g.conversation_id, g.current_epoch, g.name
		 FROM groups g JOIN conversations c ON c.id = g.conversation_id AND c.type = 'group'
		 WHERE g.group_id = ?`, gid[:]).Scan(&convID, &epoch, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, "", ErrGroupNotFound
	}
	if err != nil {
		return 0, 0, "", fmt.Errorf("messenger: load group: %w", err)
	}
	return convID, epoch, name, nil
}

// groupConvByGroupID returns the conversation id of a group, or 0.
func (m *Messenger) groupConvByGroupID(ctx context.Context, tx *sql.Tx, gid group.GroupID) (int64, error) {
	var scan scanner = m.db
	if tx != nil {
		scan = tx
	}
	var convID int64
	err := scan.QueryRowContext(ctx,
		`SELECT conversation_id FROM groups WHERE group_id = ?`, gid[:]).Scan(&convID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("messenger: group lookup: %w", err)
	}
	return convID, nil
}

func (m *Messenger) requireGroupMember(ctx context.Context, tx *sql.Tx, convID int64) error {
	ok, err := m.isGroupMember(ctx, tx, convID, m.id.PeerID())
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotGroupMember
	}
	return nil
}

func (m *Messenger) isGroupMember(ctx context.Context, tx *sql.Tx, convID int64, peerID string) (bool, error) {
	var scan scanner = m.db
	if tx != nil {
		scan = tx
	}
	var n int
	err := scan.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM conversation_members WHERE conversation_id = ? AND peer_id = ?`,
		convID, peerID).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("messenger: membership check: %w", err)
	}
	return n > 0, nil
}

// requireGroupCreator fails with ErrNotGroupCreator unless this node is the
// creator of the group: membership changes (add/remove) are creator-only,
// so a rogue member cannot redistribute keys under its own authority.
func (m *Messenger) requireGroupCreator(ctx context.Context, tx *sql.Tx, convID int64) error {
	creator, err := m.groupCreator(ctx, tx, convID)
	if err != nil {
		return err
	}
	if creator != m.id.PeerID() {
		return ErrNotGroupCreator
	}
	return nil
}

func (m *Messenger) groupCreator(ctx context.Context, tx *sql.Tx, convID int64) (string, error) {
	var scan scanner = m.db
	if tx != nil {
		scan = tx
	}
	var creator string
	err := scan.QueryRowContext(ctx,
		`SELECT creator_peer_id FROM groups WHERE conversation_id = ?`, convID).Scan(&creator)
	if err != nil {
		return "", fmt.Errorf("messenger: group creator: %w", err)
	}
	return creator, nil
}

// groupMembers returns the sorted member list of a group conversation.
func (m *Messenger) groupMembers(ctx context.Context, tx *sql.Tx, convID int64) ([]string, error) {
	var scan scanner = m.db
	if tx != nil {
		scan = tx
	}
	rows, err := scan.QueryContext(ctx,
		`SELECT peer_id FROM conversation_members WHERE conversation_id = ? ORDER BY peer_id`, convID)
	if err != nil {
		return nil, fmt.Errorf("messenger: group members: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("messenger: group members scan: %w", err)
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out, rows.Err()
}

// contactRow is the subset of the contacts table needed for sealing and
// member advertisement. It is read through the caller's transaction:
// contacts.GetByPeerID uses the pool, and with MaxOpenConns=1 a pool query
// inside an open transaction would deadlock.
type contactRow struct {
	ed25519Pub []byte
	x25519Pub  []byte
	addr       string
}

func (m *Messenger) contactRowTx(ctx context.Context, tx *sql.Tx, peerID string) (contactRow, error) {
	var c contactRow
	err := tx.QueryRowContext(ctx,
		`SELECT ed25519_pub, x25519_pub, addr FROM contacts WHERE peer_id = ?`, peerID).
		Scan(&c.ed25519Pub, &c.x25519Pub, &c.addr)
	if errors.Is(err, sql.ErrNoRows) {
		return contactRow{}, fmt.Errorf("%w: %s", contacts.ErrNotFound, peerID)
	}
	if err != nil {
		return contactRow{}, fmt.Errorf("messenger: contact lookup: %w", err)
	}
	return c, nil
}

// memberInfos builds the group.Member list of a group conversation from the
// local contact book (plus this node's own identity). exclude, when non-
// empty, is left out — used for key distributions after a removal.
func (m *Messenger) memberInfos(ctx context.Context, tx *sql.Tx, convID int64, exclude string) ([]group.Member, error) {
	members, err := m.groupMembers(ctx, tx, convID)
	if err != nil {
		return nil, err
	}
	infos := make([]group.Member, 0, len(members))
	for _, p := range members {
		if p == m.id.PeerID() {
			infos = append(infos, group.Member{
				PeerID:     p,
				Ed25519Pub: m.id.Ed25519Public(),
				X25519Pub:  m.id.X25519Public(),
			})
			continue
		}
		if p == exclude {
			continue
		}
		c, err := m.contactRowTx(ctx, tx, p)
		if err != nil {
			return nil, fmt.Errorf("messenger: group member %s is not a contact: %w", p, err)
		}
		infos = append(infos, group.Member{
			PeerID:     p,
			Ed25519Pub: c.ed25519Pub,
			X25519Pub:  c.x25519Pub,
			Addr:       c.addr,
		})
	}
	return infos, nil
}

func (m *Messenger) loadGroupKey(ctx context.Context, tx *sql.Tx, convID int64, epoch uint64) ([]byte, error) {
	var scan scanner = m.db
	if tx != nil {
		scan = tx
	}
	var key []byte
	err := scan.QueryRowContext(ctx,
		`SELECT key_bytes FROM group_keys WHERE conversation_id = ? AND epoch = ?`,
		convID, epoch).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("messenger: no group key for epoch %d", epoch)
	}
	if err != nil {
		return nil, fmt.Errorf("messenger: load group key: %w", err)
	}
	return key, nil
}

func (m *Messenger) storeGroupKey(ctx context.Context, tx *sql.Tx, convID int64, epoch uint64, key []byte) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT OR REPLACE INTO group_keys (conversation_id, epoch, key_bytes) VALUES (?, ?, ?)`,
		convID, epoch, key); err != nil {
		return fmt.Errorf("messenger: store group key: %w", err)
	}
	return nil
}

// upsertMemberContact stores (or verifies) a member's keys from an invite.
// A contact that already exists under the same PeerID with different keys
// is a key-substitution attempt and rejects the whole operation.
func (m *Messenger) upsertMemberContact(ctx context.Context, tx *sql.Tx, mem group.Member) error {
	if mem.PeerID == m.id.PeerID() {
		return nil
	}
	var existEd, existX []byte
	err := tx.QueryRowContext(ctx,
		`SELECT ed25519_pub, x25519_pub FROM contacts WHERE peer_id = ?`, mem.PeerID).
		Scan(&existEd, &existX)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO contacts (peer_id, alias, addr, ed25519_pub, x25519_pub, verified)
			 VALUES (?, '', ?, ?, ?, 0)`,
			mem.PeerID, mem.Addr, mem.Ed25519Pub, mem.X25519Pub); err != nil {
			return fmt.Errorf("messenger: import member contact %s: %w", mem.PeerID, err)
		}
	case err != nil:
		return fmt.Errorf("messenger: lookup member contact: %w", err)
	default:
		if !equalBytes(existEd, mem.Ed25519Pub) || !equalBytes(existX, mem.X25519Pub) {
			return fmt.Errorf("%w: group member %s", contacts.ErrKeyMismatch, mem.PeerID)
		}
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// groupSenderLookup builds the author-key resolver used by group.Open: it
// maps every current member of the group to its Ed25519 public key from the
// local contact book, so the signature of the ORIGINAL author is verified
// even when the envelope arrived forwarded from somebody else.
func (m *Messenger) groupSenderLookup(ctx context.Context, tx *sql.Tx, convID int64) (func(string) ([]byte, error), error) {
	members, err := m.groupMembers(ctx, tx, convID)
	if err != nil {
		return nil, err
	}
	keys := make(map[string][]byte, len(members))
	for _, p := range members {
		if p == m.id.PeerID() {
			keys[p] = m.id.Ed25519Public()
			continue
		}
		c, err := m.contactRowTx(ctx, tx, p)
		if err != nil {
			continue // member without a local contact record: cannot verify
		}
		keys[p] = c.ed25519Pub
	}
	return func(peerID string) ([]byte, error) {
		pub, ok := keys[peerID]
		if !ok {
			return nil, errors.New("not a group member")
		}
		return pub, nil
	}, nil
}

// ingestGroupEnvelope verifies and stores one raw group envelope: membership
// of the claimed author, the author's Ed25519 signature, the epoch key and
// the AEAD tag. It is idempotent by the group wire msg id. Runs inside the
// caller's transaction.
func (m *Messenger) ingestGroupEnvelopeTx(ctx context.Context, tx *sql.Tx, raw []byte) (gidHex string, msg Message, isNew bool, err error) {
	genv, err := group.Parse(raw)
	if err != nil {
		return "", Message{}, false, err
	}
	convID, err := m.groupConvByGroupID(ctx, tx, genv.GroupID)
	if err != nil {
		return "", Message{}, false, err
	}
	if convID == 0 {
		return "", Message{}, false, ErrGroupNotFound
	}
	isAuthorMember, err := m.isGroupMember(ctx, tx, convID, genv.SenderPeerID)
	if err != nil {
		return "", Message{}, false, err
	}
	if !isAuthorMember {
		return "", Message{}, false, fmt.Errorf("messenger: group message author %s is not a member", genv.SenderPeerID)
	}
	groupKey, err := m.loadGroupKey(ctx, tx, convID, genv.Epoch)
	if err != nil {
		return "", Message{}, false, err
	}
	senderPub, err := m.groupSenderLookup(ctx, tx, convID)
	if err != nil {
		return "", Message{}, false, err
	}
	plaintext, err := group.Open(raw, genv.GroupID, genv.Epoch, groupKey, senderPub)
	if err != nil {
		return hex.EncodeToString(genv.GroupID[:]), Message{}, false, err
	}

	// Idempotent dedup by the group wire msg id.
	var existing int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM messages WHERE msg_id = ?`, genv.MsgID).Scan(&existing); err != nil {
		return "", Message{}, false, fmt.Errorf("messenger: group dedup check: %w", err)
	}
	gidHex = hex.EncodeToString(genv.GroupID[:])
	if existing > 0 {
		return gidHex, Message{}, false, nil
	}

	isFromMe := genv.SenderPeerID == m.id.PeerID()
	status := "received"
	if isFromMe {
		status = "pending"
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO messages (conversation_id, sender_peer_id, body, status, msg_id, is_from_me)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		convID, genv.SenderPeerID, string(plaintext), status, genv.MsgID, isFromMe); err != nil {
		return "", Message{}, false, fmt.Errorf("messenger: store group message: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO group_envelopes (msg_id, conversation_id, epoch, sender_peer_id, envelope_bytes)
		 VALUES (?, ?, ?, ?, ?)`,
		genv.MsgID, convID, genv.Epoch, genv.SenderPeerID, raw); err != nil {
		return "", Message{}, false, fmt.Errorf("messenger: store group envelope: %w", err)
	}

	msg = Message{
		Body:      string(plaintext),
		Status:    status,
		FromMe:    isFromMe,
		Sender:    genv.SenderPeerID,
		MsgID:     hex.EncodeToString(genv.MsgID),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	return gidHex, msg, true, nil
}

// ingestGroupEnvelope runs ingestGroupEnvelopeTx in its own transaction
// (gossip response path: one bad envelope must not block the others).
func (m *Messenger) ingestGroupEnvelope(ctx context.Context, raw []byte) (string, Message, bool, error) {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Message{}, false, fmt.Errorf("messenger: begin ingest: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	gidHex, msg, isNew, err := m.ingestGroupEnvelopeTx(ctx, tx, raw)
	if err != nil {
		return "", Message{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return "", Message{}, false, fmt.Errorf("messenger: commit ingest: %w", err)
	}
	return gidHex, msg, isNew, nil
}

// handleGroupMessage processes an inbound group message relayed over the
// 1-1 Double Ratchet session with peerID. The wrapper is opened and
// acknowledged like any other envelope; the group envelope inside is then
// verified against the ORIGINAL author (Ed25519) and the epoch key, so a
// relay cannot forge or alter messages.
func (m *Messenger) handleGroupMessage(ctx context.Context, peerID string, env Envelope) error {
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin: %w", err)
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

	// Dedup by the 1-1 wire msg id BEFORE opening the ratchet: a re-delivery
	// of the same envelope (lost ACK) carries an already-consumed message
	// number, and Open would reject it instead of reaching the idempotent
	// group-level dedup below.
	var dup int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM inbound_envelopes WHERE wire_msg_id = ?`, env.MsgID).Scan(&dup); err != nil {
		return fmt.Errorf("messenger: group message dedup check: %w", err)
	}
	var ackEnv []byte
	if dup > 0 {
		ackEnv, err = m.sealACK(state, env.MsgID)
		if err != nil {
			return err
		}
		if err := m.saveState(ctx, tx, convID, state); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("messenger: commit group message dedup ack: %w", err)
		}
		return m.dispatchACK(ctx, contact.PeerID, ackEnv)
	}

	sk := &txSkippedKeys{tx: tx, convID: convID}
	groupEnv, err := state.Open(m.id.X25519Private(), env.Header, env.context(), env.Payload, sk)
	if err != nil {
		return fmt.Errorf("messenger: open group message from %s: %w", peerID, err)
	}

	gidHex, msg, isNew, err := m.ingestGroupEnvelopeTx(ctx, tx, groupEnv)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO inbound_envelopes (wire_msg_id) VALUES (?)`, env.MsgID); err != nil {
		return fmt.Errorf("messenger: record inbound envelope: %w", err)
	}

	ackEnv, err = m.sealACK(state, env.MsgID)
	if err != nil {
		return err
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit group message: %w", err)
	}

	if isNew && m.observer != nil {
		m.logger("group message in %s from %s", gidHex, msg.Sender)
		m.observer.OnGroupMessage(gidHex, msg)
	}
	return m.dispatchACK(ctx, contact.PeerID, ackEnv)
}

// handleGroupControl processes group management material (invite / key
// distribution) sealed under the 1-1 session with peerID.
func (m *Messenger) handleGroupControl(ctx context.Context, peerID string, env Envelope) error {
	contact, err := contacts.GetByPeerID(ctx, m.db, peerID)
	if err != nil {
		return err
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("messenger: begin: %w", err)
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

	// Idempotent dedup by the control envelope's wire id, recorded in the
	// same table as 1-1 envelopes (migration 6): a re-delivery after a lost
	// ACK carries an already-consumed ratchet message number, and Open would
	// reject it instead of reaching the idempotent path below.
	var dup int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM inbound_envelopes WHERE wire_msg_id = ?`, env.MsgID).Scan(&dup); err != nil {
		return fmt.Errorf("messenger: control dedup check: %w", err)
	}
	var ackEnv []byte
	if dup > 0 {
		ackEnv, err = m.sealACK(state, env.MsgID)
		if err != nil {
			return err
		}
		if err := m.saveState(ctx, tx, convID, state); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("messenger: commit control dedup ack: %w", err)
		}
		return m.dispatchACK(ctx, contact.PeerID, ackEnv)
	}

	sk := &txSkippedKeys{tx: tx, convID: convID}
	control, err := state.Open(m.id.X25519Private(), env.Header, env.context(), env.Payload, sk)
	if err != nil {
		return fmt.Errorf("messenger: open group control from %s: %w", peerID, err)
	}

	var (
		gidHex       string
		newMembers   []string
		membersChg bool
	)
	if len(control) == 0 {
		return errors.New("messenger: empty group control payload")
	}
	switch control[0] {
	case group.TypeGroupInvite:
		gidHex, newMembers, membersChg, err = m.applyGroupInvite(ctx, tx, peerID, control)
	case group.TypeGroupKeyDist:
		gidHex, newMembers, membersChg, err = m.applyKeyDist(ctx, tx, peerID, control)
	default:
		err = fmt.Errorf("messenger: unknown group control type %d", control[0])
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO inbound_envelopes (wire_msg_id) VALUES (?)`, env.MsgID); err != nil {
		return fmt.Errorf("messenger: record control envelope: %w", err)
	}

	ackEnv, err = m.sealACK(state, env.MsgID)
	if err != nil {
		return err
	}
	if err := m.saveState(ctx, tx, convID, state); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("messenger: commit group control: %w", err)
	}
	if membersChg && m.observer != nil {
		m.observer.OnGroupMembersChanged(gidHex, newMembers)
	}
	return m.dispatchACK(ctx, contact.PeerID, ackEnv)
}

// applyGroupInvite processes a GroupInvite relayed over the 1-1 session
// with peerID (the authenticated sender of the control envelope): it
// verifies that this node is one of the invitees, imports the other
// members' keys as contacts (rejecting key substitution) and creates or
// updates the local group state. Authorization:
//   - fresh group: the invite must name a creator, and both the sender and
//     the creator must be listed as members;
//   - known group: the sender must be a current member of it, and an epoch
//     advance (re-key) may only come from the creator.
func (m *Messenger) applyGroupInvite(ctx context.Context, tx *sql.Tx, peerID string, data []byte) (gidHex string, members []string, changed bool, err error) {
	inv, err := group.ParseInvite(data)
	if err != nil {
		return "", nil, false, err
	}
	selfID := m.id.PeerID()
	invited := false
	creatorListed := false
	for _, mem := range inv.Members {
		if mem.PeerID == selfID {
			invited = true
		}
		if mem.PeerID == inv.Creator {
			creatorListed = true
		}
	}
	if !invited {
		return "", nil, false, errors.New("messenger: group invite does not include this node")
	}
	if inv.Creator == "" || !creatorListed {
		return "", nil, false, errors.New("messenger: group invite has no valid creator")
	}
	senderListed := false
	for _, mem := range inv.Members {
		if mem.PeerID == peerID {
			senderListed = true
			break
		}
	}
	if !senderListed {
		return "", nil, false, fmt.Errorf("messenger: group invite sender %s is not a listed member", peerID)
	}
	for _, mem := range inv.Members {
		if err := m.upsertMemberContact(ctx, tx, mem); err != nil {
			return "", nil, false, err
		}
	}

	gidHex = hex.EncodeToString(inv.GroupID[:])
	convID, err := m.groupConvByGroupID(ctx, tx, inv.GroupID)
	if err != nil {
		return "", nil, false, err
	}
	if convID == 0 {
		// Fresh invitee: materialize the group from the invite.
		res, err := tx.ExecContext(ctx, `INSERT INTO conversations (type) VALUES ('group')`)
		if err != nil {
			return "", nil, false, fmt.Errorf("messenger: create invited group conversation: %w", err)
		}
		convID, err = res.LastInsertId()
		if err != nil {
			return "", nil, false, fmt.Errorf("messenger: invited group id: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO groups (conversation_id, group_id, name, creator_peer_id, current_epoch)
			 VALUES (?, ?, ?, ?, ?)`,
			convID, inv.GroupID[:], inv.Name, inv.Creator, inv.Epoch); err != nil {
			return "", nil, false, fmt.Errorf("messenger: insert invited group: %w", err)
		}
		if err := m.storeGroupKey(ctx, tx, convID, inv.Epoch, inv.GroupKey); err != nil {
			return "", nil, false, err
		}
		for _, mem := range inv.Members {
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO conversation_members (conversation_id, peer_id) VALUES (?, ?)`,
				convID, mem.PeerID); err != nil {
				return "", nil, false, fmt.Errorf("messenger: add invited member: %w", err)
			}
		}
		members, err = m.groupMembers(ctx, tx, convID)
		return gidHex, members, true, err
	}

	// Already a member (re-invite or member-add redistribution): the sender
	// must be a current member of this group, and an epoch advance may only
	// be issued by the creator.
	isMember, err := m.isGroupMember(ctx, tx, convID, selfID)
	if err != nil {
		return "", nil, false, err
	}
	if !isMember {
		return "", nil, false, ErrNotGroupMember
	}
	senderIsMember, err := m.isGroupMember(ctx, tx, convID, peerID)
	if err != nil {
		return "", nil, false, err
	}
	if !senderIsMember {
		return "", nil, false, fmt.Errorf("messenger: group invite sender %s is not a member of the group: %w", peerID, ErrNotGroupMember)
	}
	var currentEpoch uint64
	if err := tx.QueryRowContext(ctx,
		`SELECT current_epoch FROM groups WHERE conversation_id = ?`, convID).Scan(&currentEpoch); err != nil {
		return "", nil, false, fmt.Errorf("messenger: invite current epoch: %w", err)
	}
	if inv.Epoch > currentEpoch {
		creator, err := m.groupCreator(ctx, tx, convID)
		if err != nil {
			return "", nil, false, err
		}
		if peerID != creator {
			return "", nil, false, fmt.Errorf("messenger: epoch advance in invite from non-creator %s: %w", peerID, ErrNotGroupCreator)
		}
	}
	if err := m.storeGroupKey(ctx, tx, convID, inv.Epoch, inv.GroupKey); err != nil {
		return "", nil, false, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE groups SET current_epoch = ? WHERE conversation_id = ? AND current_epoch < ?`,
		inv.Epoch, convID, inv.Epoch); err != nil {
		return "", nil, false, fmt.Errorf("messenger: bump invited group epoch: %w", err)
	}
	for _, mem := range inv.Members {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO conversation_members (conversation_id, peer_id) VALUES (?, ?)`,
			convID, mem.PeerID); err != nil {
			return "", nil, false, fmt.Errorf("messenger: refresh invited member: %w", err)
		}
	}
	members, err = m.groupMembers(ctx, tx, convID)
	return gidHex, members, true, err
}

// applyKeyDist processes a GroupKeyDist relayed over the 1-1 session with
// peerID (the authenticated sender). Only the group creator may issue key
// distributions: otherwise any member (or even an excluded peer relaying a
// stale envelope) could announce an epoch+1 key with a pruned membership
// list, take the group over and remove the creator. The creator must also
// be present in the advertised membership.
func (m *Messenger) applyKeyDist(ctx context.Context, tx *sql.Tx, peerID string, data []byte) (gidHex string, members []string, changed bool, err error) {
	kd, err := group.ParseKeyDist(data)
	if err != nil {
		return "", nil, false, err
	}
	gidHex = hex.EncodeToString(kd.GroupID[:])
	convID, err := m.groupConvByGroupID(ctx, tx, kd.GroupID)
	if err != nil {
		return "", nil, false, err
	}
	if convID == 0 {
		return "", nil, false, ErrGroupNotFound
	}
	isMember, err := m.isGroupMember(ctx, tx, convID, m.id.PeerID())
	if err != nil {
		return "", nil, false, err
	}
	if !isMember {
		return "", nil, false, ErrNotGroupMember
	}

	// The sender must be a current member of the group: an excluded member
	// keeps its local state but has no authority to redistribute keys.
	senderIsMember, err := m.isGroupMember(ctx, tx, convID, peerID)
	if err != nil {
		return "", nil, false, err
	}
	if !senderIsMember {
		return "", nil, false, fmt.Errorf("messenger: key distribution sender %s is not a member of the group: %w", peerID, ErrNotGroupMember)
	}

	var currentEpoch uint64
	var creatorPeerID string
	if err := tx.QueryRowContext(ctx,
		`SELECT current_epoch, creator_peer_id FROM groups WHERE conversation_id = ?`, convID).
		Scan(&currentEpoch, &creatorPeerID); err != nil {
		return "", nil, false, fmt.Errorf("messenger: key dist current epoch: %w", err)
	}
	if peerID != creatorPeerID {
		return "", nil, false, fmt.Errorf("messenger: key distribution from non-creator %s: %w", peerID, ErrNotGroupCreator)
	}
	creatorListed := false
	for _, mem := range kd.Members {
		if mem.PeerID == creatorPeerID {
			creatorListed = true
			break
		}
	}
	if !creatorListed {
		return "", nil, false, fmt.Errorf("messenger: key distribution drops the creator %s from the membership", creatorPeerID)
	}
	if kd.Epoch < currentEpoch {
		// Stale distribution (e.g. a delayed pre-rotation copy): ignore.
		return gidHex, nil, false, nil
	}

	// Synchronize the membership list to the advertised one.
	for _, mem := range kd.Members {
		if err := m.upsertMemberContact(ctx, tx, mem); err != nil {
			return "", nil, false, err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO conversation_members (conversation_id, peer_id) VALUES (?, ?)`,
			convID, mem.PeerID); err != nil {
			return "", nil, false, fmt.Errorf("messenger: add dist member: %w", err)
		}
	}
	if len(kd.Members) > 0 {
		placeholders := ""
		args := make([]any, 0, len(kd.Members)+1)
		args = append(args, convID)
		for i, mem := range kd.Members {
			if i > 0 {
				placeholders += ","
			}
			placeholders += "?"
			args = append(args, mem.PeerID)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM conversation_members WHERE conversation_id = ? AND peer_id NOT IN (`+placeholders+`)`,
			args...); err != nil {
			return "", nil, false, fmt.Errorf("messenger: prune dist members: %w", err)
		}
	}

	if err := m.storeGroupKey(ctx, tx, convID, kd.Epoch, kd.GroupKey); err != nil {
		return "", nil, false, err
	}
	if kd.Epoch > currentEpoch {
		if _, err := tx.ExecContext(ctx,
			`UPDATE groups SET current_epoch = ? WHERE conversation_id = ?`, kd.Epoch, convID); err != nil {
			return "", nil, false, fmt.Errorf("messenger: apply dist epoch: %w", err)
		}
	}
	members, err = m.groupMembers(ctx, tx, convID)
	return gidHex, members, true, err
}