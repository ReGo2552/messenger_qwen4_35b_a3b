package ratchet

import "sync"

// SkippedKeys stores the message keys skipped while opening out-of-order
// messages. Keys are identified by the remote ratchet public key of their
// chain and the message number, and are deleted immediately after use. The
// messenger implements this over the skipped_keys table inside the same
// transaction as the ratchet state update; tests use InMemorySkippedKeys.
type SkippedKeys interface {
	// Lookup returns the message key stored for (dhPub, msgNum), if any.
	Lookup(dhPub []byte, msgNum uint32) ([]byte, bool, error)
	// Store saves a message key. Storing an already present key is a no-op.
	Store(dhPub []byte, msgNum uint32, key []byte) error
	// Delete removes a message key that has just been used.
	Delete(dhPub []byte, msgNum uint32) error
}

type skipKeyID struct {
	dhPub string
	num   uint32
}

// InMemorySkippedKeys is a goroutine-safe in-memory SkippedKeys
// implementation for tests and non-persistent use.
type InMemorySkippedKeys struct {
	mu   sync.Mutex
	keys map[skipKeyID][]byte
}

// NewInMemorySkippedKeys creates an empty in-memory store.
func NewInMemorySkippedKeys() *InMemorySkippedKeys {
	return &InMemorySkippedKeys{keys: map[skipKeyID][]byte{}}
}

// Lookup implements SkippedKeys.
func (m *InMemorySkippedKeys) Lookup(dhPub []byte, msgNum uint32) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[skipKeyID{dhPub: string(dhPub), num: msgNum}]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), k...), true, nil
}

// Store implements SkippedKeys.
func (m *InMemorySkippedKeys) Store(dhPub []byte, msgNum uint32, key []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := skipKeyID{dhPub: string(dhPub), num: msgNum}
	if _, exists := m.keys[id]; exists {
		return nil
	}
	m.keys[id] = append([]byte(nil), key...)
	return nil
}

// Delete implements SkippedKeys.
func (m *InMemorySkippedKeys) Delete(dhPub []byte, msgNum uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.keys, skipKeyID{dhPub: string(dhPub), num: msgNum})
	return nil
}

// Len returns the number of stored keys (test helper).
func (m *InMemorySkippedKeys) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.keys)
}

// skipSave is a message key that Open derived and will persist only after
// the whole operation succeeds, so a failed decryption never leaves
// half-written state behind.
type skipSave struct {
	dhPub []byte
	num   uint32
	key   []byte
}

type skipSaves struct {
	list []skipSave
}

func (c *skipSaves) add(dhPub []byte, num uint32, key []byte) {
	c.list = append(c.list, skipSave{
		dhPub: append([]byte(nil), dhPub...),
		num:   num,
		key:   append([]byte(nil), key...),
	})
}

func (c *skipSaves) apply(sk SkippedKeys) error {
	for _, s := range c.list {
		if err := sk.Store(s.dhPub, s.num, s.key); err != nil {
			return err
		}
	}
	return nil
}
