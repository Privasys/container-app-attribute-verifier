// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package statuslist

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// Blobs is replicated storage outside the enclave. Integrity does not come
// from it: every state is checked against the vault anchor.
type Blobs interface {
	Get(name string) ([]byte, error) // os.ErrNotExist (wrapped) when absent
	Put(name string, data []byte) error
}

// Anchor keeps the latest (version, hash) of a state in the vault, where
// the host cannot roll it back.
type Anchor interface {
	// Load returns the anchored version and hash; ok is false when nothing
	// was ever anchored under name.
	Load(name string) (version uint64, hash [32]byte, ok bool, err error)
	// Advance moves name from version from to from+1 with hash, and fails
	// if the anchored version is not from (compare and set).
	Advance(name string, from uint64, hash [32]byte) error
}

// RevocationLog takes one receipt-log leaf per revocation.
type RevocationLog interface {
	Append(digest [32]byte) (int64, error)
}

// RevokeLabel separates revocation leaves from credential leaves.
const RevokeLabel = "privasys-status-revoke-v1"

// RevocationLeaf is SHA-256(RevokeLabel || 0x00 || uri || 0x00 || idx as 8
// bytes big-endian) (F5 section 7): it names no app or user, so an
// un-revoke would show against the log.
func RevocationLeaf(uri string, idx int) [32]byte {
	h := sha256.New()
	h.Write([]byte(RevokeLabel))
	h.Write([]byte{0})
	h.Write([]byte(uri))
	h.Write([]byte{0})
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(idx))
	h.Write(b[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ErrUnanchored stops every write and every token while the state in
// memory is not the anchored one.
var ErrUnanchored = errors.New("statuslist: the state does not match its vault anchor")

// Manager holds one instance's status lists (F5 section 7): versioned,
// monotonic, anchored. Every change writes state n+1, appends the
// revocation leaf if any, advances the anchor, and only then takes effect
// and returns. Each instance has its own Name and its own list URIs, so two
// instances never write the same state.
type Manager struct {
	Name  string // the anchor name and blob prefix, e.g. "status-<log id>"
	Base  string // list URIs are Base + "/" + n, https
	Blobs Blobs
	Anch  Anchor
	Log   RevocationLog
	// Alert is told when the state stops matching its anchor.
	Alert func(error)

	mu      sync.Mutex
	version uint64
	hash    [32]byte
	lists   []*List
	broken  error
}

type state struct {
	Version uint64            `json:"version"`
	Lists   []json.RawMessage `json:"lists"`
}

func (m *Manager) blobName(v uint64) string { return m.Name + "/" + strconv.FormatUint(v, 10) }

func encodeState(v uint64, lists []*List) ([]byte, [32]byte, error) {
	s := state{Version: v}
	for _, l := range lists {
		raw, err := l.MarshalState()
		if err != nil {
			return nil, [32]byte{}, err
		}
		s.Lists = append(s.Lists, raw)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return raw, sha256.Sum256(raw), nil
}

// Load takes exactly the anchored version. A newer unanchored version in
// the store is ignored: its change was never acknowledged, and its caller
// retries. With nothing anchored, an empty first list is written and
// anchored as version 1.
func (m *Manager) Load() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !strings.HasPrefix(m.Base, "https://") || m.Name == "" || strings.ContainsRune(m.Name, 0) {
		return errors.New("statuslist: manager needs a name and an https base")
	}
	v, h, ok, err := m.Anch.Load(m.Name)
	if err != nil {
		return err
	}
	if !ok {
		first, err := New(m.Base + "/0")
		if err != nil {
			return err
		}
		return m.commit(0, [32]byte{}, []*List{first})
	}
	raw, err := m.Blobs.Get(m.blobName(v))
	if err != nil {
		return m.fail(fmt.Errorf("%w: version %d is missing: %v", ErrUnanchored, v, err))
	}
	if sha256.Sum256(raw) != h {
		return m.fail(fmt.Errorf("%w: version %d has another hash", ErrUnanchored, v))
	}
	var s state
	if err := json.Unmarshal(raw, &s); err != nil || s.Version != v || len(s.Lists) == 0 {
		return m.fail(fmt.Errorf("%w: version %d does not parse", ErrUnanchored, v))
	}
	lists := make([]*List, len(s.Lists))
	for i, r := range s.Lists {
		if lists[i], err = UnmarshalState(r); err != nil {
			return m.fail(fmt.Errorf("%w: %v", ErrUnanchored, err))
		}
		if lists[i].URI() != m.Base+"/"+strconv.Itoa(i) {
			return m.fail(fmt.Errorf("%w: list %d has another uri", ErrUnanchored, i))
		}
	}
	m.version, m.hash, m.lists, m.broken = v, h, lists, nil
	return nil
}

func (m *Manager) fail(err error) error {
	m.broken = err
	if m.Alert != nil {
		m.Alert(err)
	}
	return err
}

// commit writes next as version from+1, advances the anchor from `from`,
// and swaps it in. The caller holds mu.
func (m *Manager) commit(from uint64, leaf [32]byte, next []*List) error {
	if err := monotonic(m.lists, next); err != nil {
		return err
	}
	v := from + 1
	raw, h, err := encodeState(v, next)
	if err != nil {
		return err
	}
	if err := m.Blobs.Put(m.blobName(v), raw); err != nil {
		return fmt.Errorf("statuslist: store: %w", err)
	}
	if leaf != ([32]byte{}) {
		if _, err := m.Log.Append(leaf); err != nil {
			return fmt.Errorf("statuslist: receipt log: %w", err)
		}
	}
	if err := m.Anch.Advance(m.Name, from, h); err != nil {
		// Someone else advanced the anchor, or the vault refused: what is
		// in memory may no longer be the anchored state.
		return m.fail(fmt.Errorf("%w: advance %d: %v", ErrUnanchored, from, err))
	}
	m.version, m.hash, m.lists = v, h, next
	return nil
}

// monotonic refuses a next state that drops a list, changes a uri, or
// clears a used or revoked bit, whatever the anchor says.
func monotonic(cur, next []*List) error {
	if len(next) < len(cur) {
		return errors.New("statuslist: a list was dropped")
	}
	for i, c := range cur {
		n := next[i]
		if n.uri != c.uri {
			return errors.New("statuslist: a list changed uri")
		}
		for j := range c.used {
			if c.used[j]&^n.used[j] != 0 || c.revoked[j]&^n.revoked[j] != 0 {
				return errors.New("statuslist: a used or revoked bit was cleared")
			}
		}
	}
	return nil
}

func cloneLists(ls []*List) []*List {
	out := make([]*List, len(ls))
	for i, l := range ls {
		l.mu.Lock()
		out[i] = &List{uri: l.uri, used: bytes.Clone(l.used), revoked: bytes.Clone(l.revoked), nUsed: l.nUsed}
		l.mu.Unlock()
	}
	return out
}

func (m *Manager) ready() error {
	if m.broken != nil {
		return m.broken
	}
	if m.lists == nil {
		return errors.New("statuslist: not loaded")
	}
	return nil
}

// Allocate draws an index from the open (last) list, opening a new list
// when it is half used, and returns once the allocation is anchored.
func (m *Manager) Allocate() (int, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(); err != nil {
		return 0, "", err
	}
	next := cloneLists(m.lists)
	open := next[len(next)-1]
	idx, err := open.Allocate()
	if errors.Is(err, ErrFull) {
		if open, err = New(m.Base + "/" + strconv.Itoa(len(next))); err != nil {
			return 0, "", err
		}
		next = append(next, open)
		idx, err = open.Allocate()
	}
	if err != nil {
		return 0, "", err
	}
	if err := m.commit(m.version, [32]byte{}, next); err != nil {
		return 0, "", err
	}
	return idx, open.uri, nil
}

// Revoke marks an allocated index invalid, appends its revocation leaf,
// and returns once anchored. Revoking an index twice is not an error.
func (m *Manager) Revoke(idx int, uri string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(); err != nil {
		return err
	}
	next := cloneLists(m.lists)
	var l *List
	for _, c := range next {
		if c.uri == uri {
			l = c
		}
	}
	if l == nil {
		return errors.New("statuslist: no such list")
	}
	if idx >= 0 && idx < Size && bit(l.revoked, idx) {
		return nil
	}
	if err := l.Revoke(idx); err != nil {
		return err
	}
	return m.commit(m.version, RevocationLeaf(uri, idx), next)
}

// Tokens signs every list, after checking the vault still anchors the
// state in memory: a list is never signed from unanchored state.
func (m *Manager) Tokens(s jose.RawSigner, now time.Time) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(); err != nil {
		return nil, err
	}
	v, h, ok, err := m.Anch.Load(m.Name)
	if err != nil {
		return nil, err
	}
	if !ok || v != m.version || h != m.hash {
		return nil, m.fail(fmt.Errorf("%w: anchored %d, held %d", ErrUnanchored, v, m.version))
	}
	out := make(map[string]string, len(m.lists))
	for _, l := range m.lists {
		t, err := l.Token(s, now)
		if err != nil {
			return nil, err
		}
		out[l.uri] = t
	}
	return out, nil
}
