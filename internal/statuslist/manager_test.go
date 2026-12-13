// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package statuslist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"os"
	"sync"
	"testing"
	"time"
)

type memBlobs struct {
	mu   sync.Mutex
	m    map[string][]byte
	fail error
}

func (b *memBlobs) Get(n string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.m[n]
	if !ok {
		return nil, fmt.Errorf("%s: %w", n, os.ErrNotExist)
	}
	return append([]byte(nil), v...), nil
}

func (b *memBlobs) Put(n string, d []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail != nil {
		return b.fail
	}
	if b.m == nil {
		b.m = map[string][]byte{}
	}
	b.m[n] = append([]byte(nil), d...)
	return nil
}

type memAnchor struct {
	conflict bool
	mu       sync.Mutex
	v        map[string]uint64
	h        map[string][32]byte
	fail     error
}

func (a *memAnchor) Load(n string) (uint64, [32]byte, bool, error) {
	if a.conflict {
		return 0, [32]byte{}, false, anchor.ErrConflict
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.v[n]
	return v, a.h[n], ok, nil
}

func (a *memAnchor) Advance(n string, from uint64, prev, h [32]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return a.fail
	}
	if a.v == nil {
		a.v, a.h = map[string]uint64{}, map[string][32]byte{}
	}
	if a.v[n] == from+1 && a.h[n] == h {
		return nil // idempotent retry
	}
	if a.v[n] != from || a.h[n] != prev {
		return anchor.ErrMismatch
	}
	a.v[n], a.h[n] = from+1, h
	return nil
}

type memLog struct{ leaves [][32]byte }

func (l *memLog) Append(d [32]byte) (int64, error) {
	l.leaves = append(l.leaves, d)
	return int64(len(l.leaves) - 1), nil
}

func newManager(t *testing.T) (*Manager, *memBlobs, *memAnchor, *memLog) {
	b, a, l := &memBlobs{}, &memAnchor{}, &memLog{}
	m := &Manager{Name: "status-i1", Base: "https://status.test/i1", Blobs: b, Anch: a, Log: l}
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	return m, b, a, l
}

func reload(t *testing.T, m *Manager) *Manager {
	n := &Manager{Name: m.Name, Base: m.Base, Blobs: m.Blobs, Anch: m.Anch, Log: m.Log}
	if err := n.Load(); err != nil {
		t.Fatal(err)
	}
	return n
}

func testSigner() es {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return es{k}
}

func TestRevocationLeafVector(t *testing.T) {
	// SHA-256("privasys-status-revoke-v1" 00 "https://s/0" 00 00..002a), by openssl.
	got := RevocationLeaf("https://s/0", 42)
	if hex.EncodeToString(got[:]) != revokeVector {
		t.Fatalf("leaf %x", got)
	}
}

func TestAllocateRevokeAreAnchoredAndSurviveReload(t *testing.T) {
	m, _, a, l := newManager(t)
	idx, uri, err := m.Allocate()
	if err != nil || uri != "https://status.test/i1/0" {
		t.Fatal(idx, uri, err)
	}
	if a.v["status-i1"] != 2 {
		t.Fatalf("anchored version %d, want 2 (empty state, then one allocation)", a.v["status-i1"])
	}
	if err := m.Revoke(idx, uri); err != nil {
		t.Fatal(err)
	}
	if len(l.leaves) != 1 || l.leaves[0] != RevocationLeaf(uri, idx) {
		t.Fatal("the revocation is not in the receipt log")
	}
	if err := m.Revoke(idx, uri); err != nil || len(l.leaves) != 1 {
		t.Fatalf("a second revoke: %v, %d leaves", err, len(l.leaves))
	}
	n := reload(t, m)
	if !bit(n.lists[0].revoked, idx) || !bit(n.lists[0].used, idx) {
		t.Fatal("the revocation did not survive a reload")
	}
	if _, err := n.Tokens(testSigner(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke(5, "https://status.test/i1/9"); err == nil {
		t.Fatal("revoke on an unknown list")
	}
}

// A newer version the host wrote but the vault never anchored is ignored.
func TestNewerUnanchoredVersionIgnored(t *testing.T) {
	m, b, a, _ := newManager(t)
	idx, uri, _ := m.Allocate()
	a.fail = errors.New("vault down")
	if err := m.Revoke(idx, uri); err == nil {
		t.Fatal("a revoke the vault refused was acknowledged")
	}
	if _, ok := b.m["status-i1/3"]; !ok {
		t.Fatal("test setup: version 3 should be in the store")
	}
	a.fail = nil
	n := reload(t, m)
	if n.version != 2 || bit(n.lists[0].revoked, idx) {
		t.Fatal("an unanchored version was taken")
	}
	// The manager that saw the vault refuse stops until reloaded.
	if _, _, err := m.Allocate(); !errors.Is(err, ErrUnanchored) {
		t.Fatalf("after a failed advance: %v", err)
	}
}

func TestTamperedStoreFailsClosed(t *testing.T) {
	m, b, _, _ := newManager(t)
	m.Allocate()
	var alerted error
	b.m["status-i1/2"][10] ^= 1
	n := &Manager{Name: m.Name, Base: m.Base, Blobs: b, Anch: m.Anch, Log: m.Log, Alert: func(e error) { alerted = e }}
	if err := n.Load(); !errors.Is(err, ErrUnanchored) || alerted == nil {
		t.Fatalf("tampered state loaded: %v (alert %v)", err, alerted)
	}
	if _, err := n.Tokens(testSigner(), time.Now()); err == nil {
		t.Fatal("tokens signed from tampered state")
	}
	delete(b.m, "status-i1/2")
	if err := (&Manager{Name: m.Name, Base: m.Base, Blobs: b, Anch: m.Anch, Log: m.Log}).Load(); !errors.Is(err, ErrUnanchored) {
		t.Fatalf("missing state loaded: %v", err)
	}
}

func TestTokensRefuseWhenAnchorMoved(t *testing.T) {
	m, _, _, _ := newManager(t)
	other := reload(t, m)
	if _, _, err := other.Allocate(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Tokens(testSigner(), time.Now()); !errors.Is(err, ErrUnanchored) {
		t.Fatalf("tokens from a state the vault no longer anchors: %v", err)
	}
}

func TestMonotonic(t *testing.T) {
	a, _ := New("https://s/0")
	i, _ := a.Allocate()
	b := cloneLists([]*List{a})
	b[0].used[i/8] &^= 1 << (i % 8)
	if err := monotonic([]*List{a}, b); err == nil {
		t.Fatal("a cleared used bit accepted")
	}
	a.Revoke(i)
	c := cloneLists([]*List{a})
	c[0].revoked[i/8] = 0
	if err := monotonic([]*List{a}, c); err == nil {
		t.Fatal("a cleared revoked bit accepted")
	}
	if err := monotonic([]*List{a}, nil); err == nil {
		t.Fatal("a dropped list accepted")
	}
	d := cloneLists([]*List{a})
	d[0].uri = "https://s/x"
	if err := monotonic([]*List{a}, d); err == nil {
		t.Fatal("a changed uri accepted")
	}
}

func TestStoreFailureLeavesStateUnchanged(t *testing.T) {
	m, b, _, _ := newManager(t)
	b.fail = errors.New("disk full")
	if _, _, err := m.Allocate(); err == nil {
		t.Fatal("an allocation that was not stored was returned")
	}
	if m.lists[0].nUsed != 0 || m.version != 1 {
		t.Fatal("memory changed although the store refused")
	}
	b.fail = nil
	if _, _, err := m.Allocate(); err != nil {
		t.Fatalf("after the store recovered: %v", err)
	}
}

func TestNewListWhenHalfUsed(t *testing.T) {
	m, _, _, _ := newManager(t)
	m.lists[0].nUsed = Size / 2
	_, uri, err := m.Allocate()
	if err != nil || uri != "https://status.test/i1/1" || len(m.lists) != 2 {
		t.Fatalf("rollover: %s %v (%d lists)", uri, err, len(m.lists))
	}
}

const revokeVector = "090a4c7393a95bf62a14dd516a96bbd204add753763ec521ce9485b4a09ef4dd"

// Hash-domain labels never hold a zero byte (PQC's register); a list uri
// cannot either, which keeps the revocation leaf unambiguous.
func TestRevokeLabelAndURIsHaveNoZeroByte(t *testing.T) {
	for _, s := range []string{RevokeLabel} {
		for i := 0; i < len(s); i++ {
			if s[i] == 0 {
				t.Fatal("RevokeLabel holds a zero byte")
			}
		}
	}
	if (&Manager{Name: "n", Base: "https://s/a\x00b", Blobs: &memBlobs{}, Anch: &memAnchor{}, Log: &memLog{}}).Load() == nil {
		t.Fatal("a base with a zero byte accepted")
	}
}

// A vault whose members disagree stops the manager, with an alert.
func TestVaultConflictFailsClosed(t *testing.T) {
	m, _, a, _ := newManager(t)
	var alerted error
	m.Alert = func(e error) { alerted = e }
	a.conflict = true
	if _, err := m.Tokens(testSigner(), time.Now()); !errors.Is(err, anchor.ErrConflict) || alerted == nil {
		t.Fatalf("tokens under a conflict: %v (alert %v)", err, alerted)
	}
	if _, _, err := m.Allocate(); err == nil {
		t.Fatal("allocated under a conflict")
	}
	n := &Manager{Name: m.Name, Base: m.Base, Blobs: m.Blobs, Anch: a, Log: m.Log}
	if err := n.Load(); !errors.Is(err, anchor.ErrConflict) {
		t.Fatalf("loaded under a conflict: %v", err)
	}
}

func TestDevListsAreMarked(t *testing.T) {
	m, _, _, _ := newManager(t)
	s := testSigner()
	for _, dev := range []bool{false, true} {
		m.Dev = dev
		toks, err := m.Tokens(s, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, tok := range toks {
			p, err := jose.Parse(tok)
			if err != nil {
				t.Fatal(err)
			}
			var pl Payload
			if err := p.Claims(&pl); err != nil || pl.Dev != dev {
				t.Fatalf("dev %v: payload dev %v (%v)", dev, pl.Dev, err)
			}
		}
	}
}
