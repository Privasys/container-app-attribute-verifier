// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package issuance

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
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
	return bytes.Clone(v), nil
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
	b.m[n] = bytes.Clone(d)
	return nil
}

type memAnchor struct {
	conflict bool
	v        map[string]uint64
	h        map[string][32]byte
	fail     error
}

func (a *memAnchor) Load(n string) (uint64, [32]byte, bool, error) {
	if a.conflict {
		return 0, [32]byte{}, false, anchor.ErrConflict
	}
	v, ok := a.v[n]
	return v, a.h[n], ok, nil
}

func (a *memAnchor) Advance(n string, from uint64, prev, h [32]byte) error {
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

var key = [32]byte{1, 2, 3}

func open(t *testing.T, b *memBlobs, a *memAnchor) (*Record, error) {
	r := &Record{Name: "issuance-i1", Blobs: b, Anch: a, Key: key}
	return r, r.Load()
}

var now = time.Date(2027, 3, 4, 10, 40, 0, 0, time.UTC)

func filled(t *testing.T) (*Record, *memBlobs, *memAnchor) {
	b, a := &memBlobs{}, &memAnchor{}
	r, err := open(t, b, a)
	if err != nil {
		t.Fatal(err)
	}
	for i, at := range []time.Time{now.Add(-25 * time.Hour), now.Add(-time.Hour), now} {
		if err := r.Record("a", i+1, "https://s/0", at); err != nil {
			t.Fatal(err)
		}
	}
	r.Record("b", 4, "https://s/0", now)
	return r, b, a
}

func TestRecordCountAndReload(t *testing.T) {
	r, b, a := filled(t)
	if n, _ := r.CountSince("a", now.Add(-24*time.Hour)); n != 2 {
		t.Fatalf("count %d, want 2", n)
	}
	if a.v["issuance-i1"] != 4 {
		t.Fatalf("anchored %d entries, want 4", a.v["issuance-i1"])
	}
	r2, err := open(t, b, a)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := r2.ForSource("a")
	if len(got) != 3 || got[2].Idx != 3 {
		t.Fatalf("after reload: %+v", got)
	}
	for _, e := range got {
		if e.Hour%3600 != 0 {
			t.Fatal("a time finer than the hour was kept")
		}
	}
	for n, blob := range b.m {
		if bytes.Contains(blob, []byte("https://s/0")) {
			t.Fatalf("%s is stored in the clear", n)
		}
	}
}

func TestRecordTamperingFailsClosed(t *testing.T) {
	cases := map[string]func(b *memBlobs){
		"rewritten entry": func(b *memBlobs) { b.m["issuance-i1/2"][20] ^= 1 },
		"deleted entry":   func(b *memBlobs) { delete(b.m, "issuance-i1/3") },
		"swapped entries": func(b *memBlobs) {
			b.m["issuance-i1/1"], b.m["issuance-i1/2"] = b.m["issuance-i1/2"], b.m["issuance-i1/1"]
		},
		"truncated entry": func(b *memBlobs) { b.m["issuance-i1/4"] = b.m["issuance-i1/4"][:5] },
	}
	for name, bend := range cases {
		_, b, a := filled(t)
		bend(b)
		var alerted error
		r := &Record{Name: "issuance-i1", Blobs: b, Anch: a, Key: key, Alert: func(e error) { alerted = e }}
		if err := r.Load(); !errors.Is(err, ErrUnanchored) || alerted == nil {
			t.Errorf("%s: loaded (%v)", name, err)
			continue
		}
		if _, err := r.ForSource("a"); err == nil {
			t.Errorf("%s: revoke-by-source answered from a broken record", name)
		}
		if err := r.Record("c", 9, "https://s/0", now); err == nil {
			t.Errorf("%s: appended to a broken record", name)
		}
	}
}

// A rollback: the host serves an older, internally consistent store, but
// the vault anchors a longer chain.
func TestRecordRollbackFailsClosed(t *testing.T) {
	_, b, a := filled(t)
	old := &memBlobs{m: map[string][]byte{}}
	for k, v := range b.m {
		if k != "issuance-i1/4" {
			old.m[k] = v
		}
	}
	if _, err := open(t, old, a); !errors.Is(err, ErrUnanchored) {
		t.Fatalf("rolled-back record loaded: %v", err)
	}
	// Entries past the anchor (written, never anchored) are ignored.
	b.m["issuance-i1/5"] = []byte("junk")
	if _, err := open(t, b, a); err != nil {
		t.Fatalf("an unanchored extra entry broke the load: %v", err)
	}
	// Another key cannot read it.
	r := &Record{Name: "issuance-i1", Blobs: b, Anch: a, Key: [32]byte{9}}
	if err := r.Load(); !errors.Is(err, ErrUnanchored) {
		t.Fatalf("read under another key: %v", err)
	}
}

func TestRecordFailures(t *testing.T) {
	r, b, a := filled(t)
	b.fail = errors.New("disk full")
	if err := r.Record("a", 5, "https://s/0", now); err == nil {
		t.Fatal("an unstored entry was recorded")
	}
	if n, _ := r.CountSince("a", now.Add(-24*time.Hour)); n != 2 {
		t.Fatal("a failed store changed the count")
	}
	b.fail = nil
	a.fail = errors.New("vault down")
	if err := r.Record("a", 5, "https://s/0", now); err == nil {
		t.Fatal("an unanchored entry was recorded")
	}
	if _, err := r.CountSince("a", now); !errors.Is(err, ErrUnanchored) {
		t.Fatalf("after a failed advance: %v", err)
	}
}

// Hash-domain labels never hold a zero byte (PQC's register).
func TestChainLabelHasNoZeroByte(t *testing.T) {
	if ChainLabel == "" || bytes.IndexByte([]byte(ChainLabel), 0) >= 0 {
		t.Fatal("ChainLabel holds a zero byte")
	}
}

func TestRecordVaultConflictFailsClosed(t *testing.T) {
	_, b, a := filled(t)
	a.conflict = true
	var alerted error
	r := &Record{Name: "issuance-i1", Blobs: b, Anch: a, Key: key, Alert: func(e error) { alerted = e }}
	if err := r.Load(); !errors.Is(err, anchor.ErrConflict) || alerted == nil {
		t.Fatalf("loaded under a conflict: %v", err)
	}
}
