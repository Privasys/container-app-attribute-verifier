// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"context"
	"errors"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
)

// anchorMem is one member's anchor state, with the vault's rules for sync:
// a member only moves forward, and never to another hash at its version.
type anchorMem struct {
	s    vault.AnchorState
	down bool
}

func (a *anchorMem) ReadAnchor(context.Context, string) (vault.AnchorState, error) {
	if a.down {
		return vault.AnchorState{}, errors.New("down")
	}
	return a.s, nil
}

func (a *anchorMem) AdvanceAnchor(_ context.Context, _ string, from uint64, prev, next [32]byte) (vault.AnchorState, error) {
	if a.down || a.s.Version != from || a.s.Hash != prev {
		return vault.AnchorState{}, errors.New("refused")
	}
	a.s = vault.AnchorState{Version: from + 1, Hash: next}
	return a.s, nil
}

func (a *anchorMem) SyncAnchor(_ context.Context, _ string, s vault.AnchorState) (vault.AnchorState, error) {
	if a.down {
		return vault.AnchorState{}, errors.New("down")
	}
	switch {
	case s.Version < a.s.Version:
		return vault.AnchorState{}, &vault.AnchorRefusedError{Code: "anchor_stale_sync"}
	case s.Version == a.s.Version && s.Hash != a.s.Hash:
		return vault.AnchorState{}, &vault.AnchorRefusedError{Code: "anchor_conflict"}
	}
	a.s = s
	return a.s, nil
}

func group(t *testing.T, states ...vault.AnchorState) (*vault.AnchorQuorum, []*anchorMem) {
	t.Helper()
	mems := make([]*anchorMem, len(states))
	ms := make([]vault.AnchorMember, len(states))
	for i, s := range states {
		mems[i] = &anchorMem{s: s}
		ms[i] = mems[i]
	}
	q, err := vault.NewAnchorQuorum(len(states), ms)
	if err != nil {
		t.Fatal(err)
	}
	return q, mems
}

func st(v uint64, b byte) vault.AnchorState {
	var h [32]byte
	if v > 0 {
		h[0] = b
	}
	return vault.AnchorState{Version: v, Hash: h}
}

func TestCarryAnchor(t *testing.T) {
	ctx := context.Background()

	// A fresh anchor on the new group takes the old group's state.
	from, _ := group(t, st(7, 1), st(7, 1), st(7, 1))
	to, tm := group(t, st(0, 0), st(0, 0), st(0, 0))
	got, err := carryAnchor(ctx, from, to, "h")
	if err != nil || got != st(7, 1) {
		t.Fatalf("carry: %v %v", got, err)
	}
	for i, m := range tm {
		if m.s != st(7, 1) {
			t.Fatalf("new member %d at %v", i, m.s)
		}
	}
	// Again: already there, nothing to do.
	if got, err := carryAnchor(ctx, from, to, "h"); err != nil || got != st(7, 1) {
		t.Fatalf("second carry: %v %v", got, err)
	}

	// The old group with one member behind still answers by quorum.
	from, fm := group(t, st(4, 2), st(4, 2), st(3, 9))
	fm[2].down = true
	to, _ = group(t, st(0, 0), st(0, 0), st(0, 0))
	if got, err := carryAnchor(ctx, from, to, "h"); err != nil || got != st(4, 2) {
		t.Fatalf("carry with one old member down: %v %v", got, err)
	}

	// The new group ahead of the old one is refused: never move back.
	from, _ = group(t, st(2, 1), st(2, 1), st(2, 1))
	to, _ = group(t, st(5, 1), st(5, 1), st(5, 1))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("new ahead: got %v, want ErrCarry", err)
	}

	// The same version with another hash is refused.
	from, _ = group(t, st(3, 1), st(3, 1), st(3, 1))
	to, _ = group(t, st(3, 2), st(3, 2), st(3, 2))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("diverged: got %v, want ErrCarry", err)
	}

	// An old group below its read quorum is refused, nothing written.
	from, fm = group(t, st(6, 1), st(6, 1), st(6, 1))
	fm[0].down, fm[1].down = true, true
	to, tm = group(t, st(0, 0), st(0, 0), st(0, 0))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("old group down: got %v, want ErrCarry", err)
	}
	for i, m := range tm {
		if m.s != st(0, 0) {
			t.Fatalf("new member %d written while the old group was down: %v", i, m.s)
		}
	}
}

func TestSameF5(t *testing.T) {
	a := func(msg []byte) ([]byte, error) { return append([]byte("k1:"), msg...), nil }
	b := func(msg []byte) ([]byte, error) { return append([]byte("k2:"), msg...), nil }
	bad := func([]byte) ([]byte, error) { return nil, errors.New("down") }
	if err := sameF5(a, a); err != nil {
		t.Fatalf("same key: %v", err)
	}
	if err := sameF5(a, b); !errors.Is(err, ErrCarry) {
		t.Fatalf("another key: got %v, want ErrCarry", err)
	}
	if err := sameF5(bad, a); !errors.Is(err, ErrCarry) {
		t.Fatalf("old down: got %v, want ErrCarry", err)
	}
	if err := sameF5(a, bad); !errors.Is(err, ErrCarry) {
		t.Fatalf("new down: got %v, want ErrCarry", err)
	}
}

func TestParseGroupRecord(t *testing.T) {
	if r, err := ParseGroupRecord(nil); r != nil || err != nil {
		t.Fatalf("no record: %v %v", r, err)
	}
	r, err := ParseGroupRecord([]byte(`{"id":"g1","mrenclave":"ab","endpoints":["a:1","b:2","c:3"]}`))
	if err != nil || r.ID != "g1" || len(r.Endpoints) != 3 {
		t.Fatalf("record: %v %v", r, err)
	}
	for _, bad := range []string{
		`{"id":"g1","mrenclave":"ab","endpoints":["a:1"]}`,
		`{"id":"","mrenclave":"ab","endpoints":["a:1","b:2"]}`,
		`{"id":"g1","mrenclave":"ab","endpoints":["a:1","b:2"],"extra":1}`,
		`not json`,
	} {
		if _, err := ParseGroupRecord([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	g := Grant{}
	g.Constellation.ID, g.Constellation.MRENCLAVE, g.Constellation.Endpoints = "g2", "AB", []string{"x:1", "y:2"}
	if rec := recordOf(g); rec.MRENCLAVE != "ab" || rec.ID != "g2" {
		t.Fatalf("recordOf: %+v", rec)
	}
}
