// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"bytes"
	"context"
	"errors"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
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
	if a.down {
		return vault.AnchorState{}, errors.New("down")
	}
	if a.s == (vault.AnchorState{Version: from + 1, Hash: next}) {
		return a.s, nil // AlreadyThere
	}
	if a.s.Version != from || a.s.Hash != prev {
		return vault.AnchorState{}, &vault.AnchorRefusedError{Code: "anchor_mismatch"}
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

func sealed(v uint64) vault.AnchorState { return vault.AnchorState{Version: v, Hash: anchor.Moved} }

func all(t *testing.T, ms []*anchorMem, want vault.AnchorState, what string) {
	t.Helper()
	for i, m := range ms {
		if m.s != want {
			t.Fatalf("%s: member %d at %v, want %v", what, i, m.s, want)
		}
	}
}

func TestCarryAnchor(t *testing.T) {
	ctx := context.Background()

	// A fresh anchor on the new group takes the old group's state, and the
	// old group is sealed one version on.
	from, fm := group(t, st(7, 1), st(7, 1), st(7, 1))
	to, tm := group(t, st(0, 0), st(0, 0), st(0, 0))
	got, err := carryAnchor(ctx, from, to, "h")
	if err != nil || got != (Carried{Handle: "h", Version: 7}) {
		t.Fatalf("carry: %v %v", got, err)
	}
	all(t, tm, st(7, 1), "new group")
	all(t, fm, sealed(8), "old group")
	// Again: our own seal beside the carried state converges.
	if got, err := carryAnchor(ctx, from, to, "h"); err != nil || got.Version != 7 {
		t.Fatalf("second carry: %v %v", got, err)
	}
	all(t, fm, sealed(8), "old group after the second carry")

	// A stop between the sync and the seal: the retry seals and converges.
	from, fm = group(t, st(5, 3), st(5, 3), st(5, 3))
	to, tm = group(t, st(0, 0), st(0, 0), st(0, 0))
	if _, err := vault.MigrateAnchor(ctx, from, to, "h"); err != nil {
		t.Fatal(err)
	}
	if got, err := carryAnchor(ctx, from, to, "h"); err != nil || got.Version != 5 {
		t.Fatalf("carry after a stop before the seal: %v %v", got, err)
	}
	all(t, fm, sealed(6), "old group")
	all(t, tm, st(5, 3), "new group")

	// A seal on only one member (a stop mid-seal) converges too.
	from, fm = group(t, st(5, 3), st(5, 3), st(5, 3))
	to, _ = group(t, st(5, 3), st(5, 3), st(5, 3))
	fm[0].s = sealed(6)
	if _, err := carryAnchor(ctx, from, to, "h"); err != nil {
		t.Fatalf("carry after a partial seal: %v", err)
	}
	all(t, fm, sealed(6), "old group")

	// Held pointing at a group already carried from (sealed), with a fresh
	// new group: refused, nothing written. This is the stale-group rollback.
	from, _ = group(t, sealed(8), sealed(8), sealed(8))
	to, tm = group(t, st(0, 0), st(0, 0), st(0, 0))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("sealed source: got %v, want ErrCarry", err)
	}
	all(t, tm, st(0, 0), "new group beside a sealed source")
	// Nor when the new group is at another version than the seal's.
	to, _ = group(t, st(3, 1), st(3, 1), st(3, 1))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("sealed source, new at 3: got %v, want ErrCarry", err)
	}

	// An anchor never advanced is sealed too (0 -> 1); the same old group
	// beside a fresh new group then refuses (the known limit).
	from, fm = group(t, st(0, 0), st(0, 0), st(0, 0))
	to, _ = group(t, st(0, 0), st(0, 0), st(0, 0))
	if got, err := carryAnchor(ctx, from, to, "h"); err != nil || got.Version != 0 {
		t.Fatalf("carry at 0: %v %v", got, err)
	}
	all(t, fm, sealed(1), "old group sealed at 1")
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("version-0 seal beside new 0: got %v, want ErrCarry", err)
	}

	// The old group with one member down still answers and seals by quorum.
	from, fm = group(t, st(4, 2), st(4, 2), st(3, 9))
	fm[2].down = true
	to, _ = group(t, st(0, 0), st(0, 0), st(0, 0))
	if got, err := carryAnchor(ctx, from, to, "h"); err != nil || got.Version != 4 {
		t.Fatalf("carry with one old member down: %v %v", got, err)
	}
	if fm[0].s != sealed(5) || fm[1].s != sealed(5) {
		t.Fatalf("seal on the live members: %v %v", fm[0].s, fm[1].s)
	}

	// The new group ahead of the old one is refused: never move back.
	from, fm = group(t, st(2, 1), st(2, 1), st(2, 1))
	to, _ = group(t, st(5, 1), st(5, 1), st(5, 1))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("new ahead: got %v, want ErrCarry", err)
	}
	all(t, fm, st(2, 1), "old group not sealed after a refusal")

	// The same version with another hash is refused.
	from, _ = group(t, st(3, 1), st(3, 1), st(3, 1))
	to, _ = group(t, st(3, 2), st(3, 2), st(3, 2))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("diverged: got %v, want ErrCarry", err)
	}

	// A sealed new group is refused.
	from, _ = group(t, st(3, 1), st(3, 1), st(3, 1))
	to, _ = group(t, sealed(2), sealed(2), sealed(2))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("sealed new group: got %v, want ErrCarry", err)
	}

	// An old group below its read quorum is refused, nothing written.
	from, fm = group(t, st(6, 1), st(6, 1), st(6, 1))
	fm[0].down, fm[1].down = true, true
	to, tm = group(t, st(0, 0), st(0, 0), st(0, 0))
	if _, err := carryAnchor(ctx, from, to, "h"); !errors.Is(err, ErrCarry) {
		t.Fatalf("old group down: got %v, want ErrCarry", err)
	}
	all(t, tm, st(0, 0), "new group while the old group was down")
}

type exp struct {
	k   []byte
	err error
}

func (e exp) ExportKey(context.Context, string) ([]byte, error) { return e.k, e.err }

func TestAgreedExport(t *testing.T) {
	ctx := context.Background()
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	down := exp{err: errors.New("down")}
	if got, err := agreedExport(ctx, []exporter{exp{k: k1}, exp{k: k1}, exp{k: k1}}, "h", 2); err != nil || !bytes.Equal(got, k1) {
		t.Fatalf("all agree: %v", err)
	}
	if _, err := agreedExport(ctx, []exporter{exp{k: k1}, down, exp{k: k1}}, "h", 2); err != nil {
		t.Fatalf("one down: %v", err)
	}
	if _, err := agreedExport(ctx, []exporter{exp{k: k1}, down, down}, "h", 2); !errors.Is(err, ErrCarry) {
		t.Fatalf("below quorum: %v", err)
	}
	if _, err := agreedExport(ctx, []exporter{exp{k: k1}, exp{k: k2}, exp{k: k1}}, "h", 2); !errors.Is(err, ErrCarry) {
		t.Fatalf("disagreeing members: %v", err)
	}
	if _, err := agreedExport(ctx, []exporter{exp{k: k1[:16]}, exp{k: k1[:16]}}, "h", 2); !errors.Is(err, ErrCarry) {
		t.Fatalf("short keys: %v", err)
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
