// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultstore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
)

type macMember struct {
	key   []byte
	err   error
	short bool
	calls int
}

func (m *macMember) Mac(_ context.Context, handle string, msg []byte) ([]byte, error) {
	m.calls++
	if m.err != nil {
		return nil, m.err
	}
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(handle))
	h.Write(msg)
	out := h.Sum(nil)
	if m.short {
		out = out[:16]
	}
	return out, nil
}

func TestAgreeingMac(t *testing.T) {
	good := []byte("the derivation key")
	down := errors.New("unreachable")

	a, b := &macMember{key: good}, &macMember{key: good}
	mac, err := AgreeingMac([]MacMember{a, b}, "h")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := mac([]byte("x")); err != nil || len(out) != 32 {
		t.Fatalf("two agreeing members: %v", err)
	}

	// A failing member is skipped and a third one asked.
	c := &macMember{key: good}
	mac, _ = AgreeingMac([]MacMember{&macMember{err: down}, a, c}, "h")
	if _, err := mac([]byte("x")); err != nil {
		t.Fatalf("one member down: %v", err)
	}

	// A wrong length counts as a failure, not as an answer.
	mac, _ = AgreeingMac([]MacMember{&macMember{key: good, short: true}, a, c}, "h")
	if _, err := mac([]byte("x")); err != nil {
		t.Fatalf("one short answer: %v", err)
	}

	// One answer only: refused.
	mac, _ = AgreeingMac([]MacMember{a, &macMember{err: down}, &macMember{err: down}}, "h")
	if _, err := mac([]byte("x")); err == nil || errors.Is(err, ErrMacDisagree) {
		t.Fatalf("a single answer accepted or misreported: %v", err)
	}

	// A disagreement stops at once: the third member, which would agree
	// with the first, is never asked, and no key bytes are in the error.
	wrong := &macMember{key: []byte("another key")}
	third := &macMember{key: good}
	mac, _ = AgreeingMac([]MacMember{a, wrong, third}, "h")
	_, err = mac([]byte("x"))
	if !errors.Is(err, ErrMacDisagree) || third.calls != 0 {
		t.Fatalf("disagreement: %v, third asked %d times", err, third.calls)
	}
	if !strings.Contains(err.Error(), "members 0 and 1") {
		t.Fatalf("disagreement does not name the members: %v", err)
	}

	if _, err := AgreeingMac([]MacMember{a}, "h"); err == nil {
		t.Fatal("one member accepted")
	}
	if _, err := AgreeingMac([]MacMember{a, b}, ""); err == nil {
		t.Fatal("empty handle accepted")
	}
}

type quorum struct {
	v       uint64
	h       [32]byte
	ok      bool
	err     error
	handles []string
}

func (q *quorum) AnchorLoad(_ context.Context, handle string) (uint64, [32]byte, bool, error) {
	q.handles = append(q.handles, handle)
	return q.v, q.h, q.ok, q.err
}

func (q *quorum) AnchorAdvance(_ context.Context, handle string, from uint64, prev, next [32]byte) error {
	q.handles = append(q.handles, handle)
	if q.err != nil {
		return q.err
	}
	if from != q.v || prev != q.h {
		return ErrQuorumMismatch
	}
	q.v, q.h, q.ok = from+1, next, true
	return nil
}

const appID = "304e0fe62f80473aa8c768916de8db65"

func TestAnchorRoundTrip(t *testing.T) {
	q := &quorum{}
	a, err := NewAnchor(q, appID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := a.Load("status-ab12"); err != nil || ok {
		t.Fatalf("fresh anchor: ok %v, %v", ok, err)
	}
	if err := a.Advance("status-ab12", 0, [32]byte{}, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	v, h, ok, err := a.Load("status-ab12")
	if err != nil || !ok || v != 1 || h != ([32]byte{1}) {
		t.Fatalf("after advance: %d %x %v %v", v, h, ok, err)
	}
	if err := anchor.AdvanceWithRetry(a, "status-ab12", 0, [32]byte{}, [32]byte{2}); !errors.Is(err, anchor.ErrMismatch) {
		t.Fatalf("stale advance: %v", err)
	}
	want := "apps.privasys.org/" + appID + "/anchors/status-ab12"
	for _, h := range q.handles {
		if h != want {
			t.Fatalf("handle %q, want %q", h, want)
		}
	}
}

func TestAnchorErrorsFailClosed(t *testing.T) {
	for _, tc := range []struct {
		err      error
		conflict bool
		unsynced bool
		mismatch bool
	}{
		{ErrQuorumConflict, true, false, false},
		{ErrQuorumUnsynced, true, true, false},
		{ErrQuorumMismatch, false, false, true},
	} {
		a, _ := NewAnchor(&quorum{err: tc.err}, appID)
		_, _, _, err := a.Load("issuance-ab12")
		if errors.Is(err, anchor.ErrConflict) != tc.conflict || errors.Is(err, anchor.ErrUnsynced) != tc.unsynced ||
			errors.Is(err, anchor.ErrMismatch) != tc.mismatch {
			t.Fatalf("%v mapped to %v", tc.err, err)
		}
	}
	// An unsynced quorum is never retried as if transient.
	q := &quorum{err: ErrQuorumUnsynced}
	a, _ := NewAnchor(q, appID)
	if err := anchor.AdvanceWithRetry(a, "receipts-ab12", 0, [32]byte{}, [32]byte{1}); !errors.Is(err, anchor.ErrUnsynced) || len(q.handles) != 1 {
		t.Fatalf("unsynced advance: %v after %d calls", err, len(q.handles))
	}
	// A vault answer that contradicts itself is a conflict.
	for _, q := range []*quorum{{v: 3, ok: false}, {h: [32]byte{1}, ok: false}, {v: 0, ok: true}} {
		a, _ := NewAnchor(q, appID)
		if _, _, _, err := a.Load("status-ab12"); !errors.Is(err, anchor.ErrConflict) {
			t.Fatalf("contradictory answer %+v: %v", q, err)
		}
	}
}

func TestAnchorRefusals(t *testing.T) {
	for _, id := range []string{"", "304E0FE62F80473AA8C768916DE8DB65", "304e0fe6-2f80-473a-a8c7-68916de8db65", appID + "00"} {
		if _, err := NewAnchor(&quorum{}, id); err == nil {
			t.Fatalf("app id %q accepted", id)
		}
	}
	if _, err := NewAnchor(nil, appID); err == nil {
		t.Fatal("nil quorum accepted")
	}
	q := &quorum{}
	a, _ := NewAnchor(q, appID)
	for _, n := range []string{"", "../keys/x", "Status", "a/b", "-x", strings.Repeat("a", 65)} {
		if _, _, _, err := a.Load(n); err == nil {
			t.Fatalf("name %q accepted", n)
		}
	}
	if len(q.handles) != 0 {
		t.Fatal("a bad name reached the vault")
	}
	if err := a.Advance("status-ab12", 0, [32]byte{9}, [32]byte{1}); !errors.Is(err, anchor.ErrMismatch) || len(q.handles) != 0 {
		t.Fatalf("first advance from a non-zero hash: %v", err)
	}
	if err := a.Advance("status-ab12", ^uint64(0), [32]byte{}, [32]byte{1}); err == nil {
		t.Fatal("version overflow accepted")
	}
}

// A sealed anchor (carried to another vault group) gives no state and takes
// no advance: every user of the anchors (issuance, status, receipts) reads
// and writes through here.
func TestAnchorSealedRefused(t *testing.T) {
	q := &quorum{v: 8, h: anchor.Moved, ok: true}
	a, _ := NewAnchor(q, appID)
	if _, _, _, err := a.Load("issuance-ab12"); !errors.Is(err, anchor.ErrConflict) || !errors.Is(err, anchor.ErrMoved) {
		t.Fatalf("sealed load: %v", err)
	}
	if err := anchor.AdvanceWithRetry(a, "issuance-ab12", 8, anchor.Moved, [32]byte{1}); !errors.Is(err, anchor.ErrMoved) || q.v != 8 {
		t.Fatalf("advance from a seal: %v (now at %d)", err, q.v)
	}
	q = &quorum{v: 3, h: [32]byte{7}, ok: true}
	a, _ = NewAnchor(q, appID)
	if err := a.Advance("status-ab12", 3, [32]byte{7}, anchor.Moved); !errors.Is(err, anchor.ErrMoved) || q.v != 3 {
		t.Fatalf("normal use sealing: %v (now at %d)", err, q.v)
	}
	if len(q.handles) != 0 {
		t.Fatal("a seal reached the vault through normal use")
	}
}
