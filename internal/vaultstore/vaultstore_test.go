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
