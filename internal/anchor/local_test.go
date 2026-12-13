// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package anchor

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/mod/sumdb/tlog"
)

// In a production build there is no local anchor at all; in a devkeys
// build it behaves like the vault anchor, minus rollback protection.
func TestLocal(t *testing.T) {
	a, b, err := Local(t.TempDir())
	if !LocalAvailable {
		if err == nil {
			t.Fatal("a production build has a local anchor")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := a.Load("status-x"); ok || err != nil {
		t.Fatal("a fresh anchor is not empty")
	}
	h1, h2 := [32]byte{1}, [32]byte{2}
	if err := a.Advance("status-x", 0, [32]byte{}, h1); err != nil {
		t.Fatal(err)
	}
	if err := a.Advance("status-x", 0, [32]byte{}, h1); err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
	if err := a.Advance("status-x", 0, [32]byte{}, h2); !errors.Is(err, ErrMismatch) {
		t.Fatalf("a different hash at the same step: %v", err)
	}
	if err := a.Advance("status-x", 1, h2, h2); !errors.Is(err, ErrMismatch) {
		t.Fatalf("a wrong prev hash: %v", err)
	}
	if v, h, ok, _ := a.Load("status-x"); !ok || v != 1 || h != h1 {
		t.Fatalf("load: %d %x %v", v, h, ok)
	}
	if err := b.Put("status-x/1", []byte("state")); err != nil {
		t.Fatal(err)
	}
	if got, err := b.Get("status-x/1"); err != nil || string(got) != "state" {
		t.Fatal(got, err)
	}
	if _, err := b.Get("status-x/2"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing blob: %v", err)
	}
	for _, bad := range []string{"../x", "/x", "a\x00b", ""} {
		if err := b.Put(bad, nil); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}

	r := ReceiptsAnchor{A: a, Name: "receipts-x"}
	if s, _, err := r.Load(); s != 0 || err != nil {
		t.Fatal("receipts anchor not empty")
	}
	if err := r.Save(1, tlog.Hash{9}); err != nil {
		t.Fatal(err)
	}
	if err := r.Save(3, tlog.Hash{8}); !errors.Is(err, ErrMismatch) {
		t.Fatalf("a skipped size: %v", err)
	}
	if s, root, _ := r.Load(); s != 1 || root != (tlog.Hash{9}) {
		t.Fatalf("receipts load: %d %x", s, root)
	}
}
