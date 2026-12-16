// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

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
