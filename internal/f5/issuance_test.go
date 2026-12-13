// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package f5

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

type memStore struct {
	mu sync.Mutex
	b  map[string][]byte
	v  map[string]uint64
	h  map[string][32]byte
}

func newMem() *memStore {
	return &memStore{b: map[string][]byte{}, v: map[string]uint64{}, h: map[string][32]byte{}}
}

func (m *memStore) Get(n string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.b[n]
	if !ok {
		return nil, fmt.Errorf("%s: %w", n, os.ErrNotExist)
	}
	return bytes.Clone(d), nil
}

func (m *memStore) Put(n string, d []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.b[n] = bytes.Clone(d)
	return nil
}

func (m *memStore) Load(n string) (uint64, [32]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.v[n]
	return v, m.h[n], ok, nil
}

func (m *memStore) Advance(n string, from uint64, prev, next [32]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.v[n] == from+1 && m.h[n] == next {
		return nil
	}
	if m.v[n] != from || m.h[n] != prev {
		return anchor.ErrMismatch
	}
	m.v[n], m.h[n] = from+1, next
	return nil
}

type noRevocations struct{}

func (noRevocations) Revoked(string) (bool, error) { return false, nil }

func deps(t *testing.T, mem *memStore, dir string, dev bool) Deps {
	p, err := keys.DerivePair(testMac)
	if err != nil {
		t.Fatal(err)
	}
	open := func() error { return nil }
	p.ES256.Gate, p.MLDSA.Gate = open, open
	return Deps{Issuer: "https://av.test", Instance: "i1", Dev: dev, DataDir: dir, Mac: testMac, Pair: p,
		Anchor: mem, Blobs: mem, WalletKeys: func() []jose.JWK { return nil }, Revoked: noRevocations{}}
}

func TestBuildAndReload(t *testing.T) {
	mem, dir := newMem(), t.TempDir()
	is, err := Build(deps(t, mem, dir, true))
	if err != nil {
		t.Fatal(err)
	}
	defer is.Close()
	idx, uri, err := is.Status.Allocate()
	if err != nil || !strings.HasPrefix(uri, "https://av.test/status/dev/i1/") {
		t.Fatalf("allocate: %d %s %v", idx, uri, err)
	}
	if err := is.Status.Revoke(idx, uri); err != nil {
		t.Fatal(err)
	}
	if err := is.Issuer.Record.Record("jti-1", idx, uri, time.Now()); err != nil {
		t.Fatal(err)
	}
	cp, err := is.Log.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(mustBody(t, cp.Body)), "av.test/receipts/dev/i1\n") {
		t.Fatalf("dev log id: %q", mustBody(t, cp.Body))
	}
	// A second build over the same state picks everything up from the anchors.
	again, err := Build(deps(t, mem, dir, true))
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if n, _ := again.Issuer.Record.CountSince("jti-1", time.Now().Add(-time.Hour)); n != 1 {
		t.Fatal("the issuance record did not survive a rebuild")
	}
	if _, err := again.Status.Tokens(again.StatusSigner, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestProductionNamesHaveNoDev(t *testing.T) {
	n, err := names("https://av.test", "i1", false)
	if err != nil || strings.Contains(n.LogID, "dev") || strings.Contains(n.StatusBase, "dev") {
		t.Fatalf("%+v %v", n, err)
	}
	for _, bad := range []string{"http://av.test", "https://av.test/x", "nope"} {
		if _, err := names(bad, "i1", false); err == nil {
			t.Errorf("issuer %q accepted", bad)
		}
	}
	if _, err := names("https://av.test", "dev", false); err == nil {
		t.Error("a production instance named dev accepted")
	}
	for _, bad := range []string{"", "a/b", "a b"} {
		if _, err := names("https://av.test", bad, false); err == nil {
			t.Errorf("instance %q accepted", bad)
		}
	}
	if _, err := Build(Deps{}); err == nil {
		t.Fatal("empty deps accepted")
	}
}

func mustBody(t *testing.T, b64 string) []byte {
	b, err := jose.UnB64(strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(b64), "="))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
