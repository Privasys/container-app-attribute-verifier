// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
	"github.com/Privasys/container-app-attribute-verifier/internal/envelope"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/receipts"
	"github.com/Privasys/container-app-attribute-verifier/internal/statuslist"
)

type memState struct {
	mu sync.Mutex
	b  map[string][]byte
	v  map[string]uint64
	h  map[string][32]byte
}

func (m *memState) Get(n string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.b[n]
	if !ok {
		return nil, fmt.Errorf("%s: %w", n, os.ErrNotExist)
	}
	return bytes.Clone(d), nil
}
func (m *memState) Put(n string, d []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.b[n] = bytes.Clone(d)
	return nil
}
func (m *memState) Load(n string) (uint64, [32]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.v[n]
	return v, m.h[n], ok, nil
}
func (m *memState) Advance(n string, from uint64, prev, next [32]byte) error {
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

func get(t *testing.T, url string) (int, []byte) {
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestF5PublicRoutes(t *testing.T) {
	h := newHarness(t)
	p := withIssuance(t, h)
	h.srv.o.Pair = p
	mem := &memState{b: map[string][]byte{}, v: map[string]uint64{}, h: map[string][32]byte{}}
	store, err := receipts.OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	rlog, err := receipts.New("av.test/receipts/dev/i1", store, anchor.ReceiptsAnchor{A: mem, Name: "receipts-i1"}, p.EnvelopeSigners())
	if err != nil {
		t.Fatal(err)
	}
	st := &statuslist.Manager{Name: "status-i1", Base: "https://av.test/status/dev/i1", Blobs: mem, Anch: mem, Log: rlog, Dev: true}
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	is := h.srv.o.Issuance
	is.Log, is.Status, is.StatusSigner, is.Dev = rlog, st, p.ES256.Raw(), true

	// The status list, signed from anchored state, ES256, marked dev.
	idx, uri, _ := st.Allocate()
	st.Revoke(idx, uri)
	code, body := get(t, h.http.URL+"/status/dev/i1/0")
	if code != 200 {
		t.Fatalf("status list: %d %s", code, body)
	}
	valid, err := statuslist.Check(string(body), &p.ES256.Key.PublicKey, uri, int64(idx), time.Now(), time.Minute)
	if err != nil || valid {
		t.Fatalf("revoked index reads valid=%v (%v)", valid, err)
	}
	pt, _ := jose.Parse(string(body))
	var pl statuslist.Payload
	if pt.Claims(&pl); !pl.Dev {
		t.Fatal("a dev list is not marked dev")
	}
	if code, _ := get(t, h.http.URL+"/status/dev/i1/7"); code != 404 {
		t.Fatalf("unknown list: %d", code)
	}

	// The checkpoint, an inclusion proof and a consistency proof.
	d1, d2 := receipts.Digest("c1"), receipts.Digest("c2")
	rlog.Append(d1)
	rlog.Append(d2)
	code, body = get(t, h.http.URL+"/receipts/checkpoint")
	var env envelope.Envelope
	if code != 200 || json.Unmarshal(body, &env) != nil {
		t.Fatalf("checkpoint: %d %s", code, body)
	}
	pin, _ := envelope.NewPin(receipts.Label, receipts.Tree, p.EnvelopeKeys()...)
	note, err := envelope.Open(pin, &env)
	if err != nil {
		t.Fatal(err)
	}
	_, size, root, _, err := receipts.ParseNote(note)
	if err != nil {
		t.Fatal(err)
	}
	code, body = get(t, fmt.Sprintf("%s/receipts/inclusion?leaf=%s&size=%d", h.http.URL, jose.B64(d1[:]), size))
	var inc struct {
		Index int64    `json:"index"`
		Proof []string `json:"proof"`
	}
	if code != 200 || json.Unmarshal(body, &inc) != nil {
		t.Fatalf("inclusion: %d %s", code, body)
	}
	var proof tlog.RecordProof
	for _, s := range inc.Proof {
		b, _ := jose.UnB64(s)
		var hh tlog.Hash
		copy(hh[:], b)
		proof = append(proof, hh)
	}
	if err := tlog.CheckRecord(proof, size, root, inc.Index, tlog.RecordHash(d1[:])); err != nil {
		t.Fatalf("inclusion proof does not check: %v", err)
	}
	other := receipts.Digest("never")
	if code, _ := get(t, fmt.Sprintf("%s/receipts/inclusion?leaf=%s&size=%d", h.http.URL, jose.B64(other[:]), size)); code != 404 {
		t.Fatalf("unknown leaf: %d", code)
	}
	if code, _ := get(t, h.http.URL+"/receipts/inclusion?leaf=x&size=1"); code != 400 {
		t.Fatalf("bad leaf: %d", code)
	}
	if code, _ := get(t, fmt.Sprintf("%s/receipts/consistency?old=1&new=%d", h.http.URL, size)); code != 200 {
		t.Fatalf("consistency: %d", code)
	}

	// The key set: both halves of the pair, and the old key marked retired.
	code, body = get(t, h.http.URL+"/.well-known/jwks.json")
	var set struct {
		Keys []jose.JWK `json:"keys"`
	}
	if code != 200 || json.Unmarshal(body, &set) != nil || len(set.Keys) != 3 {
		t.Fatalf("jwks: %d %s", code, body)
	}
	if set.Keys[0].Kid != p.ES256.Kid || set.Keys[1].Kid != p.MLDSA.Kid || set.Keys[2].Status != "retired" || set.Keys[2].Kid != h.srv.o.Signer.Kid {
		t.Fatalf("jwks keys: %+v", set.Keys)
	}

	// The SD-JWT VC issuer metadata carries the same key set, so a third
	// party resolving the issuer finds both halves of the pair.
	code, body = get(t, h.http.URL+"/.well-known/jwt-vc-issuer")
	var meta struct {
		JWKS struct {
			Keys []jose.JWK `json:"keys"`
		} `json:"jwks"`
	}
	if code != 200 || json.Unmarshal(body, &meta) != nil || len(meta.JWKS.Keys) != 3 ||
		meta.JWKS.Keys[0].Kid != p.ES256.Kid || meta.JWKS.Keys[1].Kid != p.MLDSA.Kid || meta.JWKS.Keys[2].Status != "retired" {
		t.Fatalf("jwt-vc-issuer: %d %s", code, body)
	}
}

// TestPublicSurfaces pins the routes the manifest declares public (served
// in the clear on the gateway leg) to exactly the anonymous, personal-data
// free F5 routes: status lists, the revoke call from privasys.id and the
// receipt-log proofs. Everything else, issuance included, stays sealed.
func TestPublicSurfaces(t *testing.T) {
	raw, err := os.ReadFile("../../privasys.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Surfaces struct {
			Static []string `json:"static"`
			Public []struct {
				Method  string   `json:"method"`
				Path    string   `json:"path"`
				Headers []string `json:"headers"`
			} `json:"public"`
		} `json:"surfaces"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range m.Surfaces.Public {
		if len(r.Headers) != 0 {
			t.Fatalf("%s %s asks for extra headers", r.Method, r.Path)
		}
		got = append(got, r.Method+" "+r.Path)
	}
	want := []string{"GET /status/", "POST /status/revoke", "GET /receipts/checkpoint", "GET /receipts/inclusion", "GET /receipts/consistency"}
	if len(m.Surfaces.Static) != 0 || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("public surfaces %v, static %v", got, m.Surfaces.Static)
	}
}
