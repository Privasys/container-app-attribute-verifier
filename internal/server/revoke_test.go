// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/anchor"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/receipts"
	"github.com/Privasys/container-app-attribute-verifier/internal/statuslist"
)

type revokeHarness struct {
	*harness
	rk  *ecdsa.PrivateKey
	st  *statuslist.Manager
	uri string
	idx []int
	n   int
}

// newRevokeHarness wires issuance with a real status list and configures
// privasys.id's revocation key (kid rv1) beside the wallet-provider key.
func newRevokeHarness(t *testing.T, allocate int) *revokeHarness {
	h := newHarness(t)
	p := withIssuance(t, h)
	mem := &memState{b: map[string][]byte{}, v: map[string]uint64{}, h: map[string][32]byte{}}
	store, err := receipts.OpenFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	rlog, err := receipts.New("av.test/receipts/i1", store, anchor.ReceiptsAnchor{A: mem, Name: "receipts-i1"}, p.EnvelopeSigners())
	if err != nil {
		t.Fatal(err)
	}
	st := &statuslist.Manager{Name: "status-i1", Base: "https://av.test/status/i1", Blobs: mem, Anch: mem, Log: rlog}
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	h.srv.o.Issuance.Status, h.srv.o.Issuance.Log, h.srv.o.Issuance.StatusSigner = st, rlog, p.ES256.Raw()
	r := &revokeHarness{harness: h, st: st}
	for i := 0; i < allocate; i++ {
		idx, uri, err := st.Allocate()
		if err != nil {
			t.Fatal(err)
		}
		r.idx, r.uri = append(r.idx, idx), uri
	}
	r.rk, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	j := jose.ECJWK(&r.rk.PublicKey)
	j.Kid = "rv1"
	h.post("/configure", map[string]any{"revocation_jwks": map[string]any{"keys": []jose.JWK{j}}}, 200)
	return r
}

func (r *revokeHarness) claims(idx ...int) map[string]any {
	r.n++
	items := []map[string]any{}
	for _, i := range idx {
		items = append(items, map[string]any{"uri": r.uri, "idx": i})
	}
	now := time.Now().Unix()
	return map[string]any{"iss": "https://privasys.id", "aud": "https://av.test", "iat": now, "exp": now + 300,
		"jti": fmt.Sprintf("jti-%d", r.n), "revoke": items}
}

func (r *revokeHarness) sign(c map[string]any) string {
	tok, err := jose.Sign(r.rk, "rv1", RevokeTyp, c)
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

func (r *revokeHarness) send(body string) (int, string) {
	resp, err := http.Post(r.http.URL+"/status/revoke", "application/jwt", strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (r *revokeHarness) revoked(idx int) bool {
	toks, err := r.st.Tokens(r.srv.o.Issuance.StatusSigner, time.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	pt, _ := jose.Parse(toks[r.uri])
	var pl statuslist.Payload
	if err := pt.Claims(&pl); err != nil {
		r.t.Fatal(err)
	}
	bits, err := statuslist.Decode(pl.StatusList.Lst, statuslist.Size/8)
	if err != nil {
		r.t.Fatal(err)
	}
	return bits[idx/8]&(1<<(idx%8)) != 0
}

func TestRevokeAcceptsPrivasysIDRequests(t *testing.T) {
	r := newRevokeHarness(t, 3)
	c := r.claims(r.idx[0], r.idx[1])
	tok := r.sign(c)
	if code, body := r.send(tok); code != 200 || !strings.Contains(body, `"revoked":2`) {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if !r.revoked(r.idx[0]) || !r.revoked(r.idx[1]) || r.revoked(r.idx[2]) {
		t.Fatal("the list does not show exactly the revoked indices")
	}
	// The same request again: the jti is spent.
	if code, _ := r.send(tok); code != 400 {
		t.Fatalf("replay: %d", code)
	}
	// Revoking an index twice, in a new request, is not an error.
	if code, body := r.send(r.sign(r.claims(r.idx[0]))); code != 200 {
		t.Fatalf("second revoke: %d %s", code, body)
	}
	out := r.post("/status", map[string]any{}, 200)
	if out["revoked_last_minute"].(float64) != 3 || out["revoked_total"].(float64) != 3 || out["revocation_keys"] != true {
		t.Fatalf("counts: %v", out)
	}
}

func TestRevokeRefusals(t *testing.T) {
	r := newRevokeHarness(t, 2)
	unallocated := 0
	for unallocated == r.idx[0] || unallocated == r.idx[1] {
		unallocated++
	}
	bend := map[string]func(c map[string]any){
		"wrong iss":      func(c map[string]any) { c["iss"] = "https://evil.example" },
		"wrong aud":      func(c map[string]any) { c["aud"] = "https://other.test" },
		"old iat":        func(c map[string]any) { c["iat"] = time.Now().Add(-7 * time.Minute).Unix() },
		"future iat":     func(c map[string]any) { c["iat"] = time.Now().Add(3 * time.Minute).Unix() },
		"no exp":         func(c map[string]any) { delete(c, "exp") },
		"long exp":       func(c map[string]any) { c["exp"] = c["iat"].(int64) + 301 },
		"exp before iat": func(c map[string]any) { c["exp"] = c["iat"].(int64) - 1 },
		"no jti":         func(c map[string]any) { delete(c, "jti") },
		"extra claim":    func(c map[string]any) { c["sub"] = "someone" },
		"empty revoke":   func(c map[string]any) { c["revoke"] = []any{} },
		"no idx":         func(c map[string]any) { c["revoke"] = []any{map[string]any{"uri": r.uri}} },
		"negative idx":   func(c map[string]any) { c["revoke"] = []any{map[string]any{"uri": r.uri, "idx": -1}} },
		"duplicate": func(c map[string]any) {
			c["revoke"] = append(c["revoke"].([]map[string]any), c["revoke"].([]map[string]any)[0])
		},
		"app in entry": func(c map[string]any) { c["revoke"].([]map[string]any)[0]["app"] = "x" },
		"another list": func(c map[string]any) { c["revoke"].([]map[string]any)[0]["uri"] = "https://av.test/status/i9/0" },
		"not allocated": func(c map[string]any) {
			c["revoke"] = append(c["revoke"].([]map[string]any), map[string]any{"uri": r.uri, "idx": unallocated})
		},
		"too many": func(c map[string]any) { c["revoke"] = make([]map[string]any, 65) },
	}
	for name, f := range bend {
		c := r.claims(r.idx[0])
		f(c)
		if code, body := r.send(r.sign(c)); code != 400 {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	// All or nothing: the allocated index in the refused batch is untouched.
	if r.revoked(r.idx[0]) {
		t.Fatal("a refused batch revoked an index")
	}

	c := r.claims(r.idx[0])
	// Signed by the wallet-provider key (a WIA key): refused, even as wp1.
	if tok, _ := jose.Sign(r.wp, "wp1", RevokeTyp, c); true {
		if code, _ := r.send(tok); code != 400 {
			t.Errorf("WIA key accepted: %d", code)
		}
	}
	if tok, _ := jose.Sign(r.wp, "rv1", RevokeTyp, c); true {
		if code, _ := r.send(tok); code != 400 {
			t.Errorf("WIA key under the revocation kid accepted: %d", code)
		}
	}
	if tok, _ := jose.Sign(r.rk, "rv1", "wia+jwt", c); true {
		if code, _ := r.send(tok); code != 400 {
			t.Errorf("another typ accepted: %d", code)
		}
	}
	// A header member beyond alg, typ and kid.
	hdr, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": RevokeTyp, "kid": "rv1", "jwk": "x"})
	pl, _ := jose.Canonical(c)
	in := jose.B64(hdr) + "." + jose.B64(pl)
	sig, _ := jose.SignES256Raw(r.rk, []byte(in))
	if code, _ := r.send(in + "." + jose.B64(sig)); code != 400 {
		t.Errorf("extra header member accepted: %d", code)
	}
	if r.revoked(r.idx[0]) {
		t.Fatal("a refused request revoked an index")
	}
}

func TestRevokeNeedsTheRevocationKeySet(t *testing.T) {
	r := newRevokeHarness(t, 1)
	r.srv.mu.Lock()
	r.srv.cfg.RevocationJWKS = nil
	r.srv.mu.Unlock()
	if code, _ := r.send(r.sign(r.claims(r.idx[0]))); code != 400 {
		t.Fatalf("no key set: %d", code)
	}
}

func TestRevokeOffUntilIssuance(t *testing.T) {
	h := newHarness(t)
	resp, err := http.Post(h.http.URL+"/status/revoke", "application/jwt", strings.NewReader("a.b.c"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("before the cut-off: %d", resp.StatusCode)
	}
}

func TestRevokeRateCap(t *testing.T) {
	r := newRevokeHarness(t, RevokePerMinute+1)
	for i := 0; i < RevokePerMinute; i += RevokeMaxItems {
		end := min(i+RevokeMaxItems, RevokePerMinute)
		if code, body := r.send(r.sign(r.claims(r.idx[i:end]...))); code != 200 {
			t.Fatalf("batch at %d: %d %s", i, code, body)
		}
	}
	code, _ := r.send(r.sign(r.claims(r.idx[RevokePerMinute])))
	if code != http.StatusTooManyRequests {
		t.Fatalf("over the cap: %d", code)
	}
	if r.revoked(r.idx[RevokePerMinute]) {
		t.Fatal("a capped request revoked an index")
	}
}
