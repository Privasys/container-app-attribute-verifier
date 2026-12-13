// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/holder"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
	"github.com/Privasys/container-app-attribute-verifier/internal/proof"
	"github.com/Privasys/container-app-attribute-verifier/internal/sdjwt"
)

type okAttest struct{}

func (okAttest) Check(k oid4vci.HolderKey, nonce string, att json.RawMessage) error {
	if len(att) == 0 || string(att) == `"bad"` {
		return errors.New("refused")
	}
	return nil
}

type memStatus struct {
	mu   sync.Mutex
	next int
}

func (m *memStatus) Allocate() (int, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	return m.next, "https://av.test/status/1", nil
}
func (m *memStatus) Revoke(int, string) error { return nil }

type memRecord struct {
	mu sync.Mutex
	at map[string][]time.Time
}

func (m *memRecord) CountSince(jti string, t time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, a := range m.at[jti] {
		if !a.Before(t) {
			n++
		}
	}
	return n, nil
}

func (m *memRecord) Record(jti string, idx int, uri string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.at == nil {
		m.at = map[string][]time.Time{}
	}
	m.at[jti] = append(m.at[jti], at)
	return nil
}

type memLog struct{ n int64 }

func (l *memLog) Append([32]byte) (int64, error) { l.n++; return l.n - 1, nil }

func testPair(t *testing.T) *keys.Pair {
	k := bytes.Repeat([]byte{0x0b}, 32)
	p, err := keys.DerivePair(func(m []byte) ([]byte, error) {
		h := hmac.New(sha256.New, k)
		h.Write(m)
		return h.Sum(nil), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	open := func() error { return nil }
	p.ES256.Gate, p.MLDSA.Gate = open, open
	return p
}

// withIssuance turns the OpenID4VCI endpoints on in a harness.
func withIssuance(t *testing.T, h *harness) *keys.Pair {
	p := testPair(t)
	n := &oid4vci.Nonces{}
	n.Key[0] = 7
	h.srv.o.Issuance = &Issuance{
		Pair: p.Pinned(),
		Issuer: &oid4vci.Issuer{
			Iss: "https://av.test", Vct: "https://vct.privasys.org/verified-attributes/v1",
			Signers: p.Signers(), Nonces: n, Attest: okAttest{}, Status: &memStatus{},
			Record: &memRecord{}, Log: &memLog{}, Now: time.Now, Skew: time.Minute,
		},
	}
	return p
}

func sourceFor(t *testing.T, p *keys.Pair, w *wallet, exp time.Duration) json.RawMessage {
	g, err := proof.IssueSource(proof.SourceProof{
		JTI: proof.NewJTI(), Iss: "https://av.test", Source: "google",
		Attributes: map[string]proof.SourceAttribute{"email": {Value: "a@example.org", Method: proof.Proven}},
		Holder:     proof.Binding{Commitment: w.commitment(), Device: holder.DeviceBinding(jose.SEC1(&w.device.PublicKey))},
		Lifetime:   exp, Now: time.Now(),
	}, p.Signers())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(g)
	return raw
}

func holderProof(t *testing.T, k *ecdsa.PrivateKey, nonce string) string {
	hb, _ := json.Marshal(map[string]any{"alg": jose.AlgES256, "typ": oid4vci.TypProof, "jwk": jose.ECJWK(&k.PublicKey)})
	cb, _ := json.Marshal(map[string]any{"aud": "https://av.test", "iat": time.Now().Unix(), "nonce": nonce})
	in := jose.B64(hb) + "." + jose.B64(cb)
	s, err := jose.SignES256Raw(k, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + jose.B64(s)
}

type credReq struct {
	keys   []*ecdsa.PrivateKey
	body   map[string]any
	proofs []string
}

// newCredReq builds a request the wallet would send: n fresh keys, one
// c_nonce each, the device statement over exactly those proofs.
func newCredReq(t *testing.T, h *harness, w *wallet, src json.RawMessage, n int) *credReq {
	r := &credReq{}
	var atts []json.RawMessage
	for i := 0; i < n; i++ {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		c := h.post("/oid4vci/nonce", map[string]any{}, 200)["c_nonce"].(string)
		r.keys = append(r.keys, k)
		r.proofs = append(r.proofs, holderProof(t, k, c))
		atts = append(atts, json.RawMessage(`"ios-statement"`))
	}
	v, err := proof.VerifySource(src, testPair(t).Pinned(), "https://av.test", time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := oid4vci.DeviceStatement(r.proofs, v.JTI)
	ds, _ := jose.SignES256Raw(w.device, msg)
	r.body = map[string]any{
		"credential_configuration_id": "verified-attributes",
		"proofs":                      map[string]any{"jwt": r.proofs},
		"key_attestations":            atts,
		"source_proof":                src,
		"device":                      map[string]any{"pub": jose.B64(jose.SEC1(&w.device.PublicKey)), "sig": jose.B64(ds)},
		"wia":                         w.wia,
	}
	return r
}

func TestIssuanceOffUntilWired(t *testing.T) {
	h := newHarness(t)
	h.post("/oid4vci/nonce", map[string]any{}, 503)
	h.post("/oid4vci/credential", map[string]any{}, 503)
}

func TestNonceIsNotCached(t *testing.T) {
	h := newHarness(t)
	withIssuance(t, h)
	resp, err := http.Post(h.http.URL+"/oid4vci/nonce", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, Cache-Control %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
}

func TestCredentialIssuedPerProofInOrder(t *testing.T) {
	h := newHarness(t)
	p := withIssuance(t, h)
	w := newWallet(t, h.wp)
	r := newCredReq(t, h, w, sourceFor(t, p, w, 3*365*24*time.Hour), 3)
	out := h.post("/oid4vci/credential", r.body, 200)
	creds := out["credentials"].([]any)
	if len(creds) != 3 {
		t.Fatalf("%d credentials, want 3", len(creds))
	}
	for i, c := range creds {
		raw, _ := json.Marshal(c.(map[string]any)["credential"])
		v, err := sdjwt.Verify(raw, jose.GeneralPolicy{Typ: oid4vci.TypCredential, Pair: p.Pinned(), Verify: []string{p.ES256.Kid, p.MLDSA.Kid}},
			sdjwt.Expect{Iss: "https://av.test", Vct: "https://vct.privasys.org/verified-attributes/v1", Now: time.Now(), Skew: time.Minute, Status: true})
		if err != nil {
			t.Fatalf("credential %d: %v", i, err)
		}
		hk, err := sdjwt.HolderKey(v)
		if err != nil {
			t.Fatal(err)
		}
		if !jose.SameECKey(hk, jose.ECJWK(&r.keys[i].PublicKey)) {
			t.Fatalf("credential %d is not for proof %d's key", i, i)
		}
		if e, _ := v.Claims["email"].(map[string]any); e["value"] != "a@example.org" || e["source"] != "google" {
			t.Fatalf("credential %d: email %v", i, v.Claims["email"])
		}
	}
}

func TestCredentialRefusals(t *testing.T) {
	h := newHarness(t)
	p := withIssuance(t, h)
	w := newWallet(t, h.wp)
	src := sourceFor(t, p, w, 3*365*24*time.Hour)

	// The device statement must cover exactly the request's proofs.
	r := newCredReq(t, h, w, src, 2)
	other := newCredReq(t, h, w, src, 2)
	r.body["proofs"] = map[string]any{"jwt": other.proofs[:2]}
	h.post("/oid4vci/credential", r.body, 401)
	// The same proofs in another order do not match either.
	r = newCredReq(t, h, w, src, 2)
	r.body["proofs"] = map[string]any{"jwt": []string{r.proofs[1], r.proofs[0]}}
	r.body["key_attestations"] = []json.RawMessage{json.RawMessage(`"x"`), json.RawMessage(`"y"`)}
	h.post("/oid4vci/credential", r.body, 401)

	// A source proof bound to another phone.
	stranger := newWallet(t, h.wp)
	r = newCredReq(t, h, w, sourceFor(t, p, stranger, 3*365*24*time.Hour), 1)
	if out := h.post("/oid4vci/credential", r.body, 403); out["error"] != "credential_request_denied" {
		t.Fatalf("other device: %v", out)
	}

	// A pre-release source proof signed by the retired key asks for a fresh
	// check; any other string, or any other shape, is an ordinary refusal.
	legacy := proofsOf(t, h.attest(w, "oidc_id_token", map[string]any{"provider": "google", "id_token": h.googleToken(w, nil)}, 200))["email"]["proof"].(string)
	r = newCredReq(t, h, w, src, 1)
	r.body["source_proof"] = legacy
	if out := h.post("/oid4vci/credential", r.body, 409); out["error"] != "reverify" {
		t.Fatalf("old proof: %v", out)
	}
	r.body["source_proof"] = "a.b.c"
	if out := h.post("/oid4vci/credential", r.body, 401); out["error"] == "reverify" {
		t.Fatalf("garbage string: %v", out)
	}
	forged, _ := jose.Sign(stranger.device, h.srv.o.Signer.Kid, proof.Typ, map[string]any{"attr": "email"})
	r.body["source_proof"] = forged
	h.post("/oid4vci/credential", r.body, 401)
	r.body["source_proof"] = 42
	h.post("/oid4vci/credential", r.body, 400)

	// A refused key attestation.
	r = newCredReq(t, h, w, src, 1)
	r.body["key_attestations"] = []json.RawMessage{json.RawMessage(`"bad"`)}
	if out := h.post("/oid4vci/credential", r.body, 400); out["error"] != "invalid_proof" {
		t.Fatalf("bad attestation: %v", out)
	}

	// A WIA for another device.
	r = newCredReq(t, h, w, src, 1)
	r.body["wia"] = stranger.wia
	h.post("/oid4vci/credential", r.body, 401)

	// A c_nonce that has expired gets invalid_nonce.
	r = newCredReq(t, h, w, src, 1)
	old := &oid4vci.Nonces{Key: h.srv.o.Issuance.Issuer.Nonces.Key, Now: func() time.Time { return time.Now().Add(-25 * time.Hour) }}
	c, _ := old.New()
	r.proofs = []string{holderProof(t, r.keys[0], c)}
	v, _ := proof.VerifySource(src, p.Pinned(), "https://av.test", time.Now(), true)
	msg, _ := oid4vci.DeviceStatement(r.proofs, v.JTI)
	ds, _ := jose.SignES256Raw(w.device, msg)
	r.body["proofs"] = map[string]any{"jwt": r.proofs}
	r.body["device"] = map[string]any{"pub": jose.B64(jose.SEC1(&w.device.PublicKey)), "sig": jose.B64(ds)}
	if out := h.post("/oid4vci/credential", r.body, 400); out["error"] != "invalid_nonce" {
		t.Fatalf("expired nonce: %v", out)
	}
}

func TestCredentialDailyCap(t *testing.T) {
	h := newHarness(t)
	p := withIssuance(t, h)
	w := newWallet(t, h.wp)
	src := sourceFor(t, p, w, 3*365*24*time.Hour)
	for i := 0; i < oid4vci.DailyCap/2; i++ {
		h.post("/oid4vci/credential", newCredReq(t, h, w, src, 2).body, 200)
	}
	raw, _ := json.Marshal(newCredReq(t, h, w, src, 1).body)
	resp, err := http.Post(h.http.URL+"/oid4vci/credential", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("over the cap: status %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

// A credential request is one-shot: a replay is refused even though it
// could only ever issue to the original keys, since it would spend the
// victim's cap and status indices. A request that failed issued nothing,
// so its statement is released and an honest retry passes.
func TestCredentialRequestIsOneShot(t *testing.T) {
	h := newHarness(t)
	p := withIssuance(t, h)
	w := newWallet(t, h.wp)
	r := newCredReq(t, h, w, sourceFor(t, p, w, 3*365*24*time.Hour), 2)

	// The WIA is outside the device statement: a bad one fails after the
	// statement is claimed, and must release it.
	wia := r.body["wia"]
	r.body["wia"] = "not-a-wia"
	h.post("/oid4vci/credential", r.body, 401)
	r.body["wia"] = wia
	h.post("/oid4vci/credential", r.body, 200)
	out := h.post("/oid4vci/credential", r.body, 400)
	if out["error"] != "invalid_request" || !strings.Contains(fmt.Sprint(out["error_description"]), "already used") {
		t.Fatalf("replay: %v", out)
	}
	// A fresh request from the same phone still works.
	h.post("/oid4vci/credential", newCredReq(t, h, w, sourceFor(t, p, w, 3*365*24*time.Hour), 1).body, 200)
}

func TestStatementSet(t *testing.T) {
	var s statementSet
	now := time.Unix(1_800_000_000, 0)
	a, b := []byte(`{"op":"credential","proofs":["a"],"source":"x"}`), []byte(`{"op":"credential","proofs":["b"],"source":"x"}`)
	ha, ok := s.reserve(a, now)
	if !ok {
		t.Fatal("first claim refused")
	}
	if _, ok := s.reserve(a, now.Add(time.Minute)); ok {
		t.Fatal("a reserved statement claimed twice")
	}
	if _, ok := s.reserve(b, now); !ok {
		t.Fatal("another statement refused")
	}
	s.release(ha)
	if _, ok := s.reserve(a, now); !ok {
		t.Fatal("a released statement refused")
	}
	if _, ok := s.reserve(a, now.Add(StatementLife-time.Second)); ok {
		t.Fatal("claimed again inside its life")
	}
	if _, ok := s.reserve(a, now.Add(StatementLife)); !ok {
		t.Fatal("still refused after its life")
	}
	// Expired entries are swept, so the set stays bounded.
	later := now.Add(3 * StatementLife)
	for i := 0; i < 600; i++ {
		s.reserve([]byte(fmt.Sprint(i)), now)
	}
	for i := 0; i < 256; i++ {
		s.reserve([]byte(fmt.Sprint("n", i)), later)
	}
	if len(s.until) > 300 {
		t.Fatalf("%d entries kept after their life", len(s.until))
	}
}
