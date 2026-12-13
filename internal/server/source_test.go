// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/holder"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/proof"
)

func sourceOf(t *testing.T, out map[string]any) json.RawMessage {
	t.Helper()
	ps := out["proofs"].([]any)
	first, _ := json.Marshal(ps[0].(map[string]any)["proof"])
	for _, p := range ps[1:] {
		raw, _ := json.Marshal(p.(map[string]any)["proof"])
		if string(raw) != string(first) {
			t.Fatal("the entries of one check carry different proofs")
		}
	}
	return first
}

func TestAttestAfterCutOffIssuesOneSourceProof(t *testing.T) {
	h := newHarness(t)
	w := newWallet(t, h.wp)
	// A pre-release proof, made before the cut-off, for the 409 check below.
	legacy := proofsOf(t, h.attest(w, "oidc_id_token", map[string]any{"provider": "google", "id_token": h.googleToken(w, nil)}, 200))["email"]["proof"].(string)

	p := testPair(t)
	h.srv.o.Pair = p
	// After the cut-off the issuer comes only from the attested configuration.
	h.attest(w, "oidc_id_token", map[string]any{"provider": "google", "id_token": h.googleToken(w, nil)}, 503)
	h.post("/configure", map[string]any{"issuer": "https://av.test"}, 200)
	out := h.attest(w, "oidc_id_token", map[string]any{"provider": "google", "id_token": h.googleToken(w, nil)}, 200)
	if ps := proofsOf(t, out); ps["email"]["value"] != "alice@example.com" || ps["name"] == nil {
		t.Fatalf("entries: %v", ps)
	}
	raw := sourceOf(t, out)
	v, err := proof.VerifySource(raw, p.Pinned(), "https://av.test", time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	dev := holder.DeviceBinding(jose.SEC1(&w.device.PublicKey))
	if v.Source != "google" || v.Attributes["email"].Value != "alice@example.com" || v.Holder.Commitment != w.commitment() || v.Holder.Device != dev {
		t.Fatalf("source proof: %+v", v)
	}
	// A third party sees no jti, holder or evidence without the disclosures.
	if third, err := proof.VerifySource(raw, p.Pinned(), "https://av.test", time.Now(), false); err != nil || third.Source != "google" {
		t.Fatalf("third-party check: %v", err)
	}

	// Rebind to a new phone: same holder, new device, never a later expiry.
	w2 := &wallet{hk: w.hk, salt: w.salt}
	nw := newWallet(t, h.wp)
	w2.device, w2.wia = nw.device, nw.wia
	var obj any
	_ = json.Unmarshal(raw, &obj)
	out = h.attest(w2, "proof", map[string]any{"proof": obj}, 200)
	r2, err := proof.VerifySource(sourceOf(t, out), p.Pinned(), "https://av.test", time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Holder.Device == dev || r2.Holder.Device != holder.DeviceBinding(jose.SEC1(&w2.device.PublicKey)) {
		t.Fatal("the rebound proof is not bound to the new device")
	}
	if r2.Exp.After(v.Exp) || r2.Evidence["rebound_from"] != v.JTI || r2.Attributes["email"].Value != "alice@example.com" {
		t.Fatalf("rebound proof: exp %v (was %v), evidence %v", r2.Exp, v.Exp, r2.Evidence)
	}

	// Another holder cannot rebind it.
	stranger := newWallet(t, h.wp)
	h.attest(stranger, "proof", map[string]any{"proof": obj}, 422)

	// A pre-release proof gets the 409 contract; garbage does not.
	out = h.attest(w, "proof", map[string]any{"proof": legacy}, 409)
	if out["code"] != "reverify" || out["artefact"] != "proof" {
		t.Fatalf("409 body: %v", out)
	}
	if out := h.attest(w, "proof", map[string]any{"proof": "a.b.c"}, 422); out["code"] == "reverify" {
		t.Fatal("garbage got reverify")
	}
}

// After the cut-off there is no /disclose: the route is not registered, and
// the handler itself refuses if reached.
func TestNoDiscloseAfterCutOff(t *testing.T) {
	h := newHarness(t)
	h.srv.o.Pair = testPair(t)
	srv := httptestServer(t, h.srv)
	resp, err := httpPost(srv+"/disclose", map[string]any{"rp_id": "x", "sub": "y", "nonce": "z"})
	if err != nil {
		t.Fatal(err)
	}
	if resp != 404 && resp != 405 {
		t.Fatalf("/disclose answered %d after the cut-off", resp)
	}
	h.post("/disclose", map[string]any{"rp_id": "x", "sub": "y", "nonce": "z", "proof": "a.b.c"}, 410)
}

func httptestServer(t *testing.T, s *Server) string {
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts.URL
}

func httpPost(url string, body any) (int, error) {
	raw, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// The issuer is part of the attested configuration, set once, and its first
// setting turns issuance on through WireIssuance.
func TestIssuerSetOnceAndWiresIssuance(t *testing.T) {
	h := newHarness(t)
	// Before the cut-off (no pair) the issuer cannot be configured at all.
	if out := h.post("/configure", map[string]any{"issuer": "https://verifier.test"}, 400); out["error"] != "issuer is set at the cut-off release" {
		t.Fatalf("pre-cut-off issuer: %v", out)
	}
	h.srv.o.Pair = testPair(t)
	calls := 0
	h.srv.o.WireIssuance = func(s *Server, issuer string) (*Issuance, error) {
		calls++
		if issuer != "https://verifier.test" {
			t.Fatalf("wired for %q", issuer)
		}
		return &Issuance{}, nil
	}
	h.post("/configure", map[string]any{"issuer": "http://verifier.test"}, 400)
	h.post("/configure", map[string]any{"issuer": "https://verifier.test/path"}, 400)
	h.post("/configure", map[string]any{"issuer": "https://verifier.test"}, 200)
	if calls != 1 {
		t.Fatalf("WireIssuance called %d times", calls)
	}
	h.post("/configure", map[string]any{"issuer": "https://verifier.test"}, 200)
	h.post("/configure", map[string]any{"issuer": "https://other.test"}, 400)
	if calls != 1 {
		t.Fatalf("wired again: %d", calls)
	}
}

// Before the cut-off, legacy proofs keep their environment issuer whatever
// the stored configuration holds.
func TestLegacyProofsIgnoreConfiguredIssuer(t *testing.T) {
	h := newHarness(t)
	h.srv.mu.Lock()
	h.srv.cfg.Issuer = "https://configured.test" // as if stored by an older build
	h.srv.mu.Unlock()
	w := newWallet(t, h.wp)
	tok := proofsOf(t, h.attest(w, "oidc_id_token", map[string]any{"provider": "google", "id_token": h.googleToken(w, nil)}, 200))["email"]["proof"].(string)
	p, err := proof.Verify(h.srv.o.Signer, tok)
	if err != nil {
		t.Fatal(err)
	}
	if p.Iss != "https://av.test" {
		t.Fatalf("legacy proof iss %q, want the environment's", p.Iss)
	}
}
