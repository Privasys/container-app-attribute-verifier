// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/ratelimit"
	"github.com/Privasys/container-app-attribute-verifier/internal/sdjwt"
)

type fakeAttest struct {
	refuse error
	nonces []string
}

func (f *fakeAttest) Check(k HolderKey, nonce string, att json.RawMessage) error {
	attestMu.Lock()
	defer attestMu.Unlock()
	f.nonces = append(f.nonces, nonce)
	if len(att) == 0 {
		return errors.New("no attestation")
	}
	return f.refuse
}

func issuerFor(t *testing.T) (*Issuer, *fakeAttest) {
	p := testPair(t)
	a := &fakeAttest{}
	return &Issuer{
		Iss: issuer, Vct: vct, Signers: p.Signers(), Nonces: nonces(),
		Attest: a, Now: func() time.Time { return now }, Skew: time.Minute,
	}, a
}

func source() Source {
	return Source{JTI: "proof-1", Attributes: map[string]Attribute{
		"email": {Value: "a@example.org", Method: "proven", Source: "google"},
	}}
}

func proofsFor(t *testing.T, is *Issuer, phones ...phone) []ProofWithAttestation {
	var out []ProofWithAttestation
	for _, p := range phones {
		c, _ := is.Nonces.New()
		out = append(out, ProofWithAttestation{
			JWT:         proof(t, p, nil, map[string]any{"aud": issuer, "iat": now.Unix(), "nonce": c}),
			Attestation: json.RawMessage(`"att"`),
		})
	}
	return out
}

func TestIssueOnePerProof(t *testing.T) {
	is, att := issuerFor(t)
	creds, err := is.Issue(source(), proofsFor(t, is, ecPhone(), mlPhone(), ecPhone()))
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 3 || len(att.nonces) != 3 {
		t.Fatalf("creds %d, attested %d", len(creds), len(att.nonces))
	}
	p := testPair(t)
	for _, c := range creds {
		cr, err := sdjwt.Verify(c, jose.GeneralPolicy{Typ: TypCredential, Pair: p.Pinned(), Verify: []string{p.ES256.Kid, p.MLDSA.Kid}},
			sdjwt.Expect{Iss: issuer, Vct: vct, Now: now, Skew: time.Minute})
		if err != nil {
			t.Fatalf("an issued credential does not verify: %v", err)
		}
		if _, ok := cr.Claims["status"]; ok {
			t.Fatal("a credential carries a status claim (F5 decision 18: none)")
		}
	}
}

func TestIssueGuards(t *testing.T) {
	is, _ := issuerFor(t)
	if _, err := is.Issue(source(), proofsFor(t, is, ecPhone(), ecPhone(), ecPhone(), ecPhone())); !errors.Is(err, ErrTooManyProofs) {
		t.Fatalf("four proofs: %v", err)
	}
	same := ecPhone()
	if _, err := is.Issue(source(), proofsFor(t, is, same, same)); !errors.Is(err, ErrSameKey) {
		t.Fatalf("one key twice: %v", err)
	}
	if _, err := is.Issue(source(), nil); err == nil {
		t.Fatal("no proofs: accepted")
	}
}

// The daily cap is held in memory per instance (F5 decision 18).
func TestIssueDailyCap(t *testing.T) {
	is, _ := issuerFor(t)
	clock := now.Add(-25 * time.Hour)
	is.Cap = &ratelimit.Limiter{Max: DailyCap, Window: 24 * time.Hour, Now: func() time.Time { return clock }}
	// An old issuance, more than 24 h ago, does not count.
	is.Cap.AllowN("proof-1", 1)
	clock = now.Add(-time.Hour)
	is.Cap.AllowN("proof-1", DailyCap-1)
	clock = now
	if _, err := is.Issue(source(), proofsFor(t, is, ecPhone())); err != nil {
		t.Fatalf("the 20th credential: %v", err)
	}
	if _, err := is.Issue(source(), proofsFor(t, is, ecPhone())); !errors.Is(err, ErrCap) {
		t.Fatalf("the 21st credential: %v", err)
	}
	// Another source is not affected.
	other := source()
	other.JTI = "proof-2"
	if _, err := is.Issue(other, proofsFor(t, is, ecPhone())); err != nil {
		t.Fatalf("another source: %v", err)
	}
	// A request that would cross the cap is refused whole.
	is2, _ := issuerFor(t)
	is2.capLimiter().AllowN("proof-1", DailyCap-1)
	if creds, err := is2.Issue(source(), proofsFor(t, is2, ecPhone(), mlPhone())); !errors.Is(err, ErrCap) || creds != nil {
		t.Fatalf("crossing the cap: %v", err)
	}
	if ok, _ := is2.capLimiter().AllowN("proof-1", 1); !ok {
		t.Fatal("a refused request used up the cap")
	}
}

func TestIssueRefusalsIssueNothing(t *testing.T) {
	is, att := issuerFor(t)
	att.refuse = errors.New("not hardware")
	if creds, err := is.Issue(source(), proofsFor(t, is, ecPhone(), mlPhone())); err == nil || creds != nil {
		t.Fatal("a refused key attestation was accepted")
	}
	att.refuse = nil
	ps := proofsFor(t, is, ecPhone(), mlPhone())
	ps[1].Attestation = nil
	if creds, err := is.Issue(source(), ps); err == nil || creds != nil {
		t.Fatal("a proof without attestation was accepted")
	}
	bad := proofsFor(t, is, ecPhone(), mlPhone())
	bad[1].JWT = bad[0].JWT[:len(bad[0].JWT)-4] + "AAAA"
	if creds, err := is.Issue(source(), bad); err == nil || creds != nil {
		t.Fatal("a bad proof was accepted")
	}
}

var attestMu sync.Mutex

// Two parallel requests at 19 end at 20, never 21.
func TestCapHoldsUnderConcurrency(t *testing.T) {
	is, _ := issuerFor(t)
	is.capLimiter().AllowN("proof-1", DailyCap-1)
	a := proofsFor(t, is, ecPhone())
	b := proofsFor(t, is, mlPhone())
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, ps := range [][]ProofWithAttestation{a, b} {
		wg.Add(1)
		go func(i int, ps []ProofWithAttestation) {
			defer wg.Done()
			_, errs[i] = is.Issue(source(), ps)
		}(i, ps)
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("want exactly one refusal, got %v and %v", errs[0], errs[1])
	}
	if ok, _ := is.capLimiter().AllowN("proof-1", 1); ok {
		t.Fatal("the cap was exceeded")
	}
}

// The issuer takes the lifetime from the agreed table, the shortest of the
// attributes carried, never from its caller.
func TestIssueUsesAgreedLifetimes(t *testing.T) {
	is, _ := issuerFor(t)
	p := testPair(t)
	expOf := func(src Source) (int64, error) {
		creds, err := is.Issue(src, proofsFor(t, is, ecPhone()))
		if err != nil {
			return 0, err
		}
		c, err := sdjwt.Verify(creds[0], jose.GeneralPolicy{Typ: TypCredential, Pair: p.Pinned(), Verify: []string{p.ES256.Kid, p.MLDSA.Kid}},
			sdjwt.Expect{Iss: issuer, Vct: vct, Now: now, Skew: time.Minute})
		if err != nil {
			return 0, err
		}
		n, _ := c.Claims["exp"].(json.Number)
		return n.Int64()
	}
	start := time.Unix(day(now), 0)

	src := source()
	got, err := expOf(src)
	if want := month(start.Add(3 * 365 * 24 * time.Hour)); err != nil || got != want {
		t.Fatalf("email: exp %d %v, want %d", got, err, want)
	}

	src.JTI = "proof-2"
	src.Attributes["address"] = Attribute{Value: map[string]any{"postal_code": "SW1A 1AA"}, Method: "proven", Source: "card_bank"}
	got, err = expOf(src)
	if want := month(start.Add(365 * 24 * time.Hour)); err != nil || got != want {
		t.Fatalf("email+address: exp %d %v, want %d (the shortest wins)", got, err, want)
	}

	doc := Source{JTI: "proof-3", Attributes: map[string]Attribute{"sex": {Value: "F", Method: "proven", Source: "passport"}}}
	if _, err := expOf(doc); err == nil {
		t.Fatal("a document attribute with no document expiry was issued")
	}
	unknown := Source{JTI: "proof-4", Attributes: map[string]Attribute{"shoe_size": {Value: "9", Method: "proven", Source: "x"}}}
	if _, err := expOf(unknown); err == nil {
		t.Fatal("an attribute with no agreed lifetime was issued")
	}
}
