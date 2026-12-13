// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"errors"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/sdjwt"
)

type fakeAttest struct {
	refuse error
	nonces []string
}

func (f *fakeAttest) Check(k HolderKey, nonce, att string) error {
	f.nonces = append(f.nonces, nonce)
	if att == "" {
		return errors.New("no attestation")
	}
	return f.refuse
}

type fakeStatus struct{ next int }

func (f *fakeStatus) Allocate() (int, string, error) {
	f.next += 1000
	return f.next, "https://verifier.privasys.org/status/1", nil
}

type rec struct {
	jti string
	idx int
	at  time.Time
}

type fakeRecord struct{ recs []rec }

func (f *fakeRecord) CountSince(jti string, t time.Time) (int, error) {
	n := 0
	for _, r := range f.recs {
		if r.jti == jti && !r.at.Before(t) {
			n++
		}
	}
	return n, nil
}
func (f *fakeRecord) Record(jti string, idx int, uri string, at time.Time) error {
	f.recs = append(f.recs, rec{jti, idx, at})
	return nil
}

type fakeLog struct {
	digests [][32]byte
	fail    error
}

func (f *fakeLog) Append(d [32]byte) (int64, error) {
	if f.fail != nil {
		return 0, f.fail
	}
	f.digests = append(f.digests, d)
	return int64(len(f.digests) - 1), nil
}

func issuerFor(t *testing.T) (*Issuer, *fakeAttest, *fakeRecord, *fakeLog) {
	p := testPair(t)
	a, r, l := &fakeAttest{}, &fakeRecord{}, &fakeLog{}
	return &Issuer{
		Iss: issuer, Vct: vct, Signers: p.Signers(), Nonces: nonces(),
		Attest: a, Status: &fakeStatus{}, Record: r, Log: l,
		Now: func() time.Time { return now }, Skew: time.Minute,
	}, a, r, l
}

func source() Source {
	return Source{JTI: "proof-1", Lifetime: 400 * 24 * time.Hour, Attributes: map[string]Attribute{
		"email": {Value: "a@example.org", Method: "proven", Source: "google"},
	}}
}

func proofsFor(t *testing.T, is *Issuer, phones ...phone) []ProofWithAttestation {
	var out []ProofWithAttestation
	for _, p := range phones {
		c, _ := is.Nonces.New()
		out = append(out, ProofWithAttestation{
			JWT:         proof(t, p, nil, map[string]any{"aud": issuer, "iat": now.Unix(), "nonce": c}),
			Attestation: "att",
		})
	}
	return out
}

func TestIssueOnePerProof(t *testing.T) {
	is, att, recs, log := issuerFor(t)
	creds, err := is.Issue(source(), proofsFor(t, is, ecPhone(), mlPhone(), ecPhone()))
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 3 || len(log.digests) != 3 || len(recs.recs) != 3 || len(att.nonces) != 3 {
		t.Fatalf("creds %d, logged %d, recorded %d, attested %d", len(creds), len(log.digests), len(recs.recs), len(att.nonces))
	}
	p := testPair(t)
	for _, c := range creds {
		if _, err := sdjwt.Verify(c, jose.GeneralPolicy{Typ: TypCredential, Pair: p.Pinned(), Verify: []string{p.ES256.Kid, p.MLDSA.Kid}},
			sdjwt.Expect{Iss: issuer, Vct: vct, Now: now, Skew: time.Minute, Status: true}); err != nil {
			t.Fatalf("an issued credential does not verify: %v", err)
		}
	}
}

func TestIssueGuards(t *testing.T) {
	is, _, _, _ := issuerFor(t)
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

func TestIssueDailyCap(t *testing.T) {
	is, _, recs, _ := issuerFor(t)
	for i := 0; i < DailyCap-1; i++ {
		recs.recs = append(recs.recs, rec{"proof-1", i, now.Add(-time.Hour)})
	}
	// An old issuance, more than 24 h ago, does not count.
	recs.recs = append(recs.recs, rec{"proof-1", 99, now.Add(-25 * time.Hour)})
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
	is2, _, recs2, log2 := issuerFor(t)
	for i := 0; i < DailyCap-1; i++ {
		recs2.recs = append(recs2.recs, rec{"proof-1", i, now})
	}
	if _, err := is2.Issue(source(), proofsFor(t, is2, ecPhone(), mlPhone())); !errors.Is(err, ErrCap) || len(log2.digests) != 0 {
		t.Fatalf("crossing the cap: %v (logged %d)", err, len(log2.digests))
	}
}

func TestIssueRefusalsIssueNothing(t *testing.T) {
	is, att, recs, log := issuerFor(t)
	att.refuse = errors.New("not hardware")
	if _, err := is.Issue(source(), proofsFor(t, is, ecPhone(), mlPhone())); err == nil {
		t.Fatal("a refused key attestation was accepted")
	}
	att.refuse = nil
	ps := proofsFor(t, is, ecPhone(), mlPhone())
	ps[1].Attestation = ""
	if _, err := is.Issue(source(), ps); err == nil {
		t.Fatal("a proof without attestation was accepted")
	}
	bad := proofsFor(t, is, ecPhone(), mlPhone())
	bad[1].JWT = bad[0].JWT[:len(bad[0].JWT)-4] + "AAAA"
	if _, err := is.Issue(source(), bad); err == nil {
		t.Fatal("a bad proof was accepted")
	}
	if len(log.digests) != 0 || len(recs.recs) != 0 {
		t.Fatal("something was issued from a refused request")
	}
	// The log refusing stops the credential being returned.
	log.fail = errors.New("anchor down")
	if creds, err := is.Issue(source(), proofsFor(t, is, ecPhone())); err == nil || creds != nil {
		t.Fatal("a credential was returned without being logged")
	}
}
