// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/sdjwt"
)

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

const vct = "https://vct.privasys.org/verified-attributes/v1"

func spec(h HolderKey, idx int) Spec {
	return Spec{
		Iss: issuer, Vct: vct, Holder: h,
		Attributes: map[string]Attribute{
			"email":          {Value: "a@example.org", Method: "proven", Source: "google"},
			"email_verified": {Value: true, Method: "proven", Source: "google"},
		},
		Lifetime:  400 * 24 * time.Hour,
		StatusIdx: idx, StatusURI: "https://verifier.privasys.org/status/1",
		Now: now.Add(13*time.Hour + 17*time.Minute + 3*time.Second),
	}
}

func payloadOf(t *testing.T, g *jose.General) map[string]any {
	raw, _ := jose.UnB64(g.Payload)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBuildVerifies(t *testing.T) {
	p := testPair(t)
	ph := ecPhone()
	g, err := Build(spec(HolderKey{JWK: ph.jwk, Alg: ph.alg}, 7), p.Signers())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(g)
	c, err := sdjwt.Verify(raw, jose.GeneralPolicy{Typ: TypCredential, Pair: p.Pinned(), Verify: []string{p.ES256.Kid, p.MLDSA.Kid}},
		sdjwt.Expect{Iss: issuer, Vct: vct, Now: now.Add(14 * time.Hour), Skew: time.Minute, Status: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Disclosed) != 2 {
		t.Fatalf("disclosed %v", c.Disclosed)
	}
	for _, forbidden := range []string{"sub", "jti", "proof", "nbf", "device", "wallet", "measurement"} {
		if _, ok := c.Claims[forbidden]; ok {
			t.Errorf("the credential carries %q", forbidden)
		}
	}
	m := payloadOf(t, g)
	if iat := int64(m["iat"].(float64)); iat%86400 != 0 {
		t.Errorf("iat %d is not rounded to the day", iat)
	}
	if exp := time.Unix(int64(m["exp"].(float64)), 0).UTC(); exp.Day() != 1 || exp.Hour() != 0 {
		t.Errorf("exp %v is not the first of a month", exp)
	}
}

// Security's unlinkability test: two credentials issued together share no
// field except vct, iss, the day-rounded times, _sd_alg and the kids; the
// attribute values are inside disclosures with fresh salts.
func TestTwoCredentialsAreUnlinkable(t *testing.T) {
	p := testPair(t)
	a, b := ecPhone(), mlPhone()
	ga, _ := Build(spec(HolderKey{JWK: a.jwk, Alg: a.alg}, 11), p.Signers())
	gb, _ := Build(spec(HolderKey{JWK: b.jwk, Alg: b.alg}, 90210), p.Signers())
	pa, pb := payloadOf(t, ga), payloadOf(t, gb)
	shared := map[string]bool{"vct": true, "iss": true, "iat": true, "exp": true, "_sd_alg": true}
	for k, va := range pa {
		vb, ok := pb[k]
		if !ok {
			t.Fatalf("field %q only in one credential", k)
		}
		if shared[k] {
			continue
		}
		if reflect.DeepEqual(va, vb) {
			t.Errorf("field %q is the same in both credentials", k)
		}
	}
	// No _sd digest and no disclosure is shared either.
	da := map[string]bool{}
	for _, x := range pa["_sd"].([]any) {
		da[x.(string)] = true
	}
	for _, x := range pb["_sd"].([]any) {
		if da[x.(string)] {
			t.Error("a digest is shared")
		}
	}
	dsa := ga.Signatures[0].Header["disclosures"].([]string)
	dsb := gb.Signatures[0].Header["disclosures"].([]string)
	for _, x := range dsa {
		for _, y := range dsb {
			if x == y {
				t.Error("a disclosure is shared")
			}
		}
	}
}

func TestBuildRefusals(t *testing.T) {
	p := testPair(t)
	ph := ecPhone()
	h := HolderKey{JWK: ph.jwk, Alg: ph.alg}
	expired := spec(h, 1)
	expired.DocExpiry = expired.Now.Add(time.Hour) // rounds down below now
	noMethod := spec(h, 1)
	noMethod.Attributes = map[string]Attribute{"email": {Value: "a@b", Source: "google"}}
	noStatus := spec(h, 1)
	noStatus.StatusURI = ""
	noLife := spec(h, 1)
	noLife.Lifetime = 0
	shortLife := spec(h, 1)
	shortLife.Lifetime = 30 * 24 * time.Hour
	for name, s := range map[string]Spec{"already expired": expired, "no method": noMethod, "no status": noStatus, "no lifetime": noLife, "lifetime under two months": shortLife} {
		if _, err := Build(s, p.Signers()); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}

// Security: holders whose documents expire on different days of the same
// month get the same exp, so the document's expiry cannot link them.
func TestDocumentExpiryRevealsOnlyItsMonth(t *testing.T) {
	p := testPair(t)
	exps := map[float64]bool{}
	for _, dayOfMonth := range []int{3, 17, 28} {
		ph := ecPhone()
		s := spec(HolderKey{JWK: ph.jwk, Alg: ph.alg}, dayOfMonth)
		s.DocExpiry = time.Date(2031, 5, dayOfMonth, 0, 0, 0, 0, time.UTC)
		s.Lifetime = 20 * 365 * 24 * time.Hour
		g, err := Build(s, p.Signers())
		if err != nil {
			t.Fatal(err)
		}
		exps[payloadOf(t, g)["exp"].(float64)] = true
	}
	if len(exps) != 1 {
		t.Fatalf("documents expiring in the same month gave %d different exp values", len(exps))
	}
	for e := range exps {
		if got := time.Unix(int64(e), 0).UTC(); !got.Equal(time.Date(2031, 5, 1, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("exp %v, want 2031-05-01", got)
		}
	}
	// Without a document, exp is a set time after the day's iat (month-floored).
	ph := ecPhone()
	s := spec(HolderKey{JWK: ph.jwk, Alg: ph.alg}, 1)
	g, _ := Build(s, p.Signers())
	want := month(time.Unix(day(s.Now), 0).Add(s.Lifetime))
	if int64(payloadOf(t, g)["exp"].(float64)) != want {
		t.Fatal("exp is not min(iat + lifetime) floored to the month")
	}
}

func TestDocumentExpiringThisMonthIsRefusedClearly(t *testing.T) {
	p := testPair(t)
	ph := ecPhone()
	s := spec(HolderKey{JWK: ph.jwk, Alg: ph.alg}, 1)
	u := s.Now.UTC()
	s.DocExpiry = time.Date(u.Year(), u.Month(), 28, 0, 0, 0, 0, time.UTC)
	if s.DocExpiry.Before(s.Now) {
		s.DocExpiry = s.Now.Add(time.Hour)
	}
	if _, err := Build(s, p.Signers()); !errors.Is(err, ErrDocExpiresThisMonth) {
		t.Fatalf("want ErrDocExpiresThisMonth, got %v", err)
	}
}

// A credential never outlives the source proof it came from.
func TestBuildCappedBySourceProof(t *testing.T) {
	p := testPair(t)
	ph := ecPhone()
	s := spec(HolderKey{JWK: ph.jwk, Alg: ph.alg}, 1)
	s.Lifetime = 3 * 365 * 24 * time.Hour
	u := s.Now.UTC()
	s.NotAfter = time.Date(u.Year(), u.Month()+5, 1, 0, 0, 0, 0, time.UTC)
	g, err := Build(s, p.Signers())
	if err != nil {
		t.Fatal(err)
	}
	if got := int64(payloadOf(t, g)["exp"].(float64)); got != s.NotAfter.Unix() {
		t.Fatalf("exp %d, want the source proof's %d", got, s.NotAfter.Unix())
	}
	s.NotAfter = time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	if _, err := Build(s, p.Signers()); !errors.Is(err, ErrSourceExpired) {
		t.Fatalf("source proof ending now: %v", err)
	}
}
