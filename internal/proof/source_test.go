// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package proof

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

func pair(t *testing.T, b byte) *keys.Pair {
	k := bytes.Repeat([]byte{b}, 32)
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

var now = time.Unix(1_800_000_000, 0)

func sample() SourceProof {
	return SourceProof{
		JTI: "jti-1", Iss: "https://verifier", Source: "google",
		Attributes: map[string]SourceAttribute{
			"email":       {Value: "a@example.org", Method: Proven},
			"given_name":  {Value: "Ada", Method: Observed},
			"family_name": {Value: "Lovelace", Method: Observed},
		},
		MaterialAt: now.Add(-time.Hour), Evidence: map[string]any{"kid": "g1"},
		Holder: Binding{Commitment: "c1", Device: "d1"},
		Now:    now, Lifetime: 365 * 24 * time.Hour,
	}
}

// keep returns the token with only the named disclosures.
func keep(t *testing.T, g *jose.General, names ...string) []byte {
	c := *g
	c.Signatures = append([]jose.GeneralSignature(nil), g.Signatures...)
	first := c.Signatures[0]
	var kept []string
	for _, d := range first.Header["disclosures"].([]string) {
		raw, _ := jose.UnB64(d)
		var arr []any
		json.Unmarshal(raw, &arr)
		for _, n := range names {
			if arr[1] == n {
				kept = append(kept, d)
			}
		}
	}
	first.Header = map[string]any{"disclosures": kept}
	c.Signatures[0] = first
	raw, _ := json.Marshal(c)
	return raw
}

func TestSourceProofRoundTripAndPartialShare(t *testing.T) {
	p := pair(t, 0x0b)
	g, err := IssueSource(sample(), p.Signers())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(g)
	v, err := VerifySource(raw, p.Pinned(), "https://verifier", now, true)
	if err != nil {
		t.Fatal(err)
	}
	if v.JTI != "jti-1" || v.Source != "google" || v.Holder.Device != "d1" || len(v.Attributes) != 3 {
		t.Fatalf("%+v", v)
	}
	// A third party shown only the email sees only the email.
	v, err = VerifySource(keep(t, g, "email"), p.Pinned(), "https://verifier", now, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Attributes) != 1 || v.Attributes["email"].Value != "a@example.org" {
		t.Fatalf("partial share: %+v", v.Attributes)
	}
}

func TestSourceProofRefusals(t *testing.T) {
	p := pair(t, 0x0b)
	g, _ := IssueSource(sample(), p.Signers())
	raw, _ := json.Marshal(g)
	if _, err := VerifySource(raw, pair(t, 0x0c).Pinned(), "https://verifier", now, true); err == nil {
		t.Error("a proof from another verifier's keys was accepted")
	}
	if _, err := VerifySource(raw, p.Pinned(), "https://other", now, true); err == nil {
		t.Error("another issuer was accepted")
	}
	if _, err := VerifySource(raw, p.Pinned(), "https://verifier", now.Add(400*24*time.Hour), true); err == nil {
		t.Error("an expired proof was accepted")
	}
	// One signature stripped: both are required.
	var m map[string]any
	json.Unmarshal(raw, &m)
	m["signatures"] = m["signatures"].([]any)[:1]
	stripped, _ := json.Marshal(m)
	if _, err := VerifySource(stripped, p.Pinned(), "https://verifier", now, true); err == nil {
		t.Error("a proof with one signature was accepted")
	}
	bad := sample()
	bad.Attributes["x"] = SourceAttribute{Value: 1, Method: "guessed"}
	if _, err := IssueSource(bad, p.Signers()); err == nil {
		t.Error("an unknown method was signed")
	}
	noDevice := sample()
	noDevice.Holder.Device = ""
	if _, err := IssueSource(noDevice, p.Signers()); err == nil {
		t.Error("a proof without a device binding was signed")
	}
}

// Security: a third-party presentation of only the email reveals no jti,
// holder, evidence or material_at, and the verifier's own check requires
// jti and holder.
func TestThirdPartySeesNothingHolderUnique(t *testing.T) {
	p := pair(t, 0x0b)
	g, _ := IssueSource(sample(), p.Signers())
	raw, _ := jose.UnB64(g.Payload)
	var plain map[string]any
	json.Unmarshal(raw, &plain)
	for _, k := range []string{"jti", "holder", "evidence", "material_at", "rebound_from"} {
		if _, ok := plain[k]; ok {
			t.Errorf("%q is a plain claim", k)
		}
	}
	for k := range plain {
		switch k {
		case "iss", "vct", "iat", "exp", "source", "_sd", "_sd_alg":
		default:
			t.Errorf("unexpected plain claim %q", k)
		}
	}
	if iat := int64(plain["iat"].(float64)); iat%86400 != 0 {
		t.Error("iat is not rounded to the day")
	}
	if exp := time.Unix(int64(plain["exp"].(float64)), 0).UTC(); exp.Day() != 1 {
		t.Error("exp is not the first of a month")
	}
	emailOnly := keep(t, g, "email")
	v, err := VerifySource(emailOnly, p.Pinned(), "https://verifier", now, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.JTI != "" || v.Holder.Device != "" || v.Holder.Commitment != "" || len(v.Attributes) != 1 {
		t.Fatalf("the third party learned %+v", v)
	}
	if _, err := VerifySource(emailOnly, p.Pinned(), "https://verifier", now, true); err == nil {
		t.Fatal("the verifier's own check accepted a proof withholding jti and holder")
	}
	full := keep(t, g, "email", "jti", "holder")
	if v, err := VerifySource(full, p.Pinned(), "https://verifier", now, true); err != nil || v.JTI != "jti-1" {
		t.Fatalf("the verifier's own check: %v", err)
	}
	// Documents expiring in the same month give the same exp.
	exps := map[float64]bool{}
	for _, d := range []int{2, 19} {
		s := sample()
		s.Lifetime = 20 * 365 * 24 * time.Hour
		s.DocExpiry = time.Date(2032, 3, d, 0, 0, 0, 0, time.UTC)
		g, _ := IssueSource(s, p.Signers())
		raw, _ := jose.UnB64(g.Payload)
		var m map[string]any
		json.Unmarshal(raw, &m)
		exps[m["exp"].(float64)] = true
	}
	if len(exps) != 1 {
		t.Fatal("documents expiring in the same month gave different exp")
	}
	reserved := sample()
	reserved.Attributes["jti"] = SourceAttribute{Value: "x", Method: Proven}
	if _, err := IssueSource(reserved, p.Signers()); err == nil {
		t.Fatal("an attribute named jti was signed")
	}
}
