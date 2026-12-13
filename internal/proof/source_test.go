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
		Iat:    now, Exp: now.Add(365 * 24 * time.Hour),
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
	v, err := VerifySource(raw, p.Pinned(), "https://verifier", now)
	if err != nil {
		t.Fatal(err)
	}
	if v.JTI != "jti-1" || v.Source != "google" || v.Holder.Device != "d1" || len(v.Attributes) != 3 {
		t.Fatalf("%+v", v)
	}
	// A third party shown only the email sees only the email.
	v, err = VerifySource(keep(t, g, "email"), p.Pinned(), "https://verifier", now)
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
	if _, err := VerifySource(raw, pair(t, 0x0c).Pinned(), "https://verifier", now); err == nil {
		t.Error("a proof from another verifier's keys was accepted")
	}
	if _, err := VerifySource(raw, p.Pinned(), "https://other", now); err == nil {
		t.Error("another issuer was accepted")
	}
	if _, err := VerifySource(raw, p.Pinned(), "https://verifier", now.Add(400*24*time.Hour)); err == nil {
		t.Error("an expired proof was accepted")
	}
	// One signature stripped: both are required.
	var m map[string]any
	json.Unmarshal(raw, &m)
	m["signatures"] = m["signatures"].([]any)[:1]
	stripped, _ := json.Marshal(m)
	if _, err := VerifySource(stripped, p.Pinned(), "https://verifier", now); err == nil {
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
