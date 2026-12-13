// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package sdjwt

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

func testPair(t *testing.T) *keys.Pair {
	key := bytes.Repeat([]byte{0x0b}, 32)
	p, err := keys.DerivePair(func(msg []byte) ([]byte, error) {
		m := hmac.New(sha256.New, key)
		m.Write(msg)
		return m.Sum(nil), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	open := func() error { return nil }
	p.ES256.Gate, p.MLDSA.Gate = open, open
	return p
}

const typ = "dc+sd-jwt"

func policy(p *keys.Pair) jose.GeneralPolicy {
	return jose.GeneralPolicy{Typ: typ, Pair: p.Pinned(), Verify: []string{p.ES256.Kid, p.MLDSA.Kid}}
}

// holder is a phone key: ES256 or ML-DSA-65.
type holder struct {
	jwk  jose.JWK
	sign func(input []byte) ([]byte, error)
	alg  string
}

func ecHolder(t *testing.T) holder {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return holder{jose.ECJWK(&k.PublicKey), func(in []byte) ([]byte, error) { return jose.SignES256Raw(k, in) }, jose.AlgES256}
}

func mlHolder(t *testing.T) holder {
	k, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	return holder{jose.JWK{Kty: "AKP", Alg: jose.AlgMLDSA65, Pub: jose.B64(k.PublicKey().Bytes())},
		func(in []byte) ([]byte, error) { return k.Sign(nil, in, nil) }, jose.AlgMLDSA65}
}

func issue(t *testing.T, p *keys.Pair, h holder) *jose.General {
	g, err := Issue(typ,
		map[string]any{"iss": "https://verifier", "vct": "privasys:email", "cnf": map[string]any{"jwk": h.jwk}},
		map[string]any{"email": "a@example.org", "email_verified": true},
		p.Signers())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// present keeps the disclosures named by keep (indices) and adds a KB-JWT
// built by kb (which receives the sd_hash input), returning the JSON.
func present(t *testing.T, g *jose.General, keep []int, kb func(sdHashInput string) string) []byte {
	c := *g
	c.Signatures = append([]jose.GeneralSignature(nil), g.Signatures...)
	first := c.Signatures[0]
	all, _ := first.Header["disclosures"].([]string)
	var kept []string
	for _, i := range keep {
		kept = append(kept, all[i])
	}
	first.Header = map[string]any{}
	if len(kept) > 0 {
		first.Header["disclosures"] = kept
	}
	in := first.Protected + "." + c.Payload + "." + first.Signature + "~"
	for _, d := range kept {
		in += d + "~"
	}
	if kb != nil {
		first.Header["kb_jwt"] = kb(in)
	}
	if len(first.Header) == 0 {
		first.Header = nil
	}
	c.Signatures[0] = first
	raw, _ := json.Marshal(c)
	return raw
}

func kbJWT(t *testing.T, h holder, claims map[string]any, alg string) string {
	hdr, _ := json.Marshal(jose.Header{Alg: alg, Typ: TypKB})
	body, _ := jose.Canonical(claims)
	in := jose.B64(hdr) + "." + jose.B64(body)
	s, err := h.sign([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + jose.B64(s)
}

func sdHash(in string) string {
	h := sha256.Sum256([]byte(in))
	return jose.B64(h[:])
}

var now = time.Unix(1_800_000_000, 0)

func check() KBCheck {
	return KBCheck{Aud: "https://app", Nonce: "n-1", Now: now, Window: 5 * time.Minute}
}

func goodKB(t *testing.T, h holder) func(string) string {
	return func(in string) string {
		return kbJWT(t, h, map[string]any{"aud": "https://app", "nonce": "n-1", "iat": now.Unix(), "sd_hash": sdHash(in)}, h.alg)
	}
}

func TestIssueAndPresentSubset(t *testing.T) {
	p := testPair(t)
	for name, h := range map[string]holder{"P-256": ecHolder(t), "ML-DSA-65": mlHolder(t)} {
		g := issue(t, p, h)
		raw := present(t, g, []int{0}, goodKB(t, h))
		c, err := Verify(raw, policy(p))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(c.Disclosed) != 1 {
			t.Fatalf("%s: disclosed %v", name, c.Disclosed)
		}
		if err := VerifyKB(c, check()); err != nil {
			t.Fatalf("%s holder: %v", name, err)
		}
	}
}

func TestDisclosureRefusals(t *testing.T) {
	p := testPair(t)
	h := ecHolder(t)
	g := issue(t, p, h)
	all := g.Signatures[0].Header["disclosures"].([]string)
	foreign, _ := NewDisclosure("email", "b@example.org")
	cases := map[string][]string{
		"a disclosure matching no digest": {foreign},
		"the same disclosure twice":       {all[0], all[0]},
	}
	for name, ds := range cases {
		c := *g
		c.Signatures = append([]jose.GeneralSignature(nil), g.Signatures...)
		c.Signatures[0].Header = map[string]any{"disclosures": ds}
		raw, _ := json.Marshal(c)
		if _, err := Verify(raw, policy(p)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A disclosure for a name that is also plain, signed by the issuer.
	d, _ := NewDisclosure("email", "x@example.org")
	body, _ := jose.Canonical(map[string]any{"iss": "i", "email": "plain@example.org", "_sd": []string{digestOf(d)}, "_sd_alg": SDAlg})
	sg, _ := jose.SignGeneral(typ, body, []string{d}, "", p.Signers()...)
	raw, _ := json.Marshal(sg)
	if _, err := Verify(raw, policy(p)); err == nil {
		t.Error("a disclosed name that is also plain was accepted")
	}
	// A reserved name smuggled in a disclosure.
	salt := jose.B64([]byte("0123456789abcdef"))
	rd, _ := json.Marshal([]any{salt, "cnf", map[string]any{"jwk": "x"}})
	rds := jose.B64(rd)
	body, _ = jose.Canonical(map[string]any{"iss": "i", "_sd": []string{digestOf(rds)}, "_sd_alg": SDAlg})
	sg, _ = jose.SignGeneral(typ, body, []string{rds}, "", p.Signers()...)
	raw, _ = json.Marshal(sg)
	if _, err := Verify(raw, policy(p)); err == nil {
		t.Error("a disclosure of cnf was accepted")
	}
	// Another digest algorithm.
	body, _ = jose.Canonical(map[string]any{"iss": "i", "_sd": []string{digestOf(d)}, "_sd_alg": "sha-512"})
	sg, _ = jose.SignGeneral(typ, body, []string{d}, "", p.Signers()...)
	raw, _ = json.Marshal(sg)
	if _, err := Verify(raw, policy(p)); err == nil {
		t.Error("_sd_alg sha-512 was accepted")
	}
}

func digestOf(d string) string { return digest(d) }

func TestKBRefusals(t *testing.T) {
	p := testPair(t)
	h := ecHolder(t)
	other := ecHolder(t)
	g := issue(t, p, h)
	base := map[string]any{"aud": "https://app", "nonce": "n-1", "iat": now.Unix()}
	with := func(k string, v any) claimMap {
		m := map[string]any{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	cases := map[string]func(in string) string{
		"other audience": func(in string) string {
			return kbJWT(t, h, with("aud", "https://evil").merge("sd_hash", sdHash(in)), jose.AlgES256)
		},
		"other nonce": func(in string) string {
			return kbJWT(t, h, with("nonce", "n-2").merge("sd_hash", sdHash(in)), jose.AlgES256)
		},
		"iat too old": func(in string) string {
			return kbJWT(t, h, with("iat", now.Add(-10*time.Minute).Unix()).merge("sd_hash", sdHash(in)), jose.AlgES256)
		},
		"iat in the future": func(in string) string {
			return kbJWT(t, h, with("iat", now.Add(10*time.Minute).Unix()).merge("sd_hash", sdHash(in)), jose.AlgES256)
		},
		"sd_hash over all disclosures, one presented": func(in string) string {
			full := g.Signatures[0].Protected + "." + g.Payload + "." + g.Signatures[0].Signature + "~"
			for _, d := range g.Signatures[0].Header["disclosures"].([]string) {
				full += d + "~"
			}
			return kbJWT(t, h, with("sd_hash", sdHash(full)), jose.AlgES256)
		},
		"signed by another key": func(in string) string {
			return kbJWT(t, other, with("sd_hash", sdHash(in)), jose.AlgES256)
		},
		"array audience": func(in string) string {
			return kbJWT(t, h, with("aud", []string{"https://app"}).merge("sd_hash", sdHash(in)), jose.AlgES256)
		},
	}
	for name, kb := range cases {
		c, err := Verify(present(t, g, []int{0}, kb), policy(p))
		if err != nil {
			t.Fatalf("%s: the credential itself failed: %v", name, err)
		}
		if err := VerifyKB(c, check()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, _ := Verify(present(t, g, []int{0}, nil), policy(p))
	if err := VerifyKB(c, check()); err == nil {
		t.Error("a presentation without a KB-JWT was accepted")
	}
	// An ML-DSA holder key with a KB-JWT claiming ES256.
	mh := mlHolder(t)
	mg := issue(t, p, mh)
	mc, _ := Verify(present(t, mg, []int{0}, func(in string) string {
		return kbJWT(t, mh, with("sd_hash", sdHash(in)), jose.AlgES256)
	}), policy(p))
	if err := VerifyKB(mc, check()); err == nil {
		t.Error("ES256 alg accepted for an ML-DSA holder key")
	}
}

type claimMap map[string]any

func (m claimMap) merge(k string, v any) map[string]any {
	m[k] = v
	return m
}
