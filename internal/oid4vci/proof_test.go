// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oid4vci

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

const issuer = "https://verifier.privasys.org"

var now = time.Unix(1_800_000_000, 0)

func nonces() *Nonces {
	n := &Nonces{Now: func() time.Time { return now }}
	n.Key[0] = 1
	return n
}

type phone struct {
	jwk  jose.JWK
	alg  string
	sign func([]byte) ([]byte, error)
}

func ecPhone() phone {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return phone{jose.ECJWK(&k.PublicKey), jose.AlgES256, func(in []byte) ([]byte, error) { return jose.SignES256Raw(k, in) }}
}

func mlPhone() phone {
	k, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	return phone{jose.JWK{Kty: "AKP", Alg: jose.AlgMLDSA65, Pub: jose.B64(k.PublicKey().Bytes())}, jose.AlgMLDSA65,
		func(in []byte) ([]byte, error) { return k.Sign(nil, in, nil) }}
}

func proof(t *testing.T, p phone, hdr map[string]any, claims map[string]any) string {
	h := map[string]any{"alg": p.alg, "typ": TypProof, "jwk": p.jwk}
	for k, v := range hdr {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(claims)
	in := jose.B64(hb) + "." + jose.B64(cb)
	s, err := p.sign([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + jose.B64(s)
}

func check(n *Nonces) ProofCheck {
	return ProofCheck{Aud: issuer, Nonces: n, Now: now, Skew: time.Minute}
}

func TestProofBothKeyTypes(t *testing.T) {
	n := nonces()
	for name, p := range map[string]phone{"P-256": ecPhone(), "ML-DSA-65": mlPhone()} {
		c, _ := n.New()
		hk, err := CheckProof(proof(t, p, nil, map[string]any{"aud": issuer, "iat": now.Unix(), "nonce": c}), check(n))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if hk.Alg != p.alg || hk.JWK.Kty != p.jwk.Kty {
			t.Fatalf("%s: %+v", name, hk)
		}
	}
}

func TestNonceWindow(t *testing.T) {
	n := nonces()
	c, _ := n.New()
	later := &Nonces{Key: n.Key, Now: func() time.Time { return now.Add(NonceValidity - time.Second) }}
	if err := later.Check(c); err != nil {
		t.Fatalf("a nonce inside its window: %v", err)
	}
	expired := &Nonces{Key: n.Key, Now: func() time.Time { return now.Add(NonceValidity) }}
	if err := expired.Check(c); !errors.Is(err, ErrInvalidNonce) {
		t.Fatal("an expired nonce was accepted")
	}
	other := &Nonces{Now: n.Now}
	other.Key[0] = 2
	if err := other.Check(c); !errors.Is(err, ErrInvalidNonce) {
		t.Fatal("a nonce from another key was accepted")
	}
	raw, _ := jose.UnB64(c)
	raw[3] ^= 1
	if err := n.Check(jose.B64(raw)); !errors.Is(err, ErrInvalidNonce) {
		t.Fatal("a nonce with a moved expiry was accepted")
	}
	// A proof signed now and sent 23 hours later is accepted.
	p := ecPhone()
	tok := proof(t, p, nil, map[string]any{"aud": issuer, "iat": now.Unix(), "nonce": c})
	late := ProofCheck{Aud: issuer, Nonces: later, Now: now.Add(23 * time.Hour), Skew: time.Minute}
	if _, err := CheckProof(tok, late); err != nil {
		t.Fatalf("a proof sent later inside the window: %v", err)
	}
	if _, err := CheckProof(tok, ProofCheck{Aud: issuer, Nonces: expired, Now: now.Add(NonceValidity), Skew: time.Minute}); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("an expired nonce should be invalid_nonce, got %v", err)
	}
}

func TestProofRefusals(t *testing.T) {
	n := nonces()
	c, _ := n.New()
	p := ecPhone()
	ml := mlPhone()
	good := map[string]any{"aud": issuer, "iat": now.Unix(), "nonce": c}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = v
		return m
	}
	ecPriv := p.jwk
	privJWK := map[string]any{"kty": "EC", "crv": "P-256", "x": ecPriv.X, "y": ecPriv.Y, "d": "AAAA"}
	cases := map[string]string{
		"wrong typ":          proof(t, p, map[string]any{"typ": "JWT"}, good),
		"kid instead of jwk": proof(t, p, map[string]any{"jwk": nil, "kid": "k1"}, good),
		"kid and jwk":        proof(t, p, map[string]any{"kid": "k1"}, good),
		"x5c":                proof(t, p, map[string]any{"x5c": []string{"MII"}}, good),
		"crit":               proof(t, p, map[string]any{"crit": []string{"x"}}, good),
		"private jwk":        proof(t, p, map[string]any{"jwk": privJWK}, good),
		"ES256 on ML-DSA":    proof(t, ml, map[string]any{"alg": jose.AlgES256}, good),
		"ML-DSA on P-256":    proof(t, p, map[string]any{"alg": jose.AlgMLDSA65}, good),
		"RS256":              proof(t, p, map[string]any{"alg": "RS256"}, good),
		"other issuer":       proof(t, p, nil, with("aud", "https://evil")),
		"array aud":          proof(t, p, nil, with("aud", []string{issuer})),
		"iat in future":      proof(t, p, nil, with("iat", now.Add(time.Hour).Unix())),
		"iat too old":        proof(t, p, nil, with("iat", now.Add(-25*time.Hour).Unix())),
		"no nonce":           proof(t, p, nil, with("nonce", "")),
		"forged nonce":       proof(t, p, nil, with("nonce", jose.B64(make([]byte, 56)))),
	}
	// Signed by another key than the jwk names.
	other := ecPhone()
	swapped := other
	swapped.jwk = p.jwk
	cases["signed by another key"] = proof(t, swapped, nil, good)
	// ML-DSA signed with a context.
	k, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ctx := phone{jose.JWK{Kty: "AKP", Alg: jose.AlgMLDSA65, Pub: jose.B64(k.PublicKey().Bytes())}, jose.AlgMLDSA65,
		func(in []byte) ([]byte, error) { return k.Sign(nil, in, &mldsa.Options{Context: "x"}) }}
	cases["ML-DSA with a context"] = proof(t, ctx, nil, good)
	for name, tok := range cases {
		if _, err := CheckProof(tok, check(n)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
