// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keyattest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

func statementKey() (*ecdsa.PrivateKey, jose.JWK) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	j := jose.ECJWK(&k.PublicKey)
	j.Kid = "idp-ka-1"
	return k, j
}

func signStatement(t *testing.T, k *ecdsa.PrivateKey, hdr map[string]any, claims map[string]any) string {
	h := map[string]any{"alg": "ES256", "typ": TypIOS, "kid": "idp-ka-1"}
	for n, v := range hdr {
		if v == nil {
			delete(h, n)
		} else {
			h[n] = v
		}
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(claims)
	in := jose.B64(hb) + "." + jose.B64(cb)
	s, err := jose.SignES256Raw(k, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + jose.B64(s)
}

func TestIOSStatement(t *testing.T) {
	sk, sj := statementKey()
	now := time.Now()
	ios := &IOS{Keys: func() []jose.JWK { return []jose.JWK{sj} }, Now: func() time.Time { return now }, Skew: time.Minute}
	hk, _ := ecHolder()
	tp, _ := hk.JWK.Thumbprint()
	claims := func() map[string]any {
		return map[string]any{"key_hash": tp, "c_nonce": "n", "platform": "ios", "iat": now.Unix()}
	}
	if err := ios.Check(hk, "n", signStatement(t, sk, nil, claims())); err != nil {
		t.Fatal(err)
	}
	other, _ := ecHolder()
	bad := map[string]string{
		"other key":   signStatement(t, sk, nil, claims()),
		"other nonce": signStatement(t, sk, nil, claims()),
	}
	if err := ios.Check(other, "n", bad["other key"]); err == nil {
		t.Error("other key: accepted")
	}
	if err := ios.Check(hk, "m", bad["other nonce"]); err == nil {
		t.Error("other nonce: accepted")
	}
	bend := map[string]func(h, c map[string]any){
		"old":         func(h, c map[string]any) { c["iat"] = now.Add(-IOSMaxAge - time.Second).Unix() },
		"future":      func(h, c map[string]any) { c["iat"] = now.Add(2 * time.Minute).Unix() },
		"android":     func(h, c map[string]any) { c["platform"] = "android" },
		"extra claim": func(h, c map[string]any) { c["device"] = "x" },
		"no iat":      func(h, c map[string]any) { delete(c, "iat") },
		"wrong typ":   func(h, c map[string]any) { h["typ"] = "JWT" },
		"unknown kid": func(h, c map[string]any) { h["kid"] = "other" },
		"no kid":      func(h, c map[string]any) { h["kid"] = nil },
		"crit":        func(h, c map[string]any) { h["crit"] = []string{"x"} },
		"jwk header":  func(h, c map[string]any) { h["jwk"] = sj },
	}
	for name, f := range bend {
		h, c := map[string]any{}, claims()
		f(h, c)
		if err := ios.Check(hk, "n", signStatement(t, sk, h, c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	forger, _ := statementKey()
	if err := ios.Check(hk, "n", signStatement(t, forger, nil, claims())); err == nil {
		t.Error("a forged statement accepted")
	}
}

func TestAttestorDispatch(t *testing.T) {
	ca := newCA(t)
	sk, sj := statementKey()
	a := &Attestor{Android: ca.android(fakeRevocations{}), IOS: &IOS{Keys: func() []jose.JWK { return []jose.JWK{sj} }, Skew: time.Minute}}
	hk, pub := ecHolder()
	chain, _ := json.Marshal(ca.chain(t, pub, goodSpec("n")))
	if err := a.Check(hk, "n", chain); err != nil {
		t.Fatalf("android: %v", err)
	}
	tp, _ := hk.JWK.Thumbprint()
	st, _ := json.Marshal(signStatement(t, sk, nil, map[string]any{"key_hash": tp, "c_nonce": "n", "platform": "ios", "iat": time.Now().Unix()}))
	if err := a.Check(hk, "n", st); err != nil {
		t.Fatalf("ios: %v", err)
	}
	for _, bad := range []string{``, `{}`, `42`, `[1]`, `null`} {
		if err := a.Check(hk, "n", json.RawMessage(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := (&Attestor{}).Check(hk, "n", chain); err == nil {
		t.Error("android with no checker accepted")
	}
}

// A WIA signed by the same privasys.id key is not a key attestation.
func TestWIAIsNotAStatement(t *testing.T) {
	sk, sj := statementKey()
	now := time.Now()
	ios := &IOS{Keys: func() []jose.JWK { return []jose.JWK{sj} }, Now: func() time.Time { return now }, Skew: time.Minute}
	hk, _ := ecHolder()
	tp, _ := hk.JWK.Thumbprint()
	tok := signStatement(t, sk, map[string]any{"typ": "wia+jwt"}, map[string]any{"key_hash": tp, "c_nonce": "n", "platform": "ios", "iat": now.Unix()})
	if err := ios.Check(hk, "n", tok); err == nil {
		t.Fatal("a wia+jwt accepted as a key attestation")
	}
}
