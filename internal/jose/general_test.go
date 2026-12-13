// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

type testSigner struct {
	kid, alg string
	sign     func([]byte) ([]byte, error)
}

func (t testSigner) Kid() string                       { return t.kid }
func (t testSigner) Alg() string                       { return t.alg }
func (t testSigner) SignRaw(in []byte) ([]byte, error) { return t.sign(in) }

type fixture struct {
	ec      *ecdsa.PrivateKey
	ml      *mldsa.PrivateKey
	signers []RawSigner
	pair    []PinnedKey
}

func newFixture(t *testing.T) *fixture {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{
		ec: ec, ml: ml,
		signers: []RawSigner{
			testSigner{"kid-es", AlgES256, func(in []byte) ([]byte, error) { return SignES256Raw(ec, in) }},
			testSigner{"kid-ml", AlgMLDSA65, func(in []byte) ([]byte, error) { return ml.Sign(nil, in, nil) }},
		},
		pair: []PinnedKey{
			{Kid: "kid-es", Alg: AlgES256, Key: &ec.PublicKey},
			{Kid: "kid-ml", Alg: AlgMLDSA65, Key: ml.PublicKey()},
		},
	}
}

const testTyp = "dc+sd-jwt"

func (f *fixture) dual() GeneralPolicy {
	return GeneralPolicy{Typ: testTyp, Pair: f.pair, Verify: []string{"kid-es", "kid-ml"}}
}

func (f *fixture) token(t *testing.T) []byte {
	g, err := SignGeneral(testTyp, []byte(`{"iss":"x"}`), []string{"WyJzIiwiYSIsMV0"}, "", f.signers...)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(g)
	return raw
}

// mutate decodes the token, lets fn change it, and re-encodes.
func mutate(t *testing.T, raw []byte, fn func(m map[string]any)) []byte {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	out, _ := json.Marshal(m)
	return out
}

func sigs(m map[string]any) []any { return m["signatures"].([]any) }
func sig(m map[string]any, i int) map[string]any {
	return sigs(m)[i].(map[string]any)
}

func TestGeneralDualVerifies(t *testing.T) {
	f := newFixture(t)
	v, err := VerifyGeneral(f.token(t), f.dual())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Verified) != 2 || len(v.Disclosures) != 1 || string(v.Payload) != `{"iss":"x"}` {
		t.Fatalf("%+v", v)
	}
	if strings.Count(v.Compact, ".") != 2 {
		t.Fatal("compact form of the first signature is wrong")
	}
}

func TestGeneralES256OnlyPolicy(t *testing.T) {
	f := newFixture(t)
	pol := GeneralPolicy{Typ: testTyp, Pair: f.pair, Verify: []string{"kid-es"}}
	v, err := VerifyGeneral(f.token(t), pol)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Verified) != 1 || v.Verified[0] != "kid-es" {
		t.Fatalf("verified %v", v.Verified)
	}
	// The unverified signature must still name the pair's ML-DSA kid and alg.
	bad := mutate(t, f.token(t), func(m map[string]any) {
		sig(m, 1)["protected"] = B64([]byte(`{"alg":"ES256","kid":"kid-ml","typ":"dc+sd-jwt"}`))
	})
	if _, err := VerifyGeneral(bad, pol); err == nil {
		t.Fatal("an ES256-only verifier accepted the other signature with the wrong alg")
	}
}

func TestGeneralRefusals(t *testing.T) {
	f := newFixture(t)
	good := f.token(t)
	ctxSig, _ := f.ml.Sign(nil, []byte("x"), &mldsa.Options{Context: "privasys"})
	cases := map[string][]byte{
		"missing ML-DSA signature": mutate(t, good, func(m map[string]any) { m["signatures"] = sigs(m)[:1] }),
		"kid outside the pair": mutate(t, good, func(m map[string]any) {
			sig(m, 1)["protected"] = B64([]byte(`{"alg":"ML-DSA-65","kid":"other","typ":"dc+sd-jwt"}`))
		}),
		"alg differs from pinned": mutate(t, good, func(m map[string]any) {
			sig(m, 0)["protected"] = B64([]byte(`{"alg":"ML-DSA-65","kid":"kid-es","typ":"dc+sd-jwt"}`))
		}),
		"alg in unprotected header": mutate(t, good, func(m map[string]any) {
			sig(m, 1)["header"] = map[string]any{"alg": "none"}
		}),
		"kid in unprotected header": mutate(t, good, func(m map[string]any) {
			sig(m, 1)["header"] = map[string]any{"kid": "kid-ml"}
		}),
		"unknown unprotected member": mutate(t, good, func(m map[string]any) {
			sig(m, 0)["header"].(map[string]any)["x5u"] = "https://evil"
		}),
		"disclosures in the second header": mutate(t, good, func(m map[string]any) {
			sig(m, 1)["header"] = map[string]any{"disclosures": []any{"a"}}
		}),
		"missing typ": mutate(t, good, func(m map[string]any) {
			sig(m, 0)["protected"] = B64([]byte(`{"alg":"ES256","kid":"kid-es"}`))
		}),
		"wrong typ": mutate(t, good, func(m map[string]any) {
			sig(m, 0)["protected"] = B64([]byte(`{"alg":"ES256","kid":"kid-es","typ":"statuslist+jwt"}`))
		}),
		"crit": mutate(t, good, func(m map[string]any) {
			sig(m, 0)["protected"] = B64([]byte(`{"alg":"ES256","kid":"kid-es","typ":"dc+sd-jwt","crit":["b64"]}`))
		}),
		"same kid twice": mutate(t, good, func(m map[string]any) {
			m["signatures"] = []any{sigs(m)[0], sigs(m)[0]}
		}),
		"flattened mixed with general": mutate(t, good, func(m map[string]any) {
			m["protected"] = sig(m, 0)["protected"]
		}),
		"tampered payload": mutate(t, good, func(m map[string]any) { m["payload"] = B64([]byte(`{"iss":"y"}`)) }),
		"ML-DSA signature with a context": mutate(t, good, func(m map[string]any) {
			sig(m, 1)["signature"] = B64(ctxSig)
		}),
		"duplicate top-level member": []byte(strings.Replace(string(good), `{"payload":`, `{"payload":"x","payload":`, 1)),
		"trailing data":              append(append([]byte{}, good...), []byte(` {}`)...),
	}
	dupHeader := mutate(t, good, func(m map[string]any) {
		sig(m, 0)["protected"] = B64([]byte(`{"alg":"ES256","alg":"ES256","kid":"kid-es","typ":"dc+sd-jwt"}`))
	})
	cases["duplicate member in a protected header"] = dupHeader
	for name, raw := range cases {
		if _, err := VerifyGeneral(raw, f.dual()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestES256SignaturesAreLowS(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	half := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	for i := 0; i < 200; i++ {
		sig, err := SignES256Raw(k, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		if new(big.Int).SetBytes(sig[32:]).Cmp(half) > 0 {
			t.Fatal("a high-s signature was emitted")
		}
		if !VerifyES256Raw(&k.PublicKey, []byte{byte(i)}, sig) {
			t.Fatal("a low-s signature does not verify")
		}
	}
}

func TestCompactMLDSA(t *testing.T) {
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	j := JWK{Kty: "AKP", Alg: "ML-DSA-65", Pub: B64(ml.PublicKey().Bytes())}
	pub, err := j.Public()
	if err != nil {
		t.Fatal(err)
	}
	h, _ := json.Marshal(Header{Alg: AlgMLDSA65, Typ: "kb+jwt"})
	input := B64(h) + "." + B64([]byte(`{"nonce":"n"}`))
	s, _ := ml.Sign(nil, []byte(input), nil)
	if _, err := VerifyWith(input+"."+B64(s), pub, "kb+jwt", nil); err != nil {
		t.Fatalf("pure ML-DSA-65 JWS refused: %v", err)
	}
	c, _ := ml.Sign(nil, []byte(input), &mldsa.Options{Context: "x"})
	if _, err := VerifyWith(input+"."+B64(c), pub, "kb+jwt", nil); err == nil {
		t.Fatal("an ML-DSA-65 JWS signed with a context was accepted")
	}
	eh, _ := json.Marshal(Header{Alg: AlgES256, Typ: "kb+jwt"})
	if _, err := VerifyWith(B64(eh)+"."+B64([]byte(`{}`))+"."+B64(s), pub, "kb+jwt", nil); err == nil {
		t.Fatal("ES256 alg accepted with an ML-DSA key")
	}
}

func TestGeneralRefusesHighS(t *testing.T) {
	f := newFixture(t)
	raw := mutate(t, f.token(t), func(m map[string]any) {
		s, _ := UnB64(sig(m, 0)["signature"].(string))
		n := elliptic.P256().Params().N
		hi := new(big.Int).Sub(n, new(big.Int).SetBytes(s[32:]))
		out := append(append([]byte{}, s[:32]...), hi.FillBytes(make([]byte, 32))...)
		if !VerifyES256Raw(&f.ec.PublicKey, []byte(sig(m, 0)["protected"].(string)+"."+m["payload"].(string)), out) {
			t.Fatal("the malleated signature should still verify mathematically")
		}
		sig(m, 0)["signature"] = B64(out)
	})
	if _, err := VerifyGeneral(raw, f.dual()); err == nil {
		t.Fatal("a high-s issuer signature was accepted")
	}
}
