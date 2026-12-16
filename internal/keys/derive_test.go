// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// testMac stands in for the vault: HMAC-SHA256 under a fixed key, so the
// derivation has known-answer vectors that the Python verifier must match.
func testMac(key []byte) Mac {
	return func(msg []byte) ([]byte, error) {
		m := hmac.New(sha256.New, key)
		m.Write(msg)
		return m.Sum(nil), nil
	}
}

var vectorKey = bytes.Repeat([]byte{0x0b}, 32)

// The known-answer vectors, shared with the Identity Verifier and the
// signature profile (section 7). A change here is a change of keys. The two
// ES256 values were also recomputed with openssl (HMAC-SHA256 over the label).
const (
	wantES256D       = "609f7cf5e7b82bc07f95f90d9b390922945813e1ae42197ade1741821c3ac67f"
	wantES256Retry1D = "ec7032d6d3fa3c1f9422d66f507b8c9cdc64b1553af3acc299590c31df0ebd5f"
	wantMLDSAPubHash = "97b8cf578e904988dfe8d8a2b40f158d205aa3ae7349e39e1913d05f11c63cf5"
)

func TestDeriveVectors(t *testing.T) {
	p, err := DerivePair(testMac(vectorKey))
	if err != nil {
		t.Fatal(err)
	}
	d := hex.EncodeToString(p.ES256.Key.D.FillBytes(make([]byte, 32)))
	mh := hex.EncodeToString(p.MLDSA.RawSHA256())

	testForceRetries = 1
	r, err := DeriveES256(testMac(vectorKey))
	testForceRetries = 0
	if err != nil {
		t.Fatal(err)
	}
	rd := hex.EncodeToString(r.D.FillBytes(make([]byte, 32)))

	t.Logf("es256 d (counter 0): %s", d)
	t.Logf("es256 d (counter 1, forced retry): %s", rd)
	t.Logf("ml-dsa-65 raw public key sha256: %s", mh)
	for name, got := range map[string][2]string{
		"es256": {d, wantES256D}, "es256 retry": {rd, wantES256Retry1D}, "ml-dsa-65": {mh, wantMLDSAPubHash},
	} {
		if got[1] != "" && got[0] != got[1] {
			t.Errorf("%s: got %s, want %s", name, got[0], got[1])
		}
	}
	if d == rd {
		t.Error("the forced retry gave the same key")
	}
}

func TestDeriveIsDeterministicAndKeyed(t *testing.T) {
	a, err := DerivePair(testMac(vectorKey))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DerivePair(testMac(vectorKey))
	if !a.ES256.Key.Equal(b.ES256.Key) || !a.MLDSA.Key.Equal(b.MLDSA.Key) || a.ES256.Kid != b.ES256.Kid || a.MLDSA.Kid != b.MLDSA.Kid {
		t.Fatal("the same vault key gave different keys")
	}
	c, _ := DerivePair(testMac(bytes.Repeat([]byte{0x0c}, 32)))
	if a.ES256.Key.Equal(c.ES256.Key) || a.MLDSA.Key.Equal(c.MLDSA.Key) {
		t.Fatal("another vault key gave the same keys")
	}
}

func TestDeriveMessagesAreLabelled(t *testing.T) {
	var seen [][]byte
	mac := func(msg []byte) ([]byte, error) {
		seen = append(seen, append([]byte(nil), msg...))
		return testMac(vectorKey)(msg)
	}
	if _, err := DerivePair(mac); err != nil {
		t.Fatal(err)
	}
	want := [][]byte{
		append([]byte(LabelES256), 0x00, 0x00, 0x01),
		append([]byte(LabelMLDSA65), 0x01),
	}
	if len(seen) != len(want) {
		t.Fatalf("%d vault calls, want %d", len(seen), len(want))
	}
	for i := range want {
		if !bytes.Equal(seen[i], want[i]) {
			t.Errorf("call %d: %q, want %q", i, seen[i], want[i])
		}
	}
}

func TestDeriveFailsAfter255Tries(t *testing.T) {
	testForceRetries = 255
	defer func() { testForceRetries = 0 }()
	if _, err := DeriveES256(testMac(vectorKey)); err == nil {
		t.Fatal("derivation did not give up after 255 tries")
	}
}

func TestDeriveRefusesShortMac(t *testing.T) {
	short := func([]byte) ([]byte, error) { return make([]byte, 16), nil }
	if _, err := DerivePair(short); err == nil {
		t.Fatal("a 16-byte Mac was accepted")
	}
	failing := func([]byte) ([]byte, error) { return nil, errors.New("vault down") }
	if _, err := DerivePair(failing); err == nil {
		t.Fatal("a failing Mac was accepted")
	}
}

func TestParseRawRefusesOutOfRange(t *testing.T) {
	n := elliptic.P256().Params().N.FillBytes(make([]byte, 32))
	if _, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), n); err == nil {
		t.Fatal("the library accepted k = n")
	}
	if _, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), make([]byte, 32)); err == nil {
		t.Fatal("the library accepted k = 0")
	}
}

func TestKids(t *testing.T) {
	p, _ := DerivePair(testMac(vectorKey))
	spki, err := p.ES256.SPKISHA256()
	if err != nil {
		t.Fatal(err)
	}
	if p.ES256.Kid != jose.B64(spki) {
		t.Error("the ES256 kid is not the SPKI hash")
	}
	if len(p.MLDSA.Key.PublicKey().Bytes()) != 1952 {
		t.Error("the ML-DSA-65 public key is not 1,952 bytes")
	}
	h := sha256.Sum256(p.MLDSA.Key.PublicKey().Bytes())
	if p.MLDSA.Kid != jose.B64(h[:]) {
		t.Error("the ML-DSA kid is not the raw public key hash")
	}
	j := p.MLDSA.Public()
	if j.Kty != "AKP" || j.Alg != "ML-DSA-65" || j.Pub == "" {
		t.Errorf("ML-DSA JWK: %+v", j)
	}
	if _, err := j.Public(); err != nil {
		t.Errorf("the ML-DSA JWK does not parse: %v", err)
	}
}

func TestPairWithoutGateCannotSign(t *testing.T) {
	p, _ := DerivePair(testMac(vectorKey))
	for _, s := range p.Signers() {
		if _, err := s.SignRaw([]byte("x")); err == nil {
			t.Fatalf("%s signed with no gate", s.Alg())
		}
	}
	refuse := errors.New("not attested")
	p.ES256.Gate = func() error { return refuse }
	p.MLDSA.Gate = func() error { return nil }
	if _, err := p.ES256.Raw().SignRaw([]byte("x")); !errors.Is(err, refuse) {
		t.Fatal("a refusing gate did not stop the ES256 signature")
	}
	if _, err := p.MLDSA.Raw().SignRaw([]byte("x")); err != nil {
		t.Fatalf("an open gate refused: %v", err)
	}
}

// The c_nonce key vector, recomputed with openssl.
func TestDeriveNonceKeyVector(t *testing.T) {
	k, err := DeriveNonceKey(testMac(vectorKey))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(k[:]); got != "24d4b2a176cb8ef4f64dbe82e77d09910074175c4d3440d8512db858fd38b685" {
		t.Fatalf("nonce key %s", got)
	}
	p, _ := DerivePair(testMac(vectorKey))
	if bytes.Equal(k[:], p.MLDSA.Key.Bytes()) {
		t.Fatal("the nonce key equals the ML-DSA seed")
	}
}

// No label may contain 0x00: that keeps label || 0x00 || counter || 0x01
// apart from label || 0x01 (signature profile, key-derivation register).
func TestLabelsHaveNoZeroByte(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range []string{LabelES256, LabelMLDSA65, LabelCNonce} {
		if bytes.IndexByte([]byte(l), 0) >= 0 || l == "" {
			t.Errorf("label %q holds a zero byte or is empty", l)
		}
		if seen[l] {
			t.Errorf("label %q is used twice", l)
		}
		seen[l] = true
	}
}

// The token and mail-code keys come from the vault key under their own
// labels: the same Mac gives the same keys, distinct from each other and
// from the pair, and the labels follow the no-zero-byte rule.
func TestDeriveTokenAndMailKeys(t *testing.T) {
	mac := func(msg []byte) ([]byte, error) {
		h := hmac.New(sha256.New, bytes.Repeat([]byte{7}, 32))
		h.Write(msg)
		return h.Sum(nil), nil
	}
	a, err := DeriveTokenSigner(mac)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DeriveTokenSigner(mac)
	if a.Kid != b.Kid || a.Gate != nil {
		t.Fatalf("token key not deterministic or gated: %s %s", a.Kid, b.Kid)
	}
	es, _ := DeriveES256(mac)
	if es.D.Cmp(a.Key.D) == 0 {
		t.Fatal("the token key equals the ES256 key")
	}
	m1, err := DeriveMailKey(mac)
	if err != nil {
		t.Fatal(err)
	}
	m2, _ := DeriveMailKey(mac)
	n, _ := DeriveNonceKey(mac)
	if m1 != m2 || m1 == n {
		t.Fatal("mail key not deterministic or equals the c_nonce key")
	}
	for _, l := range []string{LabelToken, LabelMailCode} {
		if bytes.IndexByte([]byte(l), 0) >= 0 {
			t.Fatalf("label %q holds a zero byte", l)
		}
	}
}

// PQC's known-answer vectors for the token and mail-code labels (profile
// section 7, .operations 4609279), computed with OpenSSL from vectorKey.
func TestDeriveTokenAndMailVectors(t *testing.T) {
	const (
		wantTokenD       = "2b72ef4102004fb882a018822a8334243f41fb4b59cfb4589531154b5a753d15"
		wantTokenRetry1D = "83612b7942d7f066b461ea28a397c1359c0a5682761de0b76ca62aeaed9caa03"
		wantMailKey      = "87287ee12874a89936f885d5c9c773320175ed5e23868493837020e06c1abbca"
	)
	tk, err := DeriveTokenSigner(testMac(vectorKey))
	if err != nil {
		t.Fatal(err)
	}
	testForceRetries = 1
	tr, err := deriveP256(testMac(vectorKey), LabelToken)
	testForceRetries = 0
	if err != nil {
		t.Fatal(err)
	}
	mk, err := DeriveMailKey(testMac(vectorKey))
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string][2]string{
		"token":         {hex.EncodeToString(tk.Key.D.FillBytes(make([]byte, 32))), wantTokenD},
		"token retry 1": {hex.EncodeToString(tr.D.FillBytes(make([]byte, 32))), wantTokenRetry1D},
		"mail-code":     {hex.EncodeToString(mk[:]), wantMailKey},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %s, want %s", name, got[0], got[1])
		}
	}
}
