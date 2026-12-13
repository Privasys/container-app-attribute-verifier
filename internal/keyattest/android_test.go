// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package keyattest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
)

type fakeRevocations struct {
	revoked map[string]bool
	err     error
}

func (f fakeRevocations) Revoked(s string) (bool, error) { return f.revoked[s], f.err }

// leafSpec is what the synthetic attestation states; each test bends one.
type leafSpec struct {
	challenge      []byte
	attLevel       int
	kmLevel        int
	noAuth         bool
	authType       int64 // 0 omits it
	timeout        int64 // 0 omits it
	locked         bool
	bootState      int
	bootKey        []byte // nil sends 32 zero bytes
	pkg            string
	digest         []byte
	twoDescription bool
}

func goodSpec(nonce string) leafSpec {
	ch := sha256.Sum256([]byte(nonce))
	return leafSpec{challenge: ch[:], attLevel: 1, kmLevel: 1, authType: 3, timeout: 30, locked: true,
		pkg: WalletPackage, digest: WalletSigningDigest}
}

func tagged(tag int, v any) asn1.RawValue {
	inner, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner}
}

func seqOf(els ...asn1.RawValue) asn1.RawValue {
	var b []byte
	for _, e := range els {
		d, err := asn1.Marshal(e)
		if err != nil {
			panic(err)
		}
		b = append(b, d...)
	}
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: b}
}

func keyDescriptionDER(s leafSpec) []byte {
	var hw []asn1.RawValue
	if s.noAuth {
		hw = append(hw, tagged(tagNoAuth, asn1.NullRawValue))
	}
	if s.authType != 0 {
		hw = append(hw, tagged(tagUserAuthType, s.authType))
	}
	if s.timeout != 0 {
		hw = append(hw, tagged(tagAuthTimeout, s.timeout))
	}
	hw = append(hw, tagged(tagRootOfTrust, struct {
		Key    []byte
		Locked bool
		State  asn1.Enumerated
		Hash   []byte
	}{bootKeyOr(s.bootKey), s.locked, asn1.Enumerated(s.bootState), make([]byte, 32)}))
	app, _ := asn1.Marshal(struct {
		P []packageInfo `asn1:"set"`
		D [][]byte      `asn1:"set"`
	}{[]packageInfo{{Name: []byte(s.pkg), Version: 7}}, [][]byte{s.digest}})
	sw := []asn1.RawValue{tagged(tagAppID, app)}
	der, err := asn1.Marshal(struct {
		V   int
		AL  asn1.Enumerated
		KV  int
		KL  asn1.Enumerated
		Ch  []byte
		UID []byte
		SW  asn1.RawValue
		HW  asn1.RawValue
	}{300, asn1.Enumerated(s.attLevel), 300, asn1.Enumerated(s.kmLevel), s.challenge, []byte{}, seqOf(sw...), seqOf(hw...)})
	if err != nil {
		panic(err)
	}
	return der
}

type testCA struct {
	roots    *x509.CertPool
	rootCert *x509.Certificate
	interKey *ecdsa.PrivateKey
	inter    *x509.Certificate
	interDER []byte
}

func newCA(t *testing.T) *testCA {
	rk, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rDER, _ := x509.CreateCertificate(rand.Reader, rt, rt, &rk.PublicKey, rk)
	root, _ := x509.ParseCertificate(rDER)
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	it := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	iDER, err := x509.CreateCertificate(rand.Reader, it, root, &ik.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(iDER)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &testCA{roots: pool, rootCert: root, interKey: ik, inter: inter, interDER: iDER}
}

func (ca *testCA) chain(t *testing.T, pub crypto.PublicKey, s leafSpec) []string {
	ext := []pkix.Extension{{Id: oidKeyDescription, Value: keyDescriptionDER(s)}}
	if s.twoDescription {
		ext = append(ext, ext[0])
	}
	lt := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Android Keystore Key"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), ExtraExtensions: ext}
	lDER, err := x509.CreateCertificate(rand.Reader, lt, ca.inter, pub, ca.interKey)
	if err != nil {
		t.Fatal(err)
	}
	return []string{base64.StdEncoding.EncodeToString(lDER), base64.StdEncoding.EncodeToString(ca.interDER)}
}

func (ca *testCA) android(rev Revocations) *Android {
	return &Android{Roots: ca.roots, Package: WalletPackage, Digests: [][]byte{WalletSigningDigest}, Revoked: rev}
}

func ecHolder() (oid4vci.HolderKey, crypto.PublicKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return oid4vci.HolderKey{JWK: jose.ECJWK(&k.PublicKey), Alg: jose.AlgES256}, &k.PublicKey
}

func TestAndroidGoodChainBothKeyTypes(t *testing.T) {
	ca := newCA(t)
	a := ca.android(fakeRevocations{})
	hk, pub := ecHolder()
	if err := a.Check(hk, "n1", ca.chain(t, pub, goodSpec("n1"))); err != nil {
		t.Fatalf("P-256: %v", err)
	}
	mk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	mh := oid4vci.HolderKey{JWK: jose.JWK{Kty: "AKP", Alg: jose.AlgMLDSA65, Pub: jose.B64(mk.PublicKey().Bytes())}, Alg: jose.AlgMLDSA65}
	if err := a.Check(mh, "n2", ca.chain(t, mk.PublicKey(), goodSpec("n2"))); err != nil {
		t.Fatalf("ML-DSA-65: %v", err)
	}
}

func TestAndroidRefusals(t *testing.T) {
	ca := newCA(t)
	hk, pub := ecHolder()
	cases := map[string]func(*leafSpec){
		"wrong challenge":  func(s *leafSpec) { s.challenge = make([]byte, 32) },
		"software key":     func(s *leafSpec) { s.attLevel = 0 },
		"software keymint": func(s *leafSpec) { s.kmLevel = 0 },
		"no auth required": func(s *leafSpec) { s.noAuth = true },
		"no auth type":     func(s *leafSpec) { s.authType = 0 },
		"no timeout":       func(s *leafSpec) { s.timeout = 0 },
		"long timeout":     func(s *leafSpec) { s.timeout = 31 },
		"unlocked":         func(s *leafSpec) { s.locked = false },
		"unverified boot":  func(s *leafSpec) { s.bootState = 2 },
		"other package":    func(s *leafSpec) { s.pkg = "com.example.fake" },
		"other signer":     func(s *leafSpec) { s.digest = make([]byte, 32) },
		"two descriptions": func(s *leafSpec) { s.twoDescription = true },
	}
	for name, bend := range cases {
		s := goodSpec("n")
		bend(&s)
		if err := ca.android(fakeRevocations{}).Check(hk, "n", ca.chain(t, pub, s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	good := ca.chain(t, pub, goodSpec("n"))
	other, _ := ecHolder()
	if err := ca.android(fakeRevocations{}).Check(other, "n", good); err == nil {
		t.Error("another key's attestation accepted")
	}
	if err := ca.android(fakeRevocations{}).Check(hk, "other", good); err == nil {
		t.Error("another nonce accepted")
	}
	if err := newCA(t).android(fakeRevocations{}).Check(hk, "n", good); err == nil {
		t.Error("a chain to another root accepted")
	}
	if err := ca.android(fakeRevocations{}).Check(hk, "n", good[:1]); err == nil {
		t.Error("a bare leaf accepted")
	}
	for _, serial := range []string{"3", "2", ca.rootCert.SerialNumber.Text(16)} {
		if err := ca.android(fakeRevocations{revoked: map[string]bool{serial: true}}).Check(hk, "n", good); err == nil {
			t.Errorf("revoked serial %s accepted", serial)
		}
	}
	if err := ca.android(fakeRevocations{err: errors.New("stale")}).Check(hk, "n", good); err == nil || !strings.Contains(err.Error(), "revocation") {
		t.Errorf("unknown revocation status: %v", err)
	}
	if err := (&Android{}).Check(hk, "n", good); err == nil {
		t.Error("an unconfigured checker accepted")
	}
}

func TestEmbeddedGoogleRoots(t *testing.T) {
	_ = GoogleRoots()
	if len(WalletSigningDigest) != 32 {
		t.Fatal("wallet signing digest is not 32 bytes")
	}
}

func TestStatusList(t *testing.T) {
	m, err := ParseStatus([]byte(`{"entries":{"00AbC1":{"status":"REVOKED","reason":"KEY_COMPROMISE"},"ff":{"status":"SUSPENDED"},"ee":{"status":"OTHER"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	g := &GoogleStatus{Now: func() time.Time { return now }}
	if _, err := g.Revoked("abc1"); err == nil {
		t.Fatal("no copy: answered")
	}
	g.revoked, g.at = m, now
	for s, want := range map[string]bool{"abc1": true, "ABC1": true, "ff": true, "ee": false, "12": false} {
		if got, err := g.Revoked(s); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", s, got, err, want)
		}
	}
	g.at = now.Add(-StatusMaxAge - time.Minute)
	if _, err := g.Revoked("12"); err == nil {
		t.Fatal("a stale copy answered")
	}
	if _, err := ParseStatus([]byte(`{}`)); err == nil {
		t.Fatal("a list with no entries parsed")
	}
}

// The roots and the wallet's signing digest are pinned by value, matching
// privasys.id's copies (Auth SDK, 2026-12-13): a change on either side
// fails a test. Hashes are of each certificate's DER, not the file.
func TestPinnedRootsAndDigestMatchPrivasysID(t *testing.T) {
	want := map[string]string{
		"rsa-2022": "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
		"ec-2025":  "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0",
	}
	for name, pemBytes := range map[string][]byte{"rsa-2022": googleRootRSA, "ec-2025": googleRootEC} {
		b, _ := pem.Decode(pemBytes)
		if b == nil {
			t.Fatalf("%s does not decode", name)
		}
		d := sha256.Sum256(b.Bytes)
		if hex.EncodeToString(d[:]) != want[name] {
			t.Errorf("%s: %x", name, d)
		}
	}
	if hex.EncodeToString(WalletSigningDigest) != "5ee508e504e1f256c521beb8e4170d1a13cc9a3311df256072d33ae5eacd9f64" {
		t.Error("wallet signing digest changed")
	}
}

func TestStatusRunAlertsWhenStale(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"entries":{"ab":{"status":"REVOKED"}}}`))
	}))
	defer ok.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer down.Close()

	ctx, cancel := context.WithCancel(context.Background())
	var alerts []error
	g := &GoogleStatus{URL: ok.URL, Client: ok.Client()}
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	g.Run(ctx, time.Hour, func(e error) { alerts = append(alerts, e) })
	if len(alerts) != 0 {
		t.Fatalf("alerted with a fresh copy: %v", alerts)
	}
	if r, err := g.Revoked("ab"); err != nil || !r {
		t.Fatal("the fetched list is not in use")
	}

	ctx, cancel = context.WithCancel(context.Background())
	bad := &GoogleStatus{URL: down.URL, Client: down.Client()}
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	bad.Run(ctx, time.Hour, func(e error) { alerts = append(alerts, e) })
	if len(alerts) != 1 {
		t.Fatalf("no alert with no copy: %v", alerts)
	}
}

func bootKeyOr(k []byte) []byte {
	if k == nil {
		return make([]byte, 32)
	}
	return k
}

// Option (b): a locked bootloader running a custom OS passes only when its
// verified boot key is on the list; unlocked or unverified never passes.
func TestAndroidCustomOS(t *testing.T) {
	ca := newCA(t)
	hk, pub := ecHolder()
	listed := CustomOSBootKeys()[0]
	unlisted := make([]byte, 32)
	unlisted[0] = 1
	cases := []struct {
		name   string
		bend   func(*leafSpec)
		accept bool
	}{
		{"listed custom OS, locked", func(s *leafSpec) { s.bootState = 1; s.bootKey = listed }, true},
		{"unlisted custom OS, locked", func(s *leafSpec) { s.bootState = 1; s.bootKey = unlisted }, false},
		{"listed custom OS, unlocked", func(s *leafSpec) { s.bootState = 1; s.bootKey = listed; s.locked = false }, false},
		{"listed key, unverified boot", func(s *leafSpec) { s.bootState = 2; s.bootKey = listed }, false},
		{"listed key, failed boot", func(s *leafSpec) { s.bootState = 3; s.bootKey = listed }, false},
		{"short boot key", func(s *leafSpec) { s.bootState = 1; s.bootKey = listed[:16] }, false},
		{"maker OS, any key", func(s *leafSpec) { s.bootState = 0; s.bootKey = unlisted }, true},
	}
	for _, c := range cases {
		s := goodSpec("n")
		c.bend(&s)
		a := ca.android(fakeRevocations{})
		a.CustomOS = CustomOSBootKeys()
		err := a.Check(hk, "n", ca.chain(t, pub, s))
		if (err == nil) != c.accept {
			t.Errorf("%s: err %v, want accept %v", c.name, err, c.accept)
		}
	}
	// With no list, even a listed GrapheneOS key is refused.
	s := goodSpec("n")
	s.bootState, s.bootKey = 1, listed
	if err := ca.android(fakeRevocations{}).Check(hk, "n", ca.chain(t, pub, s)); err == nil {
		t.Error("a custom OS accepted with no list")
	}
}

// The compiled list is pinned: GrapheneOS's signed attestation.json of
// 2026-12-09 (25 keys). Changing it is a release Security reviews.
func TestCustomOSListPinned(t *testing.T) {
	keys := CustomOSBootKeys()
	if len(keys) != 25 {
		t.Fatalf("%d keys", len(keys))
	}
	h := sha256.New()
	seen := map[string]bool{}
	for _, k := range keys {
		if len(k) != 32 || seen[string(k)] {
			t.Fatalf("bad or duplicate key %x", k)
		}
		seen[string(k)] = true
		h.Write(k)
	}
	t.Logf("list digest %x", h.Sum(nil))
	if got := hex.EncodeToString(h.Sum(nil)); got != customOSListDigest {
		t.Errorf("custom OS list changed: %s", got)
	}
}
